#!/usr/bin/env python3
"""Capability probe for running FRONTIER's fixed lifecycle canaries on GHA VM.

This probe never executes user-supplied worker code. It discovers the current
cgroup v2 directory, asks FRONTIER's existing strict preflight to validate the
host, and exports a cgroup parent only when the candidate is actually usable.
"""
from __future__ import annotations

import json
import os
import platform
import re
import sys
from pathlib import Path, PurePosixPath
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]


def _github_actions_context_error() -> str | None:
    """Refuse host probes and evidence writes outside the checked-out GHA job."""
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return "GITHUB_ACTIONS is not exactly 'true'"
    workspace = os.environ.get("GITHUB_WORKSPACE", "")
    if not workspace:
        return "GITHUB_WORKSPACE is missing"
    try:
        if Path(workspace).resolve() != REPO_ROOT.resolve():
            return "GITHUB_WORKSPACE does not resolve to the repository root"
    except OSError as exc:
        return f"GITHUB_WORKSPACE cannot be resolved: {type(exc).__name__}"
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    if not run_id.isascii() or not run_id.isdecimal():
        return "GITHUB_RUN_ID is missing or malformed"
    commit = os.environ.get("GITHUB_SHA", "")
    if len(commit) != 40 or any(ch not in "0123456789abcdef" for ch in commit):
        return "GITHUB_SHA is missing or is not a lowercase 40-hex commit"
    return None

# Independent admission oracle for serialized preflight evidence.
# Keep this list separate from SandboxExecutionBackend's production registry.
_EXPECTED_PREFLIGHT_CHECK_IDS = (
    "linux_host",
    "bubblewrap_binary_identity",
    "bubblewrap",
    "bubblewrap_required_options",
    "libseccomp_filter",
    "cgroup_v2_delegation",
    "readonly_bind_mount",
    "network_namespace",
    "pid_namespace_private_proc",
    "no_new_privs",
    "bubblewrap_identity_stable",
    "preflight_check_coverage",
)
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sandbox.execution_backend import SandboxExecutionBackend  # noqa: E402


def _unescape_mount_field(value: str) -> str:
    return (value.replace(r"\040", " ").replace(r"\011", "\t")
            .replace(r"\012", "\n").replace(r"\134", "\\"))


def discover_current_cgroup_v2_dir() -> tuple[Path | None, dict[str, Any]]:
    cgroup_path: PurePosixPath | None = None
    for line in Path("/proc/self/cgroup").read_text(encoding="ascii").splitlines():
        if line.startswith("0::"):
            cgroup_path = PurePosixPath(line[3:])
            break
    if cgroup_path is None:
        return None, {"status": "BLOCKED", "reason": "unified cgroup v2 entry 0:: not found"}

    configured_parent = os.environ.get("FRONTIER_CGROUP_PARENT")
    if configured_parent:
        try:
            raw_parent = Path(configured_parent)
            if (
                not raw_parent.is_absolute()
                or os.path.normpath(configured_parent) != configured_parent
            ):
                raise ValueError("FRONTIER_CGROUP_PARENT must be absolute and normalized")
            parent = raw_parent.resolve(strict=True)
            cgroup_fs_root = Path("/sys/fs/cgroup").resolve(strict=True)
            relative = parent.relative_to(cgroup_fs_root)
            expected_current_parent = PurePosixPath("/").joinpath(*relative.parts)
            if (
                not relative.parts
                or relative.parts[0] != "system.slice"
                or not parent.name.endswith(".service")
                or cgroup_path.name != "init"
                or cgroup_path.parent != expected_current_parent
            ):
                raise ValueError(
                    "configured cgroup parent does not match the current "
                    "systemd DelegateSubgroup=init service"
                )
            required_files = ("cgroup.controllers", "cgroup.subtree_control", "cgroup.procs")
            missing_files = [
                name for name in required_files if not (parent / name).is_file()
            ]
            if missing_files:
                raise ValueError(f"configured cgroup parent is missing files: {missing_files}")
            return parent, {
                "status": "EXPLICIT_SYSTEMD_DELEGATION",
                "current_cgroup": str(cgroup_path),
                "candidate": str(parent),
                "delegation_subgroup": "init",
                "required_controllers": ["cpu", "memory", "pids"],
            }
        except (OSError, ValueError) as exc:
            return None, {
                "status": "BLOCKED",
                "reason": f"invalid explicit delegated cgroup parent: {type(exc).__name__}: {exc}",
                "current_cgroup": str(cgroup_path),
                "configured_parent": configured_parent,
            }

    candidates: list[tuple[int, Path, str, str]] = []
    for line in Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines():
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        left_fields = left.split()
        right_fields = right.split()
        if len(left_fields) < 5 or not right_fields or right_fields[0] != "cgroup2":
            continue
        mount_root = PurePosixPath(_unescape_mount_field(left_fields[3]))
        mount_point = Path(_unescape_mount_field(left_fields[4])).resolve()
        try:
            relative = cgroup_path.relative_to(mount_root)
        except ValueError:
            continue
        actual = mount_point.joinpath(*relative.parts).resolve()
        candidates.append((len(mount_point.parts), actual, str(mount_root), str(mount_point)))

    if not candidates:
        return None, {
            "status": "BLOCKED",
            "reason": "no cgroup2 mount maps the current process cgroup",
            "current_cgroup": str(cgroup_path),
        }

    _depth, actual, mount_root, mount_point = max(candidates, key=lambda item: item[0])
    cgroup_fs_root = Path("/sys/fs/cgroup").resolve()
    try:
        actual.relative_to(cgroup_fs_root)
    except ValueError:
        return None, {
            "status": "BLOCKED",
            "reason": "current cgroup is not below /sys/fs/cgroup",
            "current_cgroup": str(cgroup_path),
            "mount_root": mount_root,
            "mount_point": mount_point,
            "candidate": str(actual),
        }

    if actual == cgroup_fs_root:
        return None, {
            "status": "BLOCKED",
            "reason": "current process is in cgroup mount root; FRONTIER requires an explicit delegated child",
            "current_cgroup": str(cgroup_path),
            "candidate": str(actual),
        }
    return actual, {
        "status": "CANDIDATE",
        "current_cgroup": str(cgroup_path),
        "mount_root": mount_root,
        "mount_point": mount_point,
        "candidate": str(actual),
    }


def _write_github_file(env_name: str, line: str) -> None:
    target = os.environ.get(env_name)
    if target:
        with open(target, "a", encoding="utf-8") as stream:
            stream.write(line + "\n")


def _load_trusted_bwrap_identity() -> dict[str, Any]:
    """Load mandatory pins created by the authenticated package-capture workflow step."""
    raw = {
        "path": os.environ.get("FRONTIER_BWRAP_PATH"),
        "sha256": os.environ.get("FRONTIER_BWRAP_SHA256"),
        "st_dev": os.environ.get("FRONTIER_BWRAP_ST_DEV"),
        "st_ino": os.environ.get("FRONTIER_BWRAP_ST_INO"),
        "package": os.environ.get("FRONTIER_BWRAP_PACKAGE"),
        "package_version": os.environ.get("FRONTIER_BWRAP_PACKAGE_VERSION"),
        "package_architecture": os.environ.get("FRONTIER_BWRAP_PACKAGE_ARCH"),
        "anchor_method": os.environ.get("FRONTIER_BWRAP_ANCHOR_METHOD"),
    }
    missing = [key for key, value in raw.items() if value is None or value == ""]
    if missing:
        raise RuntimeError(
            "trusted Bubblewrap identity environment pins are missing: "
            + ", ".join(missing)
        )
    if raw["package"] != "bubblewrap":
        raise RuntimeError("unsupported Bubblewrap package identity")
    if raw["anchor_method"] != "apt-signed-index-extracted-deb-sha256-v1":
        raise RuntimeError("unsupported Bubblewrap trust-anchor method")
    if not re.fullmatch(r"[0-9a-f]{64}", raw["sha256"]):
        raise RuntimeError("FRONTIER_BWRAP_SHA256 must be lowercase SHA-256 hex")
    if not raw["path"].startswith("/") or os.path.normpath(raw["path"]) != raw["path"]:
        raise RuntimeError("FRONTIER_BWRAP_PATH must be an absolute normalized path")

    github_sha = os.environ.get("GITHUB_SHA", "")
    github_run_id = os.environ.get("GITHUB_RUN_ID", "")
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", github_sha):
        raise RuntimeError("GITHUB_SHA provenance is missing or malformed")
    if not re.fullmatch(r"[0-9]+", github_run_id):
        raise RuntimeError("GITHUB_RUN_ID provenance is missing or malformed")

    try:
        st_dev = int(raw["st_dev"], 10)
        st_ino = int(raw["st_ino"], 10)
    except ValueError as exc:
        raise RuntimeError("Bubblewrap stat pins must be decimal integers") from exc
    if st_dev < 0 or st_ino < 0:
        raise RuntimeError("Bubblewrap stat pins must be non-negative")
    return {
        "bwrap_binary": raw["path"],
        "bwrap_expected_sha256": raw["sha256"],
        "bwrap_expected_dev": st_dev,
        "bwrap_expected_ino": st_ino,
        "bwrap_package": raw["package"],
        "bwrap_package_version": raw["package_version"],
        "bwrap_package_architecture": raw["package_architecture"],
        "bwrap_anchor_method": raw["anchor_method"],
    }


def _write_preflight_report(path: Path, report: dict[str, Any]) -> None:
    path.write_text(
        json.dumps(report, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )


def _read_validated_preflight_report(path: Path) -> dict[str, Any]:
    """Read evidence and independently derive admission from every check."""
    parsed = json.loads(path.read_text(encoding="utf-8"))
    if type(parsed) is not dict:
        raise ValueError("preflight evidence root must be a JSON object")
    if parsed.get("schema") != "FRONTIER-GHA-SANDBOX-PREFLIGHT-2":
        raise ValueError("preflight evidence schema is missing or unsupported")
    if type(parsed.get("strict_ready")) is not bool:
        raise ValueError("preflight evidence strict_ready must be a boolean")

    strict_preflight = parsed.get("strict_preflight")
    if type(strict_preflight) is not dict:
        raise ValueError("preflight evidence strict_preflight object is missing")
    if type(strict_preflight.get("strict_ready")) is not bool:
        raise ValueError("strict_preflight.strict_ready must be a boolean")
    if strict_preflight.get("status") not in {"READY", "BLOCKED"}:
        raise ValueError("strict_preflight status is missing or unsupported")

    checks = strict_preflight.get("checks")
    if type(checks) is not list:
        raise ValueError("strict_preflight checks must be a list")

    observed_names: list[str] = []
    failed_names: list[str] = []
    for index, check in enumerate(checks):
        if type(check) is not dict:
            raise ValueError(f"strict_preflight check[{index}] must be an object")
        name = check.get("name")
        status = check.get("status")
        if type(name) is not str or not name:
            raise ValueError(f"strict_preflight check[{index}] has an invalid name")
        if status not in {"PASS", "BLOCKED"}:
            raise ValueError(
                f"strict_preflight check[{index}] has an unsupported status"
            )
        observed_names.append(name)
        if status != "PASS":
            failed_names.append(name)

    expected_names = set(_EXPECTED_PREFLIGHT_CHECK_IDS)
    if (
        len(observed_names) != len(_EXPECTED_PREFLIGHT_CHECK_IDS)
        or len(set(observed_names)) != len(observed_names)
        or set(observed_names) != expected_names
    ):
        raise ValueError(
            "strict_preflight check coverage is incomplete, duplicated, or unexpected"
        )

    blockers = strict_preflight.get("blockers")
    if (
        type(blockers) is not list
        or any(type(item) is not str for item in blockers)
        or blockers != failed_names
    ):
        raise ValueError("strict_preflight blockers do not match failed checks")

    derived_ready = not failed_names
    derived_status = "READY" if derived_ready else "BLOCKED"
    if strict_preflight["status"] != derived_status:
        raise ValueError("strict_preflight status contradicts its check results")
    if (
        parsed["strict_ready"] is not derived_ready
        or strict_preflight["strict_ready"] is not derived_ready
    ):
        raise ValueError("strict_ready does not match independently derived check results")

    if type(parsed.get("provenance")) is not dict:
        raise ValueError("preflight evidence provenance object is missing")
    return parsed

def _failure_report(exc: Exception) -> dict[str, Any]:
    return {
        "schema": "FRONTIER-GHA-SANDBOX-PREFLIGHT-2",
        "status": "BLOCKED",
        "strict_ready": False,
        "runner": {
            "os": platform.platform(),
            "kernel": platform.release(),
            "python": sys.version,
            "github_actions": os.environ.get("GITHUB_ACTIONS") == "true",
            "runner_name": os.environ.get("RUNNER_NAME"),
            "runner_os": os.environ.get("RUNNER_OS"),
            "runner_arch": os.environ.get("RUNNER_ARCH"),
        },
        "provenance": {
            "github_sha": os.environ.get("GITHUB_SHA"),
            "github_run_id": os.environ.get("GITHUB_RUN_ID"),
        },
        "strict_preflight": {
            "status": "BLOCKED",
            "strict_ready": False,
            "blockers": ["ci_preflight_exception_or_evidence_invalid"],
            "checks": [],
        },
        "failure": {"type": type(exc).__name__, "detail": str(exc)},
        "execution_policy": (
            "fixed repository-owned lifecycle canaries only; no user payload"
        ),
    }


def main() -> int:
    context_error = _github_actions_context_error()
    if context_error is not None:
        print(
            "BLOCKED: sandbox preflight requires a verified GitHub Actions "
            f"job context: {context_error}",
            file=sys.stderr,
        )
        return 2
    evidence_dir = REPO_ROOT / "evidence"
    out = evidence_dir / "github_actions_preflight.json"
    try:
        evidence_dir.mkdir(parents=True, exist_ok=True)
        parent, discovery = discover_current_cgroup_v2_dir()
        identity = _load_trusted_bwrap_identity()
        backend = SandboxExecutionBackend(None, cgroup_parent=parent, **identity)
        preflight = backend.preflight()

        report = {
            "schema": "FRONTIER-GHA-SANDBOX-PREFLIGHT-2",
            "runner": {
                "os": platform.platform(),
                "kernel": platform.release(),
                "python": sys.version,
                "uid": os.getuid() if hasattr(os, "getuid") else None,
                "euid": os.geteuid() if hasattr(os, "geteuid") else None,
                "github_actions": os.environ.get("GITHUB_ACTIONS") == "true",
                "runner_name": os.environ.get("RUNNER_NAME"),
                "runner_os": os.environ.get("RUNNER_OS"),
                "runner_arch": os.environ.get("RUNNER_ARCH"),
            },
            "provenance": {
                "github_sha": os.environ.get("GITHUB_SHA"),
                "github_run_id": os.environ.get("GITHUB_RUN_ID"),
                "bubblewrap_package_deb_sha256": os.environ.get(
                    "FRONTIER_BWRAP_DEB_SHA256"
                ),
                "bubblewrap_anchor_method": identity["bwrap_anchor_method"],
                "bubblewrap_package": identity["bwrap_package"],
                "bubblewrap_package_version": identity["bwrap_package_version"],
                "bubblewrap_package_architecture": identity[
                    "bwrap_package_architecture"
                ],
            },
            "cgroup_discovery": discovery,
            "strict_preflight": preflight.as_dict(),
            "strict_ready": preflight.strict_ready,
            "execution_policy": (
                "fixed repository-owned lifecycle canaries only; no user payload"
            ),
        }
        _write_preflight_report(out, report)
        verified = _read_validated_preflight_report(out)

        if parent is not None:
            _write_github_file("GITHUB_ENV", f"FRONTIER_CGROUP_PARENT={parent}")
            _write_github_file("GITHUB_OUTPUT", "cgroup_parent_found=true")
        else:
            _write_github_file("GITHUB_OUTPUT", "cgroup_parent_found=false")

        # Emit strict_ready last, after the report is written and validated.
        _write_github_file(
            "GITHUB_OUTPUT",
            f"strict_ready={'true' if verified['strict_ready'] else 'false'}",
        )
        print(json.dumps(verified, sort_keys=True, indent=2))
        return 0  # BLOCKED is a valid diagnostic result, not a test PASS.
    except Exception as exc:
        failure = _failure_report(exc)
        try:
            evidence_dir.mkdir(parents=True, exist_ok=True)
            out.write_text(
                json.dumps(failure, sort_keys=True, indent=2) + "\n",
                encoding="utf-8",
            )
        except Exception:
            pass
        try:
            _write_github_file("GITHUB_OUTPUT", "cgroup_parent_found=false")
            _write_github_file("GITHUB_OUTPUT", "strict_ready=false")
        except Exception:
            pass
        print(json.dumps(failure, sort_keys=True, indent=2), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
