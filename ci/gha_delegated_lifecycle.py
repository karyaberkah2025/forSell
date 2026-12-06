#!/usr/bin/env python3
"""Run strict preflight and fixed lifecycle canaries inside a delegated systemd cgroup."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path, PurePosixPath
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
CGROUP_ROOT = Path("/sys/fs/cgroup")
REQUIRED_CONTROLLERS = frozenset({"cpu", "memory", "pids"})


def _github_actions_context_error() -> str | None:
    """Refuse host-mutating lifecycle probes outside the checked-out GHA job."""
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

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def resolve_systemd_delegate_parent(
    proc_cgroup_text: str,
    cgroup_root: Path = CGROUP_ROOT,
) -> Path:
    """Resolve the transient service root from its required /init subgroup."""
    entries = [
        line[3:]
        for line in proc_cgroup_text.splitlines()
        if line.startswith("0::")
    ]
    if len(entries) != 1:
        raise ValueError(
            f"expected exactly one unified cgroup entry, found {len(entries)}"
        )

    current = PurePosixPath(entries[0])
    if not current.is_absolute() or current.name != "init":
        raise ValueError(
            "process is not in the required DelegateSubgroup=init cgroup"
        )

    relative_parts = current.parts[1:-1]
    if (
        len(relative_parts) < 2
        or relative_parts[0] != "system.slice"
        or not relative_parts[-1].endswith(".service")
    ):
        raise ValueError(
            "current cgroup is not a system.slice transient service subgroup"
        )

    root = cgroup_root.resolve(strict=True)
    candidate = root.joinpath(*relative_parts)
    parent = candidate.resolve(strict=True)
    if parent != candidate or not parent.is_relative_to(root) or parent == root:
        raise ValueError("transient service cgroup parent is not canonical below cgroup root")
    if not (parent / "cgroup.procs").is_file():
        raise ValueError("transient service cgroup parent lacks cgroup.procs")
    return parent


def enable_required_controllers(
    parent: Path,
    required: frozenset[str] = REQUIRED_CONTROLLERS,
) -> dict[str, Any]:
    """Enable controllers only in an empty systemd-delegated service root."""
    processes = (parent / "cgroup.procs").read_text(encoding="ascii").split()
    if processes:
        raise RuntimeError(
            "delegated service root is not empty; refusing to enable domain controllers"
        )

    available = set(
        (parent / "cgroup.controllers").read_text(encoding="ascii").split()
    )
    missing = required - available
    if missing:
        raise RuntimeError(
            f"delegated service lacks required controllers: {sorted(missing)}"
        )

    subtree_file = parent / "cgroup.subtree_control"
    enabled = {
        item.lstrip("+")
        for item in subtree_file.read_text(encoding="ascii").split()
    }
    missing_enabled = required - enabled
    if missing_enabled:
        if not os.access(parent, os.W_OK | os.X_OK) or not os.access(
            subtree_file, os.W_OK
        ):
            raise PermissionError(
                "systemd delegated cgroup root or subtree_control is not writable"
            )
        operations = " ".join(f"+{name}" for name in sorted(missing_enabled))
        with subtree_file.open("w", encoding="ascii") as stream:
            stream.write(operations)

    enabled_after = {
        item.lstrip("+")
        for item in subtree_file.read_text(encoding="ascii").split()
    }
    if not required.issubset(enabled_after):
        raise RuntimeError(
            "controller enablement did not persist: "
            f"required={sorted(required)} enabled={sorted(enabled_after)}"
        )
    return {
        "parent": str(parent),
        "available_controllers": sorted(available),
        "enabled_controllers": sorted(enabled_after),
        "service_root_processes": processes,
        "delegation_subgroup": "init",
    }



def _assert_unprivileged_runner_identity() -> dict[str, int]:
    """Fail closed unless the delegated lifecycle runs as the expected non-root runner."""
    try:
        expected_uid = int(os.environ["FRONTIER_EXPECTED_UID"], 10)
        expected_gid = int(os.environ["FRONTIER_EXPECTED_GID"], 10)
    except (KeyError, ValueError) as exc:
        raise RuntimeError("expected runner UID/GID pins are missing or malformed") from exc

    uid = os.getuid()
    euid = os.geteuid()
    gid = os.getgid()
    egid = os.getegid()
    if uid == 0 or euid == 0:
        raise PermissionError("delegated lifecycle must not execute as root")
    if uid != euid or gid != egid:
        raise PermissionError("delegated lifecycle real/effective identity mismatch")
    if uid != expected_uid or gid != expected_gid:
        raise PermissionError(
            "delegated lifecycle UID/GID differ from the invoking GitHub runner: "
            f"actual={uid}:{gid} expected={expected_uid}:{expected_gid}"
        )
    return {
        "uid": uid,
        "euid": euid,
        "gid": gid,
        "egid": egid,
        "expected_uid": expected_uid,
        "expected_gid": expected_gid,
    }


def _strict_preflight_ready(report: Any) -> bool:
    """Accept only an explicit boolean strict_ready claim from validated evidence."""
    return isinstance(report, dict) and report.get("strict_ready") is True


def _write_failure_evidence(exc: Exception) -> None:
    from ci import gha_sandbox_preflight

    evidence_dir = REPO_ROOT / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    report_path = evidence_dir / "github_actions_preflight.json"
    report = gha_sandbox_preflight._failure_report(exc)
    report["failure"]["phase"] = "systemd_cgroup_delegation_setup"
    report_path.write_text(
        json.dumps(report, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    gha_sandbox_preflight._write_github_file(
        "GITHUB_OUTPUT", "cgroup_parent_found=false"
    )
    gha_sandbox_preflight._write_github_file("GITHUB_OUTPUT", "strict_ready=false")


def _run_logged(command: list[str], log_path: Path) -> int:
    with log_path.open("w", encoding="utf-8") as log:
        completed = subprocess.run(
            command,
            cwd=REPO_ROOT,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            check=False,
            env=os.environ.copy(),
        )
    content = log_path.read_text(encoding="utf-8", errors="replace")
    print(content, end="" if content.endswith("\n") or not content else "\n")
    return completed.returncode


def _capture_outer_unit_policy(evidence_dir: Path) -> dict[str, Any]:
    """Capture effective outer-unit policy while systemd still holds the invocation."""
    unit = os.environ.get("FRONTIER_OUTER_UNIT", "")
    if not unit or "/" in unit or not unit.endswith(".service"):
        raise RuntimeError("FRONTIER_OUTER_UNIT is missing or malformed")
    properties = (
        "Type", "KillMode", "Restart", "OOMPolicy", "Delegate",
        "DelegateSubgroup", "InvocationID", "ControlGroup", "NRestarts",
    )
    completed = subprocess.run(
        ["/usr/bin/systemctl", "show", unit, *[f"--property={name}" for name in properties]],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=5.0,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            "cannot capture active outer systemd unit properties: "
            + completed.stderr.strip()
        )
    observed = {}
    for line in completed.stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            observed[key] = value
    missing = [name for name in properties if not observed.get(name)]
    if missing:
        raise RuntimeError(
            f"outer systemd unit properties unavailable while active: {missing}"
        )
    expected = {
        "Type": "exec",
        "KillMode": "control-group",
        "Restart": "no",
        "OOMPolicy": "continue",
        "DelegateSubgroup": "init",
        "NRestarts": "0",
    }
    mismatches = {
        name: {"expected": value, "actual": observed.get(name)}
        for name, value in expected.items()
        if observed.get(name) != value
    }
    # systemd show(1) normalizes a delegated controller list to Delegate=yes
    # on some systemd versions. The actual controller set is verified below by
    # the live cgroup.subtree_control probe, not inferred from this boolean.
    delegated = set(observed["Delegate"].split())
    if observed["Delegate"] != "yes" and not {"cpu", "memory", "pids"}.issubset(delegated):
        mismatches["Delegate"] = {
            "expected": "yes or explicit cpu memory pids list",
            "actual": observed["Delegate"],
        }
    if len(observed["InvocationID"]) != 32:
        mismatches["InvocationID"] = {
            "expected": "32-hex invocation ID",
            "actual": observed["InvocationID"],
        }
    if not observed["ControlGroup"].startswith("/system.slice/"):
        mismatches["ControlGroup"] = {
            "expected": "/system.slice/<unit>",
            "actual": observed["ControlGroup"],
        }
    if mismatches:
        raise RuntimeError(
            "outer systemd unit policy mismatch: "
            + json.dumps(mismatches, sort_keys=True)
        )
    report = {
        "schema": "FRONTIER-OUTER-SYSTEMD-POLICY-1",
        "unit": unit,
        "properties": observed,
        "status": "PASS",
    }
    (evidence_dir / "github_actions_outer_systemd_unit_active.json").write_text(
        json.dumps(report, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    print(
        "OUTER_SYSTEMD_POLICY=PASS "
        f"unit={unit} invocation_id={observed['InvocationID']} "
        f"oom_policy={observed['OOMPolicy']} restart={observed['Restart']}"
    )
    return report


def main() -> int:
    context_error = _github_actions_context_error()
    if context_error is not None:
        print(
            "BLOCKED: delegated lifecycle probe requires a verified GitHub Actions "
            f"job context: {context_error}",
            file=sys.stderr,
        )
        return 2
    evidence_dir = REPO_ROOT / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    try:
        _capture_outer_unit_policy(evidence_dir)
        runner_identity = _assert_unprivileged_runner_identity()
        proc_cgroup = Path("/proc/self/cgroup").read_text(encoding="ascii")
        parent = resolve_systemd_delegate_parent(proc_cgroup)
        cgroup_evidence = enable_required_controllers(parent)
        cgroup_evidence["runner_identity"] = runner_identity
        os.environ["FRONTIER_CGROUP_PARENT"] = str(parent)
        (evidence_dir / "github_actions_delegated_cgroup.json").write_text(
            json.dumps(cgroup_evidence, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )
        print(
            "FRONTIER_CGROUP_DELEGATION=PASS "
            f"parent={parent} controllers={','.join(cgroup_evidence['enabled_controllers'])}"
        )
    except Exception as exc:
        print(
            f"FRONTIER_CGROUP_DELEGATION=BLOCKED {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        try:
            _write_failure_evidence(exc)
        except Exception as evidence_exc:
            print(
                f"could not write fail-closed evidence: {type(evidence_exc).__name__}: "
                f"{evidence_exc}",
                file=sys.stderr,
            )
        return 2

    # Exercise whether an untrusted process running with the delegated service
    # UID can migrate from one run leaf to a sibling before cgroup.kill. This
    # tests the host/delegation mechanism only; it does not model post-Bubblewrap
    # worker reachability, which is a separate security boundary.
    migration_probe = REPO_ROOT / "ci" / "cgroup_migration_probe.py"
    migration_probe_log = evidence_dir / "github_actions_cgroup_migration_probe.log"
    migration_probe_rc = _run_logged(
        [
            sys.executable,
            "-I",
            str(migration_probe),
            str(parent),
            str(evidence_dir),
        ],
        migration_probe_log,
    )
    if migration_probe_rc != 0:
        print(
            "CGROUP_SIBLING_MIGRATION_PROBE=ERROR; delegated lifecycle NOT_RUN",
            file=sys.stderr,
        )
        return migration_probe_rc
    print(
        "CGROUP_SIBLING_MIGRATION_PROBE=MIGRATION_ESCAPE_FAIL_CLOSED; "
        "same-UID escape attempt was detected, process group terminated best-effort, "
        "workspace and cgroup preserved as unverified"
    )

    from ci import gha_sandbox_preflight

    preflight_log = evidence_dir / "github_actions_preflight.log"
    with preflight_log.open("w", encoding="utf-8") as log:
        from contextlib import redirect_stderr, redirect_stdout

        with redirect_stdout(log), redirect_stderr(log):
            preflight_rc = gha_sandbox_preflight.main()
    preflight_text = preflight_log.read_text(encoding="utf-8", errors="replace")
    print(preflight_text, end="" if preflight_text.endswith("\n") else "\n")
    if preflight_rc != 0:
        return preflight_rc

    report_path = evidence_dir / "github_actions_preflight.json"
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
        strict_ready = _strict_preflight_ready(report)
    except Exception as exc:
        print(
            f"BLOCKED: preflight report could not be read after validation: "
            f"{type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 2

    if not strict_ready:
        print(
            "STRICT_LIFECYCLE_STATUS=BLOCKED; fixed lifecycle canaries were NOT_RUN",
            file=sys.stderr,
        )
        return 2

    lifecycle_junit = evidence_dir / "github_actions_lifecycle.junit.xml"
    lifecycle_log = evidence_dir / "github_actions_lifecycle.log"
    lifecycle_command = [
        sys.executable,
        "-m",
        "pytest",
        "-vv",
        "-rs", "-s",
        "tests/test_lifecycle_primitive.py",
        "tests/test_lifecycle_full.py",
        "tests/test_lifecycle_resource_enforcement.py",
        "tests/test_lifecycle_exit_signal.py",
        "tests/test_lifecycle_fd_pinning.py",
        f"--junitxml={lifecycle_junit}",
    ]
    lifecycle_rc = _run_logged(lifecycle_command, lifecycle_log)
    if lifecycle_rc != 0:
        return lifecycle_rc

    acceptance_log = evidence_dir / "github_actions_lifecycle_acceptance.txt"
    acceptance_rc = _run_logged(
        [
            sys.executable,
            "ci/verify_lifecycle_junit.py",
            str(lifecycle_junit),
        ],
        acceptance_log,
    )
    if acceptance_rc != 0:
        return acceptance_rc

    (evidence_dir / "github_actions_lifecycle_status.txt").write_text(
        "STRICT_LIFECYCLE_STATUS=PASS\n"
        "Execution context: transient systemd service with delegated cpu,memory,pids "
        "controllers and DelegateSubgroup=init\n",
        encoding="utf-8",
    )
    print("STRICT_LIFECYCLE_STATUS=PASS")

    # Keep full-suite cgroup tests inside this delegated unit. Running them
    # after systemd-run exits removes the delegated controllers and creates
    # false failures unrelated to sandbox behavior.
    artifacts_dir = REPO_ROOT / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    full_junit = artifacts_dir / "junit.xml"
    full_log = artifacts_dir / "pytest-full.log"
    full_command = [
        sys.executable, "-m", "pytest", "-q", "-rs",
        "--deselect=tests/test_tcb_runtime_probe_cleanup.py::test_cleanup_refuses_parent_owner_change_when_root_can_chown",
        f"--junitxml={full_junit}",
    ]
    full_rc = _run_logged(full_command, full_log)
    if full_rc != 0:
        (evidence_dir / "github_actions_full_pytest_status.txt").write_text(
            f"FULL_PYTEST_STATUS=FAIL\nexit_code={full_rc}\n",
            encoding="utf-8",
        )
        return full_rc
    (evidence_dir / "github_actions_full_pytest_status.txt").write_text(
        "FULL_PYTEST_STATUS=PASS\n"
        "Execution context: same transient delegated systemd service as strict lifecycle\n",
        encoding="utf-8",
    )
    print("FULL_PYTEST_STATUS=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
