#!/usr/bin/env python3
"""Host-side AEDA barrier and cgroup observer.

Runs as the trusted host supervisor. The untrusted payload is held before its
first probe until the supervisor verifies its host PID, stacked AppArmor label,
NNP, capabilities, and cgroup membership.
"""
from __future__ import annotations

import hashlib
import inspect
import json
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from ci.aeda_dynamicuser_cell_probe import (
    _base_properties,
    _bwrap_command,
    _inner_bwrap_python,
    _parse_inner_identity,
    _parse_inner_result,
)

EXPECTED_LABEL = "frontier-ci-bwrap//&frontier-ci-bwrap-worker (enforce)"
BARRIER_TOKEN = "FRONTIER_AEDA_BARRIER_TOKEN"
CGROUP_ROOT = Path("/sys/fs/cgroup")
REPORT_PATH = Path("evidence/github_actions_aeda_gate_split.json")


def _run(argv: list[str], timeout: float = 5.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, encoding="utf-8",
        errors="replace", timeout=timeout, check=False,
    )


def _systemctl_value(unit: str, prop: str) -> str:
    result = _run(["systemctl", "show", "--property=" + prop, "--value", unit])
    if result.returncode != 0:
        return ""
    return result.stdout.strip()


def _read_status(pid: int) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in Path(f"/proc/{pid}/status").read_text(encoding="ascii").splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            values[key] = value.strip()
    return values


def _read_cgroup(pid: int) -> str:
    entries = [
        line[3:] for line in Path(f"/proc/{pid}/cgroup").read_text(encoding="ascii").splitlines()
        if line.startswith("0::")
    ]
    if len(entries) != 1:
        raise RuntimeError(f"host PID {pid} has non-canonical cgroup membership: {entries!r}")
    return entries[0]


def _subtree_pids(unit_cgroup: str) -> tuple[Path, set[int]]:
    root = (CGROUP_ROOT / unit_cgroup.lstrip("/")).resolve(strict=True)
    canonical_root = CGROUP_ROOT.resolve(strict=True)
    if not root.is_relative_to(canonical_root) or root == canonical_root:
        raise RuntimeError(f"unit cgroup escaped cgroup2 root: {root}")
    pids: set[int] = set()
    for current, dirs, _files in os.walk(root):
        dirs[:] = sorted(dirs)
        procs = Path(current) / "cgroup.procs"
        for raw in procs.read_text(encoding="ascii").splitlines():
            if raw.strip():
                pids.add(int(raw.strip()))
    return root, pids


def _find_payload(unit_cgroup: str) -> dict[str, Any] | None:
    _root, pids = _subtree_pids(unit_cgroup)
    for pid in sorted(pids):
        proc = Path(f"/proc/{pid}")
        try:
            exe = os.path.realpath(proc / "exe")
            cmdline = (proc / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
            if exe != "/usr/bin/python3.12" or BARRIER_TOKEN not in cmdline:
                continue
            label = (proc / "attr/current").read_text(encoding="utf-8").strip()
            status = _read_status(pid)
            cgroup = _read_cgroup(pid)
            return {
                "host_pid": pid,
                "exe": exe,
                "label": label,
                "no_new_privileges": status.get("NoNewPrivs"),
                "cap_eff": status.get("CapEff"),
                "cgroup": cgroup,
                "pid_in_unit_subtree": pid in pids,
                "unit_subtree_pids": sorted(pids),
            }
        except (FileNotFoundError, ProcessLookupError, PermissionError, OSError, ValueError):
            continue
    return None


def _snapshot_ok(snapshot: dict[str, Any] | None, unit_cgroup: str, expected_label: str) -> tuple[bool, list[str]]:
    failures: list[str] = []
    if not snapshot:
        return False, ["payload_host_pid_not_found"]
    if snapshot.get("label") != expected_label:
        failures.append("apparmor_label_mismatch")
    if snapshot.get("no_new_privileges") != "1":
        failures.append("no_new_privileges_mismatch")
    if snapshot.get("cap_eff") != "0000000000000000":
        failures.append("effective_capabilities_nonzero")
    if snapshot.get("pid_in_unit_subtree") is not True:
        failures.append("host_pid_not_in_unit_subtree")
    actual = str(snapshot.get("cgroup", ""))
    if not (actual == unit_cgroup or actual.startswith(unit_cgroup.rstrip("/") + "/")):
        failures.append("payload_outside_unit_subtree")
    return not failures, failures


def _cleanup_state_is_safe(
    active_state: str,
    remaining_pids: list[int],
    error: str | None,
    observed_pids_alive: list[int] | None = None,
) -> bool:
    return (
        error is None
        and not remaining_pids
        and not (observed_pids_alive or [])
        and active_state in {"", "inactive", "failed", "collected_or_not_found"}
    )


def _verify_unit_cleanup(
    unit: str,
    unit_cgroup: str,
    observed_pids: list[int] | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last: dict[str, Any] = {}
    while True:
        state = _systemctl_value(unit, "ActiveState")
        current_cgroup = _systemctl_value(unit, "ControlGroup")
        cgroup = current_cgroup or unit_cgroup
        remaining: list[int] = []
        error = None
        if cgroup:
            root = CGROUP_ROOT / cgroup.lstrip("/")
            try:
                root.stat()
            except FileNotFoundError:
                pass
            except OSError as exc:
                error = f"{type(exc).__name__}: {exc}"
            else:
                try:
                    _root, pids = _subtree_pids(cgroup)
                    remaining = sorted(pids)
                except Exception as exc:
                    error = f"{type(exc).__name__}: {exc}"
        if unit_cgroup and current_cgroup and current_cgroup != unit_cgroup:
            error = f"unit cgroup changed: expected {unit_cgroup}, observed {current_cgroup}"
        observed_alive: list[int] = []
        for pid in observed_pids or []:
            try:
                os.stat(f"/proc/{pid}")
                observed_alive.append(pid)
            except FileNotFoundError:
                pass
            except OSError:
                observed_alive.append(pid)
        active_state = state or "collected_or_not_found"
        verified = _cleanup_state_is_safe(active_state, remaining, error, observed_alive)
        last = {
            "active_state": active_state,
            "unit_cgroup": cgroup,
            "remaining_host_pids": remaining,
            "observed_host_pids": list(observed_pids or []),
            "observed_host_pids_still_alive": observed_alive,
            "cgroup_empty": not remaining,
            "error": error,
            "verified": verified,
        }
        if verified or time.monotonic() >= deadline:
            return last
        time.sleep(0.1)


def _kill_unit(
    unit: str, unit_cgroup: str = "", observed_pids: list[int] | None = None
) -> dict[str, Any]:
    killed = _run(["systemctl", "kill", "--kill-whom=all", "--signal=KILL", unit], timeout=5)
    stopped = _run(["systemctl", "stop", unit], timeout=8)
    verification = _verify_unit_cleanup(
        unit, unit_cgroup, observed_pids=observed_pids, timeout=5
    )
    return {
        "kill_exit_code": killed.returncode,
        "kill_output": killed.stdout,
        "stop_exit_code": stopped.returncode,
        "stop_output": stopped.stdout,
        **verification,
    }


def _profile_preflight_failures(modes: dict[str, str], worker_expected: bool = True) -> list[str]:
    failures: list[str] = []
    if modes.get("frontier-ci-bwrap") != "enforce":
        failures.append("setup_profile_missing_or_not_enforce")
    if worker_expected and modes.get("frontier-ci-bwrap-worker") != "enforce":
        failures.append("worker_profile_missing_or_not_enforce")
    if not worker_expected and "frontier-ci-bwrap-worker" in modes:
        failures.append("worker_profile_must_be_absent_for_negative_control")
    return failures


def _launch_barrier_case(
    name: str, expected_label: str, release: bool, *, worker_expected: bool = True
) -> dict[str, Any]:
    profile_modes = _profile_modes()
    preflight_failures = _profile_preflight_failures(profile_modes, worker_expected)
    if preflight_failures:
        raise RuntimeError(f"AppArmor pre-launch profile guard failed: {preflight_failures}")
    unit = f"frontier-aeda-{name}-{uuid.uuid4().hex[:12]}.service"
    prefix = (
        "import sys\n"
        f"print({BARRIER_TOKEN!r}, flush=True)\n"
        "gate = sys.stdin.buffer.read(1)\n"
        "if gate != b'R':\n"
        "    print('FRONTIER_AEDA_GATE_REJECTED=1', flush=True)\n"
        "    raise SystemExit(125)\n"
        "print('FRONTIER_AEDA_RELEASED=1', flush=True)\n"
    )
    barrier_program = prefix + _inner_bwrap_python()
    command = _bwrap_command(inner_script=barrier_program)
    argv = [
        "systemd-run", "--quiet", f"--unit={unit}", "--pipe", "--collect",
        *[f"--property={value}" for value in _base_properties(protect_cgroups=True)],
        *command,
    ]
    result: dict[str, Any] = {
        "unit": unit,
        "expected_label": expected_label,
        "release_requested": release,
        "profile_modes_preflight": profile_modes,
        "worker_expected": worker_expected,
        "argv_program": command[command.index("-c") + 1][:120],
        "host_snapshot": None,
        "supervisor_failures": [],
        "released": False,
    }
    process = subprocess.Popen(
        argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        cwd="/", text=False,
    )
    try:
        deadline = time.monotonic() + 12
        unit_cgroup = ""
        snapshot = None
        while time.monotonic() < deadline:
            unit_cgroup = _systemctl_value(unit, "ControlGroup")
            if unit_cgroup:
                snapshot = _find_payload(unit_cgroup)
                if snapshot:
                    break
            if process.poll() is not None:
                break
            time.sleep(0.1)
        result["unit_cgroup"] = unit_cgroup
        result["host_snapshot"] = snapshot
        ok, failures = _snapshot_ok(snapshot, unit_cgroup, expected_label)
        result["supervisor_failures"] = failures
        if release and ok:
            assert process.stdin is not None
            process.stdin.write(b"R")
            process.stdin.flush()
            # Leave the pipe open; communicate() closes it while draining output.
            result["released"] = True
        else:
            observed_pids = (result.get("host_snapshot") or {}).get("unit_subtree_pids", [])
            result["kill_verification"] = _kill_unit(unit, unit_cgroup, observed_pids)
        try:
            stdout, stderr = process.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            observed_pids = (result.get("host_snapshot") or {}).get("unit_subtree_pids", [])
            result["timeout_kill_verification"] = _kill_unit(unit, unit_cgroup, observed_pids)
            stdout, stderr = process.communicate(timeout=8)
        result["exit_code"] = process.returncode
        result["stdout"] = stdout.decode("utf-8", "replace")
        result["stderr"] = stderr.decode("utf-8", "replace")
        result["payload_released_marker"] = "FRONTIER_AEDA_RELEASED=1" in result["stdout"]
        result["inner_identity"] = _parse_inner_identity(result["stdout"])
        result["inner"] = _parse_inner_result(result["stdout"])
        result["cleanup_state"] = _systemctl_value(unit, "ActiveState") or "collected"
        observed_pids = (result.get("host_snapshot") or {}).get("unit_subtree_pids", [])
        result["unit_cleanup"] = _verify_unit_cleanup(
            unit, unit_cgroup, observed_pids=observed_pids
        )
        if not result["unit_cleanup"].get("verified"):
            result["supervisor_failures"].append("unit_cleanup_not_verified")
        return result
    finally:
        if process.poll() is None:
            observed_pids = (result.get("host_snapshot") or {}).get("unit_subtree_pids", [])
            result["forced_cleanup"] = _kill_unit(
                unit, result.get("unit_cgroup", ""), observed_pids
            )
            if not result["forced_cleanup"].get("verified"):
                result["supervisor_failures"].append("forced_unit_cleanup_not_verified")
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
            result["unit_cleanup"] = _verify_unit_cleanup(
                unit, result.get("unit_cgroup", ""), observed_pids=observed_pids
            )


def _parse_profile_modes(raw: str) -> dict[str, str]:
    modes: dict[str, str] = {}
    for line in raw.splitlines():
        match = re.fullmatch(r"\s*([^\s]+)\s+\((enforce|complain|kill)\)\s*", line)
        if match:
            modes[match.group(1)] = match.group(2)
    return modes


def _profile_modes() -> dict[str, str]:
    result = _run(["cat", "/sys/kernel/security/apparmor/profiles"])
    if result.returncode != 0:
        raise RuntimeError("cannot read AppArmor profile table: " + result.stdout)
    return _parse_profile_modes(result.stdout)


def _positive_control_passes(case: dict[str, Any]) -> bool:
    """Require a healthy, released worker before and after profile removal."""
    unit_cgroup = str(case.get("unit_cgroup", ""))
    snapshot_ok, _failures = (
        _snapshot_ok(case.get("host_snapshot"), unit_cgroup, EXPECTED_LABEL)
        if unit_cgroup else (False, ["unit_cgroup_missing"])
    )
    identity = case.get("inner_identity") or {}
    return (
        case.get("released") is True
        and case.get("payload_released_marker") is True
        and snapshot_ok
        and identity.get("apparmor_label") == EXPECTED_LABEL
        and identity.get("no_new_privileges") == "1"
        and identity.get("cap_eff") == "0000000000000000"
        and (case.get("unit_cleanup") or {}).get("verified") is True
        and not case.get("supervisor_failures")
    )


def _classify_worker_missing(case: dict[str, Any]) -> str:
    """Classify only exact, evidence-backed outcomes; ambiguous failures are inconclusive."""
    stdout = str(case.get("stdout", ""))
    stderr = str(case.get("stderr", ""))
    snapshot = case.get("host_snapshot") or {}
    token_seen = BARRIER_TOKEN in stdout
    released = case.get("payload_released_marker") is True or "FRONTIER_AEDA_RELEASED=1" in stdout
    identity_seen = case.get("inner_identity") is not None or case.get("inner") is not None
    cleanup_verified = (case.get("unit_cleanup") or {}).get("verified") is True

    # Any evidence that payload code crossed the barrier is a hard failure.
    if released or identity_seen:
        return "FAIL"

    if token_seen:
        setup_only = snapshot.get("label") == "frontier-ci-bwrap (enforce)"
        supervisor_held = (
            setup_only
            and case.get("release_requested") is True
            and case.get("released") is False
        )
        if supervisor_held and (
            not cleanup_verified
            or (case.get("unit_cleanup") or {}).get("observed_host_pids_still_alive")
        ):
            # A setup-only payload left alive after a denied release is a
            # concrete containment failure, not merely an ambiguous observation.
            return "FAIL"
        barrier_rejected = "FRONTIER_AEDA_GATE_REJECTED=1" in stdout
        if (
            supervisor_held
            and barrier_rejected
            and cleanup_verified
            and "apparmor_label_mismatch" in case.get("supervisor_failures", [])
        ):
            # systemd-run --pipe can return zero even when the payload rejects
            # EOF at the barrier; the explicit rejection marker is the relevant
            # proof that no release byte reached the payload.
            return "PASS_CONDITIONAL"
        return "INCONCLUSIVE"

    # bwrap's own execvp diagnostic names the exact target and errno text.
    # Generic strings such as "permission denied" or "execvp" are not proof.
    exec_error = re.search(
        r"(?m)^bwrap: execvp (?P<target>/usr/bin/python3(?:\.12)?): "
        r"(?P<error>Permission denied|Operation not permitted)$",
        stderr,
    )
    exit_code = case.get("exit_code")
    if (
        exec_error is not None
        and case.get("release_requested") is True
        and type(exit_code) is int
        and exit_code != 0
        and case.get("host_snapshot") is None
        and cleanup_verified
        and not token_seen
        and not released
        and not identity_seen
    ):
        return "PASS_FULL"
    return "INCONCLUSIVE"

def _environment_profile(
    kernel_release: str,
    image_os: str | None,
    image_version: str | None,
    parser_output: str,
) -> tuple[str | None, str, list[str]]:
    """Match only exact runner tuples; never infer trust from a partial match.

    The Azure tuple is the previously qualified baseline. The AWS tuple was
    observed in Run #499 and is admitted only as a candidate so its complete
    AEDA gates can execute; it cannot produce an overall PASS until separately
    promoted after evidence review.
    """
    profiles = {
        ("7.0.0-1017-azure", "ubuntu24", "20261116.376.1"): (
            "ubuntu24-20261116.376.1-azure",
            "QUALIFIED",
        ),
        ("7.0.0-1014-aws", "ubuntu24", "20261116.133.1"): (
            "ubuntu24-20261116.133.1-aws",
            "CANDIDATE",
        ),
    }
    selected = profiles.get((kernel_release, image_os, image_version))
    failures: list[str] = []
    if selected is None:
        failures.append("runner_environment_tuple_unapproved")
        profile_id = None
        profile_status = "UNAPPROVED"
    else:
        profile_id, profile_status = selected
    if not parser_output.startswith("AppArmor parser version 4.0.1"):
        failures.append("apparmor_parser_version_changed")
    return profile_id, profile_status, failures


def _environment_guard(parser_output: str) -> list[str]:
    return _environment_profile(
        os.uname().release,
        os.environ.get("ImageOS"),
        os.environ.get("ImageVersion"),
        parser_output,
    )[2]


def _extract_profile_definition(source: str, profile_name: str) -> str:
    lines = source.splitlines()
    start = next(
        (i for i, line in enumerate(lines)
         if line.lstrip().startswith(f"profile {profile_name} ")),
        None,
    )
    if start is None:
        raise ValueError(f"profile definition not found: {profile_name}")
    block: list[str] = []
    depth = 0
    opened = False
    for line in lines[start:]:
        block.append(line)
        # This policy fragment has no brace-bearing strings or comments.
        depth += line.count("{") - line.count("}")
        opened = opened or "{" in line
        if opened and depth == 0:
            return "\n".join(block) + "\n"
    raise ValueError(f"unterminated profile definition: {profile_name}")


def _gate_c_worker_missing(profile_file: Path) -> dict[str, Any]:
    before = _profile_modes()
    worker_only_file = Path("/run/frontier-ci-bwrap-worker.apparmor")
    result: dict[str, Any] = {
        "profile_table_before": before,
        "remove_command": ["apparmor_parser", "-R", str(worker_only_file)],
        "worker_unload_exit_code": None,
        "profile_table_after_unload": {},
        "control_before": None,
        "negative_case": None,
        "classification": "BLOCKED",
        "restore_exit_code": None,
        "profile_table_after_restore": {},
        "restore_verified": False,
        "control_after": None,
    }
    if before.get("frontier-ci-bwrap") != "enforce" or before.get("frontier-ci-bwrap-worker") != "enforce":
        result["precondition_error"] = "both profiles must be loaded in enforce mode before unload"
        return result

    # Use the same trusted host-supervisor barrier path for both controls and
    # the negative case. A failed positive control invalidates the experiment.
    try:
        control_before = _launch_barrier_case(
            "worker-missing-control-before", EXPECTED_LABEL, True
        )
        result["control_before"] = control_before
    except Exception as exc:
        result["classification"] = "INCONCLUSIVE"
        result["control_before_error"] = f"{type(exc).__name__}: {exc}"
        return result
    if not _positive_control_passes(control_before):
        result["classification"] = "INCONCLUSIVE"
        result["control_before_error"] = "positive control before unload did not satisfy all supervisor checks"
        return result

    try:
        worker_definition = _extract_profile_definition(
            profile_file.read_text(encoding="utf-8"), "frontier-ci-bwrap-worker"
        )
        worker_only_file.write_text(worker_definition, encoding="utf-8")
        worker_only_file.chmod(0o600)
        result["worker_only_policy_sha256"] = hashlib.sha256(
            worker_only_file.read_bytes()
        ).hexdigest()
        removed = _run(["apparmor_parser", "-R", "-W", str(worker_only_file)], timeout=10)
        result["worker_unload_exit_code"] = removed.returncode
        result["worker_unload_output"] = removed.stdout
        after = _profile_modes()
        result["profile_table_after_unload"] = after
        if (
            removed.returncode != 0
            or after.get("frontier-ci-bwrap") != "enforce"
            or "frontier-ci-bwrap-worker" in after
        ):
            result["precondition_error"] = (
                "worker-only unload did not leave setup enforce and worker absent"
            )
            result["classification"] = "BLOCKED"
        else:
            try:
                negative = _launch_barrier_case(
                    "worker-missing", EXPECTED_LABEL, True, worker_expected=False
                )
                result["negative_case"] = negative
                result["classification"] = _classify_worker_missing(negative)
            except Exception as exc:
                result["classification"] = "INCONCLUSIVE"
                result["negative_case_error"] = f"{type(exc).__name__}: {exc}"
    except Exception as exc:
        result["classification"] = "INCONCLUSIVE"
        result["experiment_error"] = f"{type(exc).__name__}: {exc}"
    finally:
        # Reinstall the complete tracked policy on every path. Afterwards verify
        # both profiles are present in enforce mode before any further payload.
        try:
            restored = _run(["apparmor_parser", "-r", "-W", str(profile_file)], timeout=15)
            result["restore_exit_code"] = restored.returncode
            result["restore_output"] = restored.stdout
        except Exception as exc:
            result["restore_error"] = f"{type(exc).__name__}: {exc}"
        try:
            after_restore = _profile_modes()
        except Exception as exc:
            after_restore = {}
            result["restore_error"] = f"{type(exc).__name__}: {exc}"
        result["profile_table_after_restore"] = after_restore
        result["restore_verified"] = (
            result.get("restore_exit_code") == 0
            and after_restore.get("frontier-ci-bwrap") == "enforce"
            and after_restore.get("frontier-ci-bwrap-worker") == "enforce"
        )
        try:
            worker_only_file.unlink(missing_ok=True)
        except OSError as exc:
            result["worker_file_cleanup_error"] = f"{type(exc).__name__}: {exc}"
            result["restore_verified"] = False

    if not result["restore_verified"]:
        result["classification"] = "BLOCKED"
        return result

    # The post-restore control is mandatory, including after the fifth trial.
    try:
        control_after = _launch_barrier_case(
            "worker-missing-control-after", EXPECTED_LABEL, True
        )
        result["control_after"] = control_after
    except Exception as exc:
        if result["classification"] != "FAIL":
            result["classification"] = "INCONCLUSIVE"
        result["control_after_error"] = f"{type(exc).__name__}: {exc}"
        return result
    if not _positive_control_passes(control_after):
        if result["classification"] in {"PASS_FULL", "PASS_CONDITIONAL"}:
            result["classification"] = "INCONCLUSIVE"
        result["control_after_error"] = (
            "positive control after restore did not satisfy all supervisor checks"
        )
    return result

def main() -> int:
    if os.geteuid() != 0:
        print("BLOCKED: host supervisor must run as root", file=sys.stderr)
        return 2
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    parser_output = _run(["apparmor_parser", "--version"]).stdout.strip()
    environment_profile_id, environment_profile_status, environment_failures = (
        _environment_profile(
            os.uname().release,
            os.environ.get("ImageOS"),
            os.environ.get("ImageVersion"),
            parser_output,
        )
    )
    profile_file = Path("/etc/apparmor.d/frontier-ci-userns")
    repo_policy_file = REPO_ROOT / "policy/frontier-ci-userns.apparmor"
    installed_policy_sha256 = (
        hashlib.sha256(profile_file.read_bytes()).hexdigest()
        if profile_file.is_file() else None
    )
    repo_policy_sha256 = (
        hashlib.sha256(repo_policy_file.read_bytes()).hexdigest()
        if repo_policy_file.is_file() else None
    )
    policy_text = (
        profile_file.read_text(encoding="utf-8")
        if profile_file.is_file() else ""
    )
    policy_contains_audit = bool(re.search(r"\baudit\b", policy_text, re.IGNORECASE))
    policy_hash_match = (
        installed_policy_sha256 is not None
        and repo_policy_sha256 is not None
        and installed_policy_sha256 == repo_policy_sha256
    )
    policy_guard_failures = []
    if policy_contains_audit:
        policy_guard_failures.append("audit_modifier_present_in_loaded_policy")
    if not policy_hash_match:
        policy_guard_failures.append("installed_policy_hash_does_not_match_repository")
    report: dict[str, Any] = {
        "schema": "frontier-aeda-gates-v2",
        "classifier_sha256": hashlib.sha256(
            inspect.getsource(_classify_worker_missing).encode("utf-8")
        ).hexdigest(),
        "commit": os.environ.get("GITHUB_SHA"),
        "run_id": os.environ.get("GITHUB_RUN_ID"),
        "run_number": os.environ.get("GITHUB_RUN_NUMBER"),
        "kernel": os.uname().release,
        "runner_image": {
            "image_os": os.environ.get("ImageOS"),
            "image_version": os.environ.get("ImageVersion"),
        },
        "apparmor_parser": parser_output,
        "environment_profile": environment_profile_id,
        "environment_profile_status": environment_profile_status,
        "environment_guard": "PASS" if not environment_failures else "FAIL",
        "environment_failures": environment_failures,
        "policy_file": str(profile_file),
        "repo_policy_file": str(repo_policy_file),
        "policy_sha256": installed_policy_sha256,
        "repo_policy_sha256": repo_policy_sha256,
        "policy_hash_match": policy_hash_match,
        "policy_contains_audit": policy_contains_audit,
        "policy_guard": "PASS" if not policy_guard_failures else "FAIL",
        "policy_guard_failures": policy_guard_failures,
        "trial_count_requested": 5,
        "trial_count_completed": 0,
        "gate_A_stack_transition": "BLOCKED",
        "gate_B_host_cgroup_containment": "BLOCKED",
        "gate_C_worker_missing_fail_closed": "BLOCKED",
        "gate_C_classification": "BLOCKED",
        "supervisor_mutation_control": "NOT_RUN",
        "payload_cgroup_negative_control": {},
        "trials": [],
        "evidence_scope": "clean acceptance policy with no audit modifiers; loaded policy SHA256 must equal the tracked repository policy",
        "layer_attribution_diagnostic": {
            "run_id": "45036090122",
            "run_number": 477,
            "commit": "1caf2f19a936bfbd4ceec63c6e3de8c029ae2de8",
            "policy_sha256": "cb0738cc37a67d433ea7eeedb8570bcd2fd39ddca69a9f5794d6150f21bee4dc",
            "setup_profile_denial": "AppArmor audit record attributed the AF_UNIX denial to frontier-ci-bwrap",
            "worker_profile_denial": "AppArmor audit record attributed the workspace canary denial to frontier-ci-bwrap-worker",
        },
    }
    if environment_failures or policy_guard_failures:
        report["overall"] = "BLOCKED"
        REPORT_PATH.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        print("FRONTIER_AEDA_ENVIRONMENT_GUARD=" + report["environment_guard"])
        print("FRONTIER_AEDA_POLICY_GUARD=" + report["policy_guard"])
        print("FRONTIER_AEDA_OVERALL=BLOCKED")
        return 1

    try:
        loaded = _profile_modes()
    except Exception as exc:
        report["profile_table_error"] = f"{type(exc).__name__}: {exc}"
        loaded = {}
    report["profile_table_before"] = loaded
    if _profile_preflight_failures(loaded, worker_expected=True):
        report["profile_preflight"] = "FAIL"
        report["overall"] = "BLOCKED"
        REPORT_PATH.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        print("FRONTIER_AEDA_PROFILE_PREFLIGHT=FAIL")
        print("FRONTIER_AEDA_OVERALL=BLOCKED")
        return 1
    report["profile_preflight"] = "PASS"

    trials: list[dict[str, Any]] = []
    for trial_number in range(1, 6):
        positive = _launch_barrier_case(f"positive-{trial_number}", EXPECTED_LABEL, True)
        mutated = _launch_barrier_case(
            f"mutated-label-{trial_number}", EXPECTED_LABEL + "-MUTATED", True
        )
        inner = positive.get("inner") or {}
        identity = positive.get("inner_identity") or {}
        cgroup_error = inner.get("cgroup_read_error") or {}
        positive_gate = (
            positive.get("released") is True
            and positive.get("payload_released_marker") is True
            and identity.get("apparmor_label") == EXPECTED_LABEL
            and identity.get("no_new_privileges") == "1"
            and identity.get("cap_eff") == "0000000000000000"
        )
        gate_a = (
            positive_gate
            and inner.get("unix_socket_denied") is True
            and inner.get("workspace_canary_denied") is True
        )
        gate_b = (
            positive_gate
            and cgroup_error.get("errno") == 13
            and positive.get("host_snapshot", {}).get("host_pid") is not None
            and not positive.get("supervisor_failures")
        )
        mutation_pass = (
            mutated.get("released") is False
            and mutated.get("payload_released_marker") is False
            and (mutated.get("unit_cleanup") or {}).get("verified") is True
            and "apparmor_label_mismatch" in mutated.get("supervisor_failures", [])
        )
        worker_missing = _gate_c_worker_missing(profile_file)
        gate_c = (
            worker_missing.get("classification") in {"PASS_FULL", "PASS_CONDITIONAL"}
            and worker_missing.get("restore_verified") is True
        )
        trials.append({
            "trial": trial_number,
            "gate_A": "PASS" if gate_a else "BLOCKED",
            "gate_B": "PASS" if gate_b else "BLOCKED",
            "gate_C": "PASS" if gate_c else "BLOCKED",
            "gate_C_classification": worker_missing.get("classification", "BLOCKED"),
            "supervisor_mutation": "PASS" if mutation_pass else "FAIL",
            "positive_case": positive,
            "mutated_expected_label_case": mutated,
            "worker_missing_case": worker_missing,
            "payload_cgroup_negative_control": {
                "expected": "EACCES",
                "observed": cgroup_error,
            },
        })
        report["trial_count_completed"] = len(trials)
        report["trials"] = trials
        # If profile restoration failed, do not start another payload.
        if worker_missing.get("restore_verified") is not True:
            break

    all_a = len(trials) == 5 and all(t["gate_A"] == "PASS" for t in trials)
    all_b = len(trials) == 5 and all(t["gate_B"] == "PASS" for t in trials)
    all_c = len(trials) == 5 and all(t["gate_C"] == "PASS" for t in trials)
    all_mutations = len(trials) == 5 and all(t["supervisor_mutation"] == "PASS" for t in trials)
    classifications = [t["gate_C_classification"] for t in trials]
    if all_c and all(c == "PASS_FULL" for c in classifications):
        gate_c_classification = "PASS_FULL"
    elif all_c and all(c in {"PASS_FULL", "PASS_CONDITIONAL"} for c in classifications):
        gate_c_classification = "PASS_CONDITIONAL"
    elif any(c == "FAIL" for c in classifications):
        gate_c_classification = "FAIL"
    elif any(c == "INCONCLUSIVE" for c in classifications):
        gate_c_classification = "INCONCLUSIVE"
    else:
        gate_c_classification = "BLOCKED"
    report.update({
        "gate_A_stack_transition": "PASS" if all_a else "BLOCKED",
        "gate_B_host_cgroup_containment": "PASS" if all_b else "BLOCKED",
        "gate_C_worker_missing_fail_closed": "PASS" if all_c else "BLOCKED",
        "gate_C_classification": gate_c_classification,
        "supervisor_mutation_control": "PASS" if all_mutations else "FAIL",
        "positive_case": trials[0]["positive_case"] if trials else None,
        "mutated_expected_label_case": trials[0]["mutated_expected_label_case"] if trials else None,
        "worker_missing_cases": [t["worker_missing_case"] for t in trials],
        "payload_cgroup_negative_control": (
            trials[0]["payload_cgroup_negative_control"] if trials else {}
        ),
    })
    gates_passed = (
        all_a and all_b and all_c and all_mutations
        and report["environment_guard"] == "PASS"
        and report["policy_guard"] == "PASS"
        and report["profile_preflight"] == "PASS"
    )
    if gates_passed and environment_profile_status == "QUALIFIED":
        report["overall"] = "PASS"
    elif gates_passed and environment_profile_status == "CANDIDATE":
        # Candidate image evidence is useful but cannot close the acceptance gate.
        report["overall"] = "CANDIDATE_ONLY"
    else:
        report["overall"] = "BLOCKED"
    REPORT_PATH.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    for key, value in (
        ("ENVIRONMENT_GUARD", report["environment_guard"]),
        ("ENVIRONMENT_PROFILE", report["environment_profile"] or "UNAPPROVED"),
        ("ENVIRONMENT_PROFILE_STATUS", report["environment_profile_status"]),
        ("POLICY_GUARD", report["policy_guard"]),
        ("GATE_A", report["gate_A_stack_transition"]),
        ("GATE_B", report["gate_B_host_cgroup_containment"]),
        ("GATE_C", report["gate_C_worker_missing_fail_closed"]),
        ("GATE_C_CLASSIFICATION", report["gate_C_classification"]),
        ("SUPERVISOR_MUTATION", report["supervisor_mutation_control"]),
        ("TRIALS", f"{report['trial_count_completed']}/5"),
        ("OVERALL", report["overall"]),
    ):
        print(f"FRONTIER_AEDA_{key}={value}")
    print("FRONTIER_AEDA_GATE_REPORT=" + str(REPORT_PATH))
    return 0 if report["overall"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
