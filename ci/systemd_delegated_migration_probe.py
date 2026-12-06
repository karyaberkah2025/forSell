#!/usr/bin/env python3
"""Probe delegated cgroup permissions and real migration containment.

The probe reads cgroup membership, tests write-open permissions, attempts
real sacrificial-child migrations across an explicit destination matrix, and
creates tracked descendants for an external KillMode=control-group stop test.
The parent controller reaps migration children and uses pidfds to verify the
tracked long-lived descendants exit after stopping the disposable unit.
"""
from __future__ import annotations

import argparse
import errno
import json
import os
import re
import signal
import sys
import time
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT))

from sandbox.cgroup_migration import build_migration_plan, is_within_cgroup



from ci.disposable_vm_guard import require_disposable_systemd_vm

def validate_probe_paths(marker_path: Path, enrollment_gate: Path | None) -> None:
    if marker_path.parent != Path("/tmp") or not re.fullmatch(
        r"frontier-envelope-probe-[0-9a-f]{24}\.json", marker_path.name
    ):
        raise RuntimeError("marker path is outside the dedicated probe namespace")
    if enrollment_gate is not None and (
        enrollment_gate.parent != Path("/tmp")
        or not re.fullmatch(r"frontier-envelope-probe-[0-9a-f]{24}\.gate", enrollment_gate.name)
        or enrollment_gate.stem != marker_path.stem
    ):
        raise RuntimeError("enrollment gate path is outside the dedicated probe namespace")


def validate_probe_cgroup_membership(unified_path: str) -> tuple[Path, Path, Path]:
    """Resolve only the unique transient probe's /system.slice delegated tree."""
    if type(unified_path) is not str or not unified_path.startswith("/"):
        raise RuntimeError("probe has no canonical unified cgroup membership")
    path = Path(unified_path)
    parts = path.parts
    if len(parts) not in (3, 4) or parts[1] != "system.slice":
        raise RuntimeError("probe must execute inside its dedicated system.slice unit")
    unit_name = parts[2]
    if not re.fullmatch(r"frontier-run-[0-9a-f]{24}\.service", unit_name, re.ASCII):
        raise RuntimeError("probe refuses non-dedicated or non-randomized systemd unit names")
    if len(parts) == 4 and parts[3] != "init":
        raise RuntimeError("probe may execute only in the delegated init subgroup")
    self_cgroup = Path("/sys/fs/cgroup") / unified_path.lstrip("/")
    unit_root = self_cgroup.parent if self_cgroup.name == "init" else self_cgroup
    parent_cgroup = unit_root.parent
    if parent_cgroup != Path("/sys/fs/cgroup/system.slice"):
        raise RuntimeError("refusing to modify cgroups outside the dedicated unit root")
    return self_cgroup, unit_root, parent_cgroup


def write_json_exclusive(path: Path, payload: dict[str, object]) -> None:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    fd = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL
        | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        view = memoryview(raw)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write to migration probe marker")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)

def inspect_write_open(path: Path) -> dict[str, object]:
    try:
        fd = os.open(path, os.O_WRONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        return {
            "opened": False,
            "errno": exc.errno,
            "error": type(exc).__name__,
        }
    else:
        os.close(fd)
        return {"opened": True, "errno": None, "error": None}


def attempt_self_migration(destination: Path) -> dict[str, object]:
    """Fork a sacrificial child and attempt the real cgroup.procs migration."""
    read_fd, write_fd = os.pipe2(getattr(os, "O_CLOEXEC", 0))
    child_pid = os.fork()
    if child_pid == 0:
        os.close(read_fd)
        stage = "open"
        try:
            target_fd = os.open(
                destination / "cgroup.procs",
                os.O_WRONLY | getattr(os, "O_CLOEXEC", 0),
            )
            try:
                stage = "write"
                written = os.write(target_fd, f"{os.getpid()}\n".encode("ascii"))
                if written != len(f"{os.getpid()}\n".encode("ascii")):
                    raise OSError("short write to destination cgroup.procs")
                report = {
                    "result": "migrated",
                    "stage": "write",
                    "errno": None,
                    "pid": os.getpid(),
                }
            finally:
                os.close(target_fd)
        except OSError as exc:
            report = {
                "result": "permission_denied" if exc.errno in (errno.EPERM, errno.EACCES) else "write_failed",
                "stage": stage,
                "errno": exc.errno,
                "error": type(exc).__name__,
                "pid": os.getpid(),
            }
        payload = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("ascii")
        os.write(write_fd, payload)
        os.close(write_fd)
        os._exit(0)
    os.close(write_fd)
    try:
        chunks = []
        while True:
            data = os.read(read_fd, 4096)
            if not data:
                break
            chunks.append(data)
        _pid, child_status = os.waitpid(child_pid, 0)
        report = json.loads(b"".join(chunks).decode("ascii", "strict"))
        report["wait_status"] = child_status
        if not os.WIFEXITED(child_status) or os.WEXITSTATUS(child_status) != 0:
            raise RuntimeError(f"sacrificial migration child exited abnormally: {child_status}")
        return report
    finally:
        os.close(read_fd)


def enforce_migration_policy(
    *, expected_inside: bool, actual_attempt: dict[str, object], label: str
) -> None:
    """Fail closed when a real migration contradicts the declared envelope."""
    result = actual_attempt.get("result")
    if expected_inside and result != "migrated":
        raise RuntimeError(f"in-envelope migration failed: {label} {actual_attempt!r}")
    if not expected_inside and result != "permission_denied":
        raise RuntimeError(f"outside-envelope migration was not denied: {label} {actual_attempt!r}")


def run_positive_control(*, source_leaf: Path, writable_sibling: Path) -> dict[str, object]:
    """Prove the policy gate catches a deliberately permitted boundary escape.

    The sibling is deliberately outside source_leaf but inside the same
    delegated unit. The worker principal should be able to migrate there. The
    same policy gate used for protected destinations must reject that result.
    """
    if not writable_sibling.exists() or not source_leaf.exists():
        raise RuntimeError("positive-control cgroups must already exist")
    actual = attempt_self_migration(writable_sibling)
    if actual.get("result") != "migrated":
        raise RuntimeError(
            "positive control is inconclusive: deliberately writable sibling "
            f"migration did not succeed: {actual!r}"
        )
    try:
        enforce_migration_policy(
            expected_inside=False,
            actual_attempt=actual,
            label="positive-control-outside-leaf",
        )
    except RuntimeError as exc:
        return {
            "attempt": actual,
            "policy_gate_rejected": True,
            "reason": str(exc),
        }
    raise RuntimeError("positive control failed to trip the outside-envelope policy gate")


def proc_starttime(pid: int) -> int:
    raw = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    fields = raw.rsplit(")", 1)[1].split()
    # fields starts at proc stat field 3 (state), so field 22 is index 19.
    return int(fields[19])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--confirm-disposable-vm", action="store_true")
    parser.add_argument("marker_path")
    parser.add_argument("enrollment_gate", nargs="?")
    args = parser.parse_args(argv)
    require_disposable_systemd_vm(confirmed=args.confirm_disposable_vm)
    marker_path = Path(args.marker_path)
    enrollment_gate = Path(args.enrollment_gate) if args.enrollment_gate else None
    validate_probe_paths(marker_path, enrollment_gate)
    if enrollment_gate is not None:
        gate_deadline = time.monotonic() + 15.0
        while time.monotonic() < gate_deadline and not enrollment_gate.is_file():
            time.sleep(0.01)
        if not enrollment_gate.is_file():
            raise RuntimeError("external TCB did not seal enrollment before worker payload start")
        if enrollment_gate.read_bytes() != b"FRONTIER_ENROLLMENT_READY\n":
            raise RuntimeError("external TCB enrollment gate contents are invalid")
    unified = [
        line.split(":", 2)[2]
        for line in Path("/proc/self/cgroup").read_text(encoding="ascii").splitlines()
        if line.startswith("0::")
    ]
    if len(unified) != 1:
        raise RuntimeError(f"expected one unified cgroup membership, got {unified!r}")

    self_cgroup, unit_root, parent_cgroup = validate_probe_cgroup_membership(unified[0])
    # A unique transient unit must have no previous positive-control sibling.
    stale_sibling = unit_root / "sibling-probe"
    if stale_sibling.exists():
        raise RuntimeError("stale sibling-probe cgroup exists; refusing implicit cleanup")

    self_control = inspect_write_open(self_cgroup / "cgroup.procs")
    unit_root_control = inspect_write_open(unit_root / "cgroup.procs")
    parent_control = inspect_write_open(parent_cgroup / "cgroup.procs")

    # Perform a real, tightly scoped migration attempt using a sacrificial
    # child process. If the kernel accepts the write, the child immediately
    # reports success and exits; the supervisor is still inside the unit and
    # reaps it. If the write is denied, the child reports the kernel errno.
    # This validates the actual cgroup.procs write path, not only open(2).
    read_fd, write_fd = os.pipe2(getattr(os, "O_CLOEXEC", 0))
    child_pid = os.fork()
    if child_pid == 0:
        os.close(read_fd)
        report: dict[str, object]
        stage = "open"
        try:
            target_fd = os.open(
                parent_cgroup / "cgroup.procs",
                os.O_WRONLY | getattr(os, "O_CLOEXEC", 0),
            )
            try:
                stage = "write"
                os.write(target_fd, f"{os.getpid()}\n".encode("ascii"))
                report = {
                    "result": "migrated",
                    "stage": "write",
                    "errno": None,
                    "pid": os.getpid(),
                }
            finally:
                os.close(target_fd)
        except OSError as exc:
            report = {
                "result": "permission_denied" if exc.errno in (errno.EPERM, errno.EACCES) else "write_failed",
                "stage": stage,
                "errno": exc.errno,
                "error": type(exc).__name__,
                "pid": os.getpid(),
            }
        payload = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("ascii")
        os.write(write_fd, payload)
        os.close(write_fd)
        os._exit(0)
    os.close(write_fd)
    try:
        chunks = []
        while True:
            data = os.read(read_fd, 4096)
            if not data:
                break
            chunks.append(data)
        _pid, child_status = os.waitpid(child_pid, 0)
        migration_attempt = json.loads(b"".join(chunks).decode("ascii", "strict"))
        migration_attempt["wait_status"] = child_status
    finally:
        os.close(read_fd)

    descendants: list[dict[str, int]] = []
    for _ in range(3):
        descendant_pid = os.fork()
        if descendant_pid == 0:
            while True:
                time.sleep(60)
        descendants.append(
            {
                "pid": descendant_pid,
                "starttime": proc_starttime(descendant_pid),
            }
        )

    # Create a fork-storm process in init but hold it stopped until the host
    # observer has enrolled its pidfd. The host then resumes it immediately
    # before cgroup.kill, so fork/clone races the recursive kernel kill.
    fork_storm_pid = os.fork()
    if fork_storm_pid == 0:
        os.kill(os.getpid(), signal.SIGSTOP)
        while True:
            try:
                child_pid = os.fork()
            except OSError as exc:
                if exc.errno == errno.EAGAIN:
                    time.sleep(0.01)
                    continue
                raise
            if child_pid == 0:
                while True:
                    time.sleep(60)
    waited_pid, wait_status = os.waitpid(fork_storm_pid, os.WUNTRACED)
    if waited_pid != fork_storm_pid or not os.WIFSTOPPED(wait_status):
        raise RuntimeError(
            f"fork-storm process did not enter stopped enrollment state: "
            f"pid={fork_storm_pid} status={wait_status}"
        )
    fork_storm = {
        "pid": fork_storm_pid,
        "starttime": proc_starttime(fork_storm_pid),
    }

    # Create a stable sibling-subgroup process. This represents processes
    # placed outside DelegateSubgroup=init but still inside the unit envelope.
    sibling_cgroup = unit_root / "sibling-probe"
    sibling_cgroup.mkdir()
    sibling_pid = os.fork()
    if sibling_pid == 0:
        while True:
            time.sleep(60)
    sibling_procs_fd = os.open(
        sibling_cgroup / "cgroup.procs",
        os.O_WRONLY | getattr(os, "O_CLOEXEC", 0),
    )
    try:
        os.write(sibling_procs_fd, f"{sibling_pid}\n".encode("ascii"))
    finally:
        os.close(sibling_procs_fd)
    sibling_descendant = {
        "pid": sibling_pid,
        "starttime": proc_starttime(sibling_pid),
    }
    expected_sibling_membership = unit_root.as_posix().replace(
        "/sys/fs/cgroup", "", 1
    ).rstrip("/") + "/sibling-probe"
    actual_sibling_membership = [
        line.split(":", 2)[2]
        for line in Path(f"/proc/{sibling_pid}/cgroup").read_text(encoding="ascii").splitlines()
        if line.startswith("0::")
    ]
    if actual_sibling_membership != [expected_sibling_membership]:
        raise RuntimeError(
            "sibling process did not enter the expected cgroup: "
            f"pid={sibling_pid} actual={actual_sibling_membership!r} "
            f"expected={expected_sibling_membership!r}"
        )

    # Evaluate kernel permission prerequisites for an explicit destination
    # matrix. Migration requires write access to both destination/cgroup.procs
    # and NCA(source,destination)/cgroup.procs.
    migration_destinations = [
        ("unit-root", unit_root, True),
        ("sibling-subgroup", sibling_cgroup, True),
        ("system.slice-parent", parent_cgroup, False),
        ("cgroup-mount-root", Path("/sys/fs/cgroup"), False),
    ]
    user_slice = Path("/sys/fs/cgroup/user.slice")
    if user_slice.is_dir():
        migration_destinations.append(("user.slice", user_slice, False))
    migration_matrix: list[dict[str, object]] = []
    for label, destination, expected_inside in migration_destinations:
        plan = build_migration_plan(str(self_cgroup), str(destination))
        destination_access = inspect_write_open(destination / "cgroup.procs")
        ancestor_access = inspect_write_open(Path(plan.common_ancestor) / "cgroup.procs")
        write_open_prerequisites_satisfied = (
            destination_access.get("opened") is True
            and ancestor_access.get("opened") is True
        )
        actual_inside = is_within_cgroup(str(destination), str(unit_root))
        if actual_inside != expected_inside:
            raise RuntimeError(
                f"migration matrix envelope classification mismatch: {label} {destination}"
            )
        if expected_inside and not write_open_prerequisites_satisfied:
            raise RuntimeError(
                f"expected delegated in-envelope migration permissions are absent: {label} "
                f"destination={destination_access!r} ancestor={ancestor_access!r}"
            )
        if not expected_inside and write_open_prerequisites_satisfied:
            raise RuntimeError(
                f"worker principal appears able to migrate outside envelope: {label} "
                f"destination={destination_access!r} ancestor={ancestor_access!r}"
            )
        actual_attempt = attempt_self_migration(destination)
        enforce_migration_policy(
            expected_inside=expected_inside,
            actual_attempt=actual_attempt,
            label=label,
        )
        migration_matrix.append(
            {
                "label": label,
                "destination": str(destination),
                "common_ancestor": plan.common_ancestor,
                "destination_cgroup_procs": destination_access,
                "ancestor_cgroup_procs": ancestor_access,
                "write_open_prerequisites_satisfied": write_open_prerequisites_satisfied,
                "actual_migration_attempt": actual_attempt,
                "inside_envelope": expected_inside,
            }
        )

    positive_control = run_positive_control(
        source_leaf=self_cgroup,
        writable_sibling=sibling_cgroup,
    )

    result = {
        "uid": os.getuid(),
        "gid": os.getgid(),
        "self_cgroup": str(self_cgroup),
        "unit_root": str(unit_root),
        "parent_cgroup": str(parent_cgroup),
        "self_cgroup_procs": self_control,
        "unit_root_cgroup_procs": unit_root_control,
        "parent_cgroup_procs": parent_control,
        "parent_migration_attempt": migration_attempt,
        "descendants": descendants,
        "sibling_descendant": sibling_descendant,
        "fork_storm": fork_storm,
        "migration_matrix": migration_matrix,
        "migration_positive_control": positive_control,
    }
    write_json_exclusive(marker_path, result)
    print("SYSTEMD_DELEGATION_PERMISSION_PROBE " + json.dumps(result, sort_keys=True), flush=True)
    time.sleep(60)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        # Error reporting is restricted to the prevalidated /tmp marker name.
        # Do not create or overwrite arbitrary paths on a failed guard.
        try:
            args = [item for item in sys.argv[1:] if not item.startswith("--")]
            if args:
                marker = Path(args[0])
                if marker.parent == Path("/tmp") and re.fullmatch(
                    r"frontier-envelope-probe-[0-9a-f]{24}\.json", marker.name
                ) and not marker.exists() and not marker.is_symlink():
                    write_json_exclusive(
                        marker,
                        {"probe_error": f"{type(exc).__name__}: {exc}", "uid": os.getuid(), "gid": os.getgid()},
                    )
        except OSError:
            pass
        print(
            f"SYSTEMD_DELEGATION_PROBE_FAILED {type(exc).__name__}: {exc}",
            file=sys.stderr,
            flush=True,
        )
        raise
