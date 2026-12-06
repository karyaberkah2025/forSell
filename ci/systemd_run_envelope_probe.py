#!/usr/bin/env python3
"""Disposable systemd transient-unit envelope probe for GitHub Actions.

This runs outside the transient unit as the TCB-side test driver. The service
contains only /usr/bin/sleep and is always stopped in a finally block.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import select
import shutil
import signal
import subprocess
import stat
import sys
import tempfile
import time
from dataclasses import asdict, replace
from pathlib import Path

# The script is launched by absolute/relative path from ci/, so explicitly add
# the repository root before importing the shared sandbox proof primitives.
REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT))

from sandbox.cgroup_finalization import PinnedCgroupEntry, kill_cgroup_subtree
from sandbox.run_envelope import (
    RunEnvelopeIdentity,
    RunEnvelopeObservation,
    build_enrollment_record_digest,
    evaluate_run_envelope,
)
from sandbox.tcb_attestation import (
    TcbEnrollmentStore,
    create_enrollment_mac,
    create_observation_mac,
    read_tcb_key_fd,
)

from ci.disposable_vm_guard import require_disposable_systemd_vm



def run(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(args, text=True, capture_output=True, timeout=15)
    if check and result.returncode != 0:
        raise RuntimeError(
            f"command failed rc={result.returncode}: {args!r}\n"
            f"stdout={result.stdout}\nstderr={result.stderr}"
        )
    return result


def props(unit: str) -> dict[str, str]:
    result = run(
        [
            "sudo", "systemctl", "show", unit,
            "--property=InvocationID",
            "--property=ControlGroup",
            "--property=ActiveState",
            "--property=SubState",
            "--property=LoadState",
            "--property=MainPID",
            "--property=Delegate",
            "--property=DelegateSubgroup",
            "--property=KillMode",
            "--property=TasksMax",
            "--property=SuccessExitStatus",
        ]
    )
    return dict(
        line.split("=", 1)
        for line in result.stdout.splitlines()
        if "=" in line
    )


def wait_for(unit: str, predicate, *, seconds: float = 8.0) -> dict[str, str]:
    deadline = time.monotonic() + seconds
    last: dict[str, str] = {}
    while time.monotonic() < deadline:
        last = props(unit)
        if predicate(last):
            return last
        time.sleep(0.1)
    raise RuntimeError(f"systemd unit did not reach expected state: {last!r}")


def read_cgroup_file(root_fd: int, name: str) -> str:
    fd = os.open(
        name,
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        dir_fd=root_fd,
    )
    try:
        chunks = []
        while True:
            data = os.read(fd, 4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks).decode("ascii", "strict")
    finally:
        os.close(fd)


def enumerate_cgroup_processes(root_fd: int) -> dict[str, set[int]]:
    """Recursively snapshot every cgroup.procs file below a pinned unit root."""
    result: dict[str, set[int]] = {}

    def walk(directory_fd: int, relative: str) -> None:
        procs_fd = os.open(
            "cgroup.procs",
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=directory_fd,
        )
        try:
            raw = os.read(procs_fd, 1024 * 1024).decode("ascii", "strict")
        finally:
            os.close(procs_fd)
        result[relative] = {int(value) for value in raw.split()}

        listing_fd = os.open(
            ".",
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0),
            dir_fd=directory_fd,
        )
        try:
            names = os.listdir(listing_fd)
        finally:
            os.close(listing_fd)
        for name in names:
            child_stat = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            if not stat.S_ISDIR(child_stat.st_mode):
                continue
            child_fd = os.open(
                name,
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=directory_fd,
            )
            try:
                child_relative = f"{relative}/{name}" if relative else name
                walk(child_fd, child_relative)
            finally:
                os.close(child_fd)

    walk(root_fd, "")
    return result


def read_open_file(fd: int) -> str:
    os.lseek(fd, 0, os.SEEK_SET)
    chunks = []
    while True:
        data = os.read(fd, 4096)
        if not data:
            break
        chunks.append(data)
    return b"".join(chunks).decode("ascii", "strict")


def parse_unified_cgroup(proc_cgroup_text: str) -> str:
    """Return the kernel cgroup-v2 membership path, not a mount filesystem path."""
    rows = [
        line.split(":", 2)[2]
        for line in proc_cgroup_text.splitlines()
        if line.startswith("0::")
    ]
    if len(rows) != 1:
        raise ValueError(f"expected one unified cgroup-v2 membership row, got {rows!r}")
    value = rows[0]
    if not value.startswith("/") or any(part in (".", "..") for part in value.split("/")):
        raise ValueError(f"non-canonical unified cgroup membership: {value!r}")
    normalized = Path(value).as_posix()
    if normalized != value:
        raise ValueError(f"non-canonical unified cgroup membership: {value!r}")
    return value


def build_expected_subgroup_membership(control_group: str, subgroup: str) -> str:
    """Construct the procfs membership path from systemd's ControlGroup property."""
    if (
        type(control_group) is not str
        or not control_group.startswith("/")
        or any(part in (".", "..") for part in control_group.split("/"))
    ):
        raise ValueError(f"invalid systemd ControlGroup property: {control_group!r}")
    if type(subgroup) is not str or not subgroup or "/" in subgroup or subgroup in (".", ".."):
        raise ValueError(f"invalid delegated subgroup name: {subgroup!r}")
    return control_group.rstrip("/") + "/" + subgroup


def populated(events: str) -> str | None:
    for line in events.splitlines():
        key, _, value = line.partition(" ")
        if key == "populated":
            return value
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Manual destructive FRONTIER systemd probe; disposable VM only"
    )
    parser.add_argument("--confirm-disposable-vm", action="store_true")
    args = parser.parse_args(argv)
    require_disposable_systemd_vm(confirmed=args.confirm_disposable_vm)
    bus = run(["sudo", "busctl", "--system", "status", "org.freedesktop.systemd1"], check=False)
    if bus.returncode != 0:
        raise RuntimeError("systemd manager bus is unavailable; cannot run envelope integration probe")

    run_token = secrets.token_hex(12)
    run_id = f"run-{run_token}"
    unit = f"frontier-{run_id}.service"
    # Run the observer as root so it can write cgroup.kill through the pinned
    # unit-root dirfd, while keeping the test service under the original runner
    # identity. sudo -E preserves SUDO_USER for this explicit test harness.
    username = os.environ.get("SUDO_USER") or run(["id", "-un"]).stdout.strip()
    groupname = run(["id", "-gn", username]).stdout.strip()
    runner_uid = int(run(["id", "-u", username]).stdout.strip())
    runner_gid = int(run(["id", "-g", username]).stdout.strip())
    unit_started = False
    root_fd: int | None = None
    events_fd: int | None = None
    root_entry_pin: PinnedCgroupEntry | None = None
    descendant_pidfds: list[tuple[int, int, int]] = []
    permission_marker = Path("/tmp") / f"frontier-envelope-probe-{run_token}.json"
    enrollment_gate = Path("/tmp") / f"frontier-envelope-probe-{run_token}.gate"
    permission_probe_path = Path("ci/systemd_delegated_migration_probe.py").resolve(strict=True)
    tcb_directory: str | None = None
    tcb_key_fd: int | None = None
    tcb_store: TcbEnrollmentStore | None = None
    enrollment_mac = None
    enrolled_identity: RunEnvelopeIdentity | None = None

    def stop_unit() -> None:
        nonlocal unit_started
        if unit_started:
            run(["sudo", "systemctl", "stop", unit], check=False)
            run(["sudo", "systemctl", "reset-failed", unit], check=False)
            unit_started = False

    try:
        run(
            [
                "sudo", "systemd-run",
                "--quiet",
                "--no-block",
                f"--unit={unit}",
                "--property=Type=exec",
                f"--property=User={username}",
                f"--property=Group={groupname}",
                "--property=Delegate=yes",
                "--property=DelegateSubgroup=init",
                "--property=KillMode=control-group",
                "--property=TimeoutStopSec=3s",
                "--property=RuntimeMaxSec=120s",
                "--property=Environment=FRONTIER_DISPOSABLE_SYSTEMD_VM=YES",
                # cgroup.kill deliberately sends SIGKILL; declare it a
                # successful service result so systemd transitions to dead.
                "--property=SuccessExitStatus=SIGKILL",
                "--property=TasksMax=32",
                "/usr/bin/python3",
                "-I",
                "-S",
                "-B",
                str(permission_probe_path),
                "--confirm-disposable-vm",
                str(permission_marker),
                str(enrollment_gate),
            ]
        )
        unit_started = True
        first = wait_for(
            unit,
            lambda p: p.get("ActiveState") == "active" and bool(p.get("InvocationID")),
        )
        first_invocation = first.get("InvocationID", "")
        control_group = first.get("ControlGroup", "")
        if re.fullmatch(r"[0-9a-f]{32}", first_invocation) is None:
            raise RuntimeError(f"invalid initial InvocationID: {first_invocation!r}")
        if not control_group.startswith("/"):
            raise RuntimeError(f"invalid systemd ControlGroup: {control_group!r}")

        cgroup_root = Path("/sys/fs/cgroup") / control_group.lstrip("/")
        cgroup_root = cgroup_root.resolve(strict=True)
        init_subgroup = cgroup_root / "init"
        if not init_subgroup.is_dir():
            raise RuntimeError("DelegateSubgroup=init did not create the expected init subgroup")

        root_entry_pin = PinnedCgroupEntry.open(cgroup_root.parent, cgroup_root.name)
        root_fd = root_entry_pin.root_fd
        root_stat = os.fstat(root_fd)
        events_fd = os.open(
            "cgroup.events",
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=root_fd,
        )
        if not os.path.isdir(cgroup_root):
            raise RuntimeError("systemd ControlGroup root is not a directory")

        cgroup_type = read_cgroup_file(root_fd, "cgroup.type").strip()
        if cgroup_type != "domain":
            raise RuntimeError(f"systemd delegated envelope type is {cgroup_type!r}, expected 'domain'")

        # Enrollment is sealed before the worker payload is released from its
        # gate. The directory and key are root-owned and inaccessible to the
        # service UID; the TCB key is never passed into the unit.
        required_properties = {
            "Delegate": "yes",
            "DelegateSubgroup": "init",
            "KillMode": "control-group",
            "TasksMax": "32",
            "SuccessExitStatus": "KILL",
        }
        for property_name, expected_value in required_properties.items():
            if first.get(property_name) != expected_value:
                raise RuntimeError(
                    f"systemd policy read-back mismatch {property_name}: "
                    f"expected={expected_value!r} actual={first.get(property_name)!r}"
                )
        parent_stat = os.fstat(root_entry_pin.parent_fd)
        delegated_parent = control_group.rsplit("/", 1)[0]
        policy_payload = {
            "unit": unit,
            "run_id": run_id,
            "invocation_id": first_invocation,
            "delegate": first["Delegate"],
            "delegate_subgroup": first["DelegateSubgroup"],
            "kill_mode": first["KillMode"],
            "tasks_max": first["TasksMax"],
            "success_exit_status": first["SuccessExitStatus"],
            "cgroup_type": cgroup_type,
            "cgroup_dev": root_stat.st_dev,
            "cgroup_ino": root_stat.st_ino,
            "parent_dev": parent_stat.st_dev,
            "parent_ino": parent_stat.st_ino,
            "worker_probe_sha256": hashlib.sha256(
                permission_probe_path.read_bytes()
            ).hexdigest(),
            "runner_uid": runner_uid,
            "runner_gid": runner_gid,
        }
        policy_digest = hashlib.sha256(
            json.dumps(
                policy_payload, sort_keys=True, separators=(",", ":"), allow_nan=False
            ).encode("utf-8")
        ).hexdigest()

        tcb_directory = tempfile.mkdtemp(
            prefix=f"frontier-tcb-{run_token}-", dir="/run"
        )
        os.chmod(tcb_directory, 0o700)
        key_path = Path(tcb_directory) / "hmac.key"
        key_bytes = secrets.token_bytes(32)
        key_write_fd = os.open(
            key_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            0o400,
        )
        try:
            if os.write(key_write_fd, key_bytes) != len(key_bytes):
                raise OSError("short write creating TCB key")
            os.fsync(key_write_fd)
        finally:
            os.close(key_write_fd)
        tcb_key_fd = os.open(
            key_path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        tcb_key = read_tcb_key_fd(tcb_key_fd, expected_uid=0)
        key_id = f"ci-tcb-{run_token}"
        tcb_store = TcbEnrollmentStore.open(tcb_directory, expected_uid=0)
        provisional_identity = RunEnvelopeIdentity(
            run_id=run_id,
            unit_name=unit,
            invocation_id=first_invocation,
            control_group=control_group,
            cgroup_dev=root_stat.st_dev,
            cgroup_ino=root_stat.st_ino,
            delegated_parent=delegated_parent,
            parent_dev=parent_stat.st_dev,
            parent_ino=parent_stat.st_ino,
            cgroup_type=cgroup_type,
            policy_digest=policy_digest,
            enrollment_record_digest="0" * 64,
        )
        enrolled_identity = replace(
            provisional_identity,
            enrollment_record_digest=build_enrollment_record_digest(
                provisional_identity
            ),
        )
        enrolled_identity.validate()
        tcb_store.write(enrolled_identity, key=tcb_key, key_id=key_id)
        loaded_identity = tcb_store.load(
            run_id, key=tcb_key, expected_key_id=key_id
        )
        if loaded_identity != enrolled_identity:
            raise RuntimeError("TCB enrollment store returned a different run identity")
        enrollment_mac = create_enrollment_mac(
            loaded_identity, key=tcb_key, key_id=key_id
        )
        print(
            "SYSTEMD_TCB_ENROLLMENT_SEALED "
            f"run_id={run_id} invocation={first_invocation} "
            f"policy_digest={policy_digest} key_id={key_id}"
        )

        gate_fd = os.open(
            enrollment_gate,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            0o444,
        )
        try:
            gate_payload = b"FRONTIER_ENROLLMENT_READY\n"
            if os.write(gate_fd, gate_payload) != len(gate_payload):
                raise OSError("short write releasing enrolled worker payload")
            os.fsync(gate_fd)
        finally:
            os.close(gate_fd)

        initial_events = read_cgroup_file(root_fd, "cgroup.events")
        if populated(initial_events) != "1":
            raise RuntimeError(f"transient unit root is not populated while sleep runs: {initial_events!r}")
        init_pids = (init_subgroup / "cgroup.procs").read_text(encoding="ascii").split()
        if not init_pids:
            raise RuntimeError("DelegateSubgroup=init does not contain the service process")

        marker_deadline = time.monotonic() + 5.0
        while time.monotonic() < marker_deadline and not permission_marker.is_file():
            time.sleep(0.05)
        if not permission_marker.is_file():
            raise RuntimeError("delegated cgroup permission probe did not create its marker")
        marker_fd = os.open(
            permission_marker,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            marker_stat = os.fstat(marker_fd)
            if not stat.S_ISREG(marker_stat.st_mode) or marker_stat.st_size > 1024 * 1024:
                raise RuntimeError("delegated migration probe marker is not a bounded regular file")
            marker_raw = os.pread(marker_fd, marker_stat.st_size, 0)
            if len(marker_raw) != marker_stat.st_size:
                raise RuntimeError("delegated migration probe marker was read incompletely")
        finally:
            os.close(marker_fd)
        permission_result = json.loads(marker_raw.decode("utf-8", "strict"))
        if permission_result.get("probe_error"):
            raise RuntimeError(
                "in-unit delegated migration probe failed: "
                f"{permission_result['probe_error']}"
            )
        if permission_result.get("uid") != runner_uid:
            raise RuntimeError(
                f"delegated unit UID mismatch: runner={os.getuid()} probe={permission_result.get('uid')!r}"
            )
        unit_root_access = permission_result.get("unit_root_cgroup_procs", {})
        if unit_root_access.get("opened") is not True:
            raise RuntimeError(
                f"delegated service cannot open its own unit cgroup.procs: {unit_root_access!r}"
            )
        parent_access = permission_result.get("parent_cgroup_procs", {})
        if parent_access.get("opened") is not False or parent_access.get("errno") not in (
            1,
            13,
        ):
            raise RuntimeError(
                "delegated service can open parent cgroup.procs outside its envelope: "
                f"{parent_access!r}"
            )
        migration_attempt = permission_result.get("parent_migration_attempt", {})
        if (
            migration_attempt.get("result") != "permission_denied"
            or migration_attempt.get("errno") not in (1, 13)
            or migration_attempt.get("wait_status") != 0
        ):
            raise RuntimeError(
                "sacrificial child migration attempt outside unit was not denied cleanly: "
                f"{migration_attempt!r}"
            )
        migration_matrix = permission_result.get("migration_matrix", [])
        if len(migration_matrix) < 4:
            raise RuntimeError(f"migration destination matrix is incomplete: {migration_matrix!r}")
        for cell in migration_matrix:
            expected_inside = cell.get("inside_envelope")
            observed_allowed = cell.get("write_open_prerequisites_satisfied")
            if expected_inside is True and observed_allowed is not True:
                raise RuntimeError(f"in-envelope migration permissions missing: {cell!r}")
            if expected_inside is False and observed_allowed is not False:
                raise RuntimeError(f"outside-envelope migration prerequisites are open: {cell!r}")
        positive_control = permission_result.get("migration_positive_control")
        if (
            not isinstance(positive_control, dict)
            or positive_control.get("policy_gate_rejected") is not True
            or positive_control.get("attempt", {}).get("result") != "migrated"
        ):
            raise RuntimeError(
                "migration positive control did not prove a permitted escape is detected: "
                f"{positive_control!r}"
            )
        print("SYSTEMD_MIGRATION_POSITIVE_CONTROL_PASS " + repr(positive_control))
        print("SYSTEMD_MIGRATION_MATRIX_OBSERVED " + repr(migration_matrix))
        print(
            "SYSTEMD_DELEGATION_PARENT_MIGRATION_DENIED "
            f"unit_root_access={unit_root_access!r} "
            f"parent_access={parent_access!r} "
            f"migration_attempt={migration_attempt!r} "
            f"self_cgroup={permission_result.get('self_cgroup')!r} "
            f"parent_cgroup={permission_result.get('parent_cgroup')!r}"
        )
        descendants = permission_result.get("descendants", [])
        sibling_descendant = permission_result.get("sibling_descendant")
        fork_storm = permission_result.get("fork_storm")
        if (
            len(descendants) != 3
            or not isinstance(sibling_descendant, dict)
            or not isinstance(fork_storm, dict)
        ):
            raise RuntimeError(
                f"expected three init descendants and one sibling descendant: "
                f"descendants={descendants!r} sibling={sibling_descendant!r} "
                f"fork_storm={fork_storm!r}"
            )
        expected_subgroup = permission_result.get("self_cgroup")
        expected_membership_path = build_expected_subgroup_membership(control_group, "init")
        expected_sibling_membership = build_expected_subgroup_membership(
            control_group, "sibling-probe"
        )
        sibling_subgroup = cgroup_root / "sibling-probe"
        sibling_pids = {
            int(value)
            for value in (sibling_subgroup / "cgroup.procs").read_text(encoding="ascii").split()
        }
        if sibling_pids != {int(sibling_descendant["pid"])}:
            raise RuntimeError(
                "sibling subgroup process set mismatch: "
                f"expected={sibling_descendant['pid']} actual={sorted(sibling_pids)}"
            )
        main_pid = int(first.get("MainPID", "0"))
        if main_pid <= 0:
            raise RuntimeError(f"systemd did not report a valid MainPID: {first!r}")
        expected_processes = [
            {
                "pid": main_pid,
                "role": "unit-main",
                "membership": expected_membership_path,
            },
            *[
                {
                    "pid": int(item["pid"]),
                    "role": "descendant",
                    "membership": expected_membership_path,
                }
                for item in descendants
            ],
            {
                "pid": int(sibling_descendant["pid"]),
                "role": "sibling-descendant",
                "membership": expected_sibling_membership,
            },
            {
                "pid": int(fork_storm["pid"]),
                "role": "fork-storm",
                "membership": expected_membership_path,
            },
        ]
        expected_init_pid_set = {
            item["pid"]
            for item in expected_processes
            if item["membership"] == expected_membership_path
        }
        actual_pid_set = {
            int(value)
            for value in (init_subgroup / "cgroup.procs").read_text(encoding="ascii").split()
        }
        if actual_pid_set != expected_init_pid_set:
            raise RuntimeError(
                "delegated init cgroup process enumeration is incomplete or unexpected: "
                f"expected={sorted(expected_init_pid_set)} actual={sorted(actual_pid_set)}"
            )
        if not hasattr(os, "pidfd_open"):
            raise RuntimeError("kernel/Python runtime does not expose pidfd_open")
        for item in expected_processes:
            pid = item["pid"]
            if item["role"] == "descendant":
                record = next(entry for entry in descendants if int(entry["pid"]) == pid)
                expected_starttime = int(record["starttime"])
            elif item["role"] == "sibling-descendant":
                expected_starttime = int(sibling_descendant["starttime"])
            elif item["role"] == "fork-storm":
                expected_starttime = int(fork_storm["starttime"])
            else:
                raw = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
                expected_starttime = int(raw.rsplit(")", 1)[1].split()[19])
            expected_membership = item["membership"]
            cgroup_rows = [
                parse_unified_cgroup(Path(f"/proc/{pid}/cgroup").read_text(encoding="ascii"))
            ]
            if cgroup_rows != [expected_membership]:
                raise RuntimeError(
                    f"process escaped expected unit subgroup before stop: "
                    f"pid={pid} cgroup={cgroup_rows!r} "
                    f"expected={expected_membership!r} "
                    f"filesystem_path={expected_subgroup!r}"
                )
            pidfd = os.pidfd_open(pid, 0)
            try:
                fdinfo = Path(f"/proc/self/fdinfo/{pidfd}").read_text(encoding="ascii")
                pid_match = re.search(r"^Pid:\s*(\d+)$", fdinfo, re.MULTILINE)
                if pid_match is None or int(pid_match.group(1)) != pid:
                    raise RuntimeError(
                        f"pidfd did not bind expected process: pid={pid} fdinfo={fdinfo!r}"
                    )
                # Re-read identity and membership after pidfd_open to close the
                # /proc-read-to-pidfd-open PID-reuse window.
                raw_after = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
                starttime_after = int(raw_after.rsplit(")", 1)[1].split()[19])
                cgroup_after = [
                    parse_unified_cgroup(Path(f"/proc/{pid}/cgroup").read_text(encoding="ascii"))
                ]
                if starttime_after != expected_starttime or cgroup_after != [expected_membership]:
                    raise RuntimeError(
                        f"process identity/membership changed while acquiring pidfd: "
                        f"pid={pid} starttime={starttime_after} cgroup={cgroup_after!r}"
                    )
                pre_stop_poller = select.poll()
                pre_stop_poller.register(pidfd, select.POLLIN)
                if pre_stop_poller.poll(0):
                    raise RuntimeError(f"tracked process exited before stop: pid={pid}")
            except Exception:
                os.close(pidfd)
                raise
            descendant_pidfds.append((pid, expected_starttime, pidfd))
        print(
            "SYSTEMD_PROCESS_SET_ENROLLED "
            f"count={len(descendant_pidfds)} "
            f"pids={[item[0] for item in descendant_pidfds]} "
            f"subgroup={expected_subgroup!r} "
            f"init_cgroup_procs={sorted(actual_pid_set)} "
            f"sibling_cgroup_procs={sorted(sibling_pids)}"
        )
        # Resume the pre-enrolled fork-storm process only after its pidfd,
        # starttime and cgroup membership are bound. Wait for at least one
        # concurrent child before issuing the recursive cgroup.kill.
        fork_storm_pid = int(fork_storm["pid"])
        os.kill(fork_storm_pid, signal.SIGCONT)
        fork_storm_deadline = time.monotonic() + 2.0
        fork_storm_processes: set[int] = set()
        while time.monotonic() < fork_storm_deadline:
            fork_storm_processes = {
                int(value)
                for value in (init_subgroup / "cgroup.procs").read_text(encoding="ascii").split()
            }
            if len(fork_storm_processes) > len(expected_init_pid_set):
                break
            time.sleep(0.01)
        if len(fork_storm_processes) <= len(expected_init_pid_set):
            raise RuntimeError(
                "fork storm did not create an additional init-subgroup process before kill: "
                f"expected_at_least={len(expected_init_pid_set) + 1} "
                f"actual={sorted(fork_storm_processes)}"
            )
        print(
            "SYSTEMD_FORK_STORM_ACTIVE "
            f"anchor={fork_storm_pid} process_count={len(fork_storm_processes)}"
        )
        subtree_snapshot = enumerate_cgroup_processes(root_fd)
        if "init" not in subtree_snapshot or "sibling-probe" not in subtree_snapshot:
            raise RuntimeError(
                f"recursive unit-root cgroup snapshot missed expected subgroups: "
                f"{sorted(subtree_snapshot)}"
            )
        if subtree_snapshot["init"] != fork_storm_processes:
            raise RuntimeError(
                "recursive init process snapshot differs from live init/cgroup.procs: "
                f"recursive={sorted(subtree_snapshot['init'])} "
                f"live={sorted(fork_storm_processes)}"
            )
        if subtree_snapshot["sibling-probe"] != sibling_pids:
            raise RuntimeError(
                "recursive sibling process snapshot differs from live sibling/cgroup.procs"
            )
        total_subtree_processes = sum(len(pids) for pids in subtree_snapshot.values())
        if total_subtree_processes < len(expected_processes):
            raise RuntimeError(
                f"recursive subtree process count is incomplete: {subtree_snapshot!r}"
            )
        pids_max = read_cgroup_file(root_fd, "pids.max").strip()
        if pids_max != "32":
            raise RuntimeError(f"kernel pids.max read-back mismatch: {pids_max!r}")
        subgroup_counts = {
            name: len(pids) for name, pids in subtree_snapshot.items()
        }
        print(
            "SYSTEMD_SUBTREE_PROCESS_SNAPSHOT "
            f"subgroups={subgroup_counts!r} "
            f"total_processes={total_subtree_processes} pids_max={pids_max}"
        )
        print(
            "SYSTEMD_ENVELOPE_STARTED "
            f"unit={unit} invocation={first_invocation} control_group={control_group} "
            f"dev={root_stat.st_dev} ino={root_stat.st_ino} pid={init_pids[0]}"
        )

        # TCB action: re-read and bind the live invocation immediately before
        # submitting StopUnit. systemd may clear its live InvocationID property
        # after the unit becomes inactive; the authenticated TCB record must
        # retain the captured value rather than expecting the stopped unit to
        # continue exposing it as a live property.
        pre_stop = props(unit)
        if (
            pre_stop.get("ActiveState") != "active"
            or pre_stop.get("InvocationID") != first_invocation
        ):
            raise RuntimeError(
                "systemd invocation changed before stop submission: "
                f"enrolled={first_invocation!r} live={pre_stop!r}"
            )
        # cgroup.kill operates on the pinned unit root and is kernel-defined
        # to kill every process in the subtree, handling concurrent forks and
        # migrations. The subsequent systemd stop owns unit lifecycle cleanup.
        kill_cgroup_subtree(root_fd)
        print(
            "SYSTEMD_SUBTREE_KILL_REQUESTED "
            f"unit={unit} root_dev={root_stat.st_dev} root_ino={root_stat.st_ino}"
        )
        # cgroup.kill can make systemd record the service as failed before
        # the explicit stop request is processed. That is expected for the
        # deliberate SIGKILL test. Normalize the unit's failed state, then
        # require inactive/dead (or an unloaded transient unit) before closure.
        run(["sudo", "systemctl", "stop", unit], check=False)
        stopped = wait_for(
            unit,
            lambda p: (
                p.get("LoadState") == "not-found"
                or (
                    p.get("ActiveState") in ("inactive", "failed")
                    and p.get("MainPID", "0") == "0"
                )
            ),
        )
        if stopped.get("ActiveState") == "failed":
            run(["sudo", "systemctl", "reset-failed", unit], check=False)
            stopped = wait_for(
                unit,
                lambda p: (
                    p.get("LoadState") == "not-found"
                    or (
                        p.get("ActiveState") == "inactive"
                        and p.get("SubState") == "dead"
                    )
                ),
            )
        stopped_invocation = stopped.get("InvocationID", "")
        if stopped_invocation not in ("", "0" * 32, first_invocation):
            raise RuntimeError(
                "inactive unit exposes a different non-empty InvocationID: "
                f"enrolled={first_invocation!r} stopped={stopped_invocation!r}"
            )
        print(
            "SYSTEMD_STOP_REQUEST_BOUND "
            f"enrolled_invocation={first_invocation} "
            f"pre_stop_invocation={pre_stop.get('InvocationID')} "
            f"post_stop_property={stopped_invocation!r}"
        )
        empty_deadline = time.monotonic() + 5.0
        final_events = ""
        while time.monotonic() < empty_deadline:
            try:
                final_events = read_open_file(events_fd)
            except OSError:
                # systemd may remove the empty cgroup hierarchy once the stop
                # job completes; the retained directory FD still pins the
                # original object and the pathname must not be reused as proof.
                break
            if populated(final_events) == "0":
                break
            time.sleep(0.1)

        removal = root_entry_pin.observe_removal()
        if not removal.proves_kernel_subtree_removal:
            raise RuntimeError(
                "pinned unit-root cgroup removal was not proven: "
                f"{removal!r}"
            )
        if final_events and populated(final_events) not in ("0", None):
            raise RuntimeError(f"unit-root cgroup remained populated after kill: {final_events!r}")
        print(
            "SYSTEMD_WHOLE_SUBTREE_REMOVAL_PASS "
            f"parent_identity={removal.parent_identity_matches} "
            f"root_identity={removal.root_identity_matches} "
            f"preverified_entry={removal.original_entry_was_verified} "
            f"removed_from_pinned_parent={removal.entry_removed}"
        )
        print(
            "SYSTEMD_ENVELOPE_STOPPED "
            f"unit={unit} invocation={first_invocation} "
            f"state={stopped.get('ActiveState')} sub={stopped.get('SubState')} "
            f"events={final_events.strip()!r} root_removed={removal.entry_removed}"
        )
        descendant_exit_results = []
        for pid, starttime, pidfd in descendant_pidfds:
            poller = select.poll()
            poller.register(pidfd, select.POLLIN)
            ready = poller.poll(5000)
            if not ready:
                raise RuntimeError(
                    f"systemd stop did not terminate descendant pid={pid} starttime={starttime}"
                )
            descendant_exit_results.append({"pid": pid, "starttime": starttime, "exited": True})
        print(
            "SYSTEMD_PROCESS_SET_TERMINATED_PASS "
            f"count={len(descendant_exit_results)} details={descendant_exit_results!r}"
        )

        # Re-load the sealed enrollment from the root-only TCB store after stop,
        # then authenticate the full observation before asking the evaluator.
        verified_identity = tcb_store.load(
            run_id, key=tcb_key, expected_key_id=key_id
        )
        if verified_identity != enrolled_identity:
            raise RuntimeError("TCB enrollment changed between start and finalization")
        final_populated = populated(final_events)
        populated_value = (
            None if final_populated is None else final_populated == "1"
        )
        observation = RunEnvelopeObservation(
            unit_name=unit,
            invocation_id=first_invocation,
            control_group=control_group,
            cgroup_dev=root_stat.st_dev,
            cgroup_ino=root_stat.st_ino,
            cgroup_type=cgroup_type,
            delegated_parent=delegated_parent,
            parent_dev=parent_stat.st_dev,
            parent_ino=parent_stat.st_ino,
            policy_digest=policy_digest,
            enrollment_record_digest=enrolled_identity.enrollment_record_digest,
            cgroup_dirfd_pinned=True,
            enrollment_record_verified=True,
            tcb_authority_present=(os.geteuid() == 0 and runner_uid != 0),
            active_state=stopped.get("ActiveState", ""),
            sub_state=stopped.get("SubState", ""),
            populated=populated_value,
            process_enumeration_complete=(
                "init" in subtree_snapshot and "sibling-probe" in subtree_snapshot
            ),
            process_set_empty=(
                len(descendant_exit_results) == len(expected_processes)
                and removal.proves_kernel_subtree_removal
            ),
            resource_policy_verified=(pids_max == "32"),
            confinement_policy_preserved=all(
                (
                    cell.get("inside_envelope") is True
                    and cell.get("write_open_prerequisites_satisfied") is True
                )
                or (
                    cell.get("inside_envelope") is False
                    and cell.get("write_open_prerequisites_satisfied") is False
                )
                for cell in migration_matrix
            ),
            observer_authoritative=(os.geteuid() == 0 and runner_uid != 0),
            subtree_kill_requested=True,
            cgroup_root_removed=removal.entry_removed,
            cgroup_root_identity_verified=(
                removal.parent_identity_matches and removal.root_identity_matches
            ),
            subtree_removal_evidence_verified=removal.proves_kernel_subtree_removal,
        )
        observation_mac = create_observation_mac(
            verified_identity, observation, key=tcb_key, key_id=key_id
        )
        verdict = evaluate_run_envelope(
            verified_identity,
            observation,
            enrollment_attestation=enrollment_mac,
            observation_attestation=observation_mac,
            attestation_key=tcb_key,
            expected_key_id=key_id,
        )
        if not verdict.verified:
            raise RuntimeError(
                f"TCB-authenticated run-envelope evaluation did not verify: {verdict!r}"
            )
        evidence_directory = Path("evidence")
        evidence_directory.mkdir(parents=True, exist_ok=True)
        # This script runs as root, but the subsequent pytest/JUnit step runs
        # as the runner. Restore workspace ownership before leaving this step.
        os.chown(evidence_directory, runner_uid, runner_gid)
        os.chmod(evidence_directory, 0o755)
        evidence_path = evidence_directory / "frontier_tcb_envelope.json"
        enrollment_record = json.loads(
            (Path(tcb_directory) / f"{run_id}.json").read_text(encoding="utf-8")
        )
        key_stat = os.stat(Path(tcb_directory) / "hmac.key", follow_symlinks=False)
        store_stat = os.stat(tcb_directory, follow_symlinks=False)
        evidence_payload = {
            "schema": "frontier.tcb-run-envelope-evidence.v1",
            "run_id": run_id,
            "key_id": key_id,
            "key_sha256": hashlib.sha256(tcb_key).hexdigest(),
            "key_material_exported": False,
            "key_file_mode": oct(key_stat.st_mode & 0o777),
            "store_directory_mode": oct(store_stat.st_mode & 0o777),
            "enrollment_record": enrollment_record,
            "observation": asdict(observation),
            "observation_mac": asdict(observation_mac),
            "verdict": asdict(verdict),
            "offline_hmac_verification_available": False,
            "offline_verification_limitation": (
                "HMAC is symmetric; the ephemeral root-only key is intentionally "
                "not exported. Reproduction requires a new controlled run."
            ),
        }
        evidence_path.write_text(
            json.dumps(evidence_payload, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )
        os.chown(evidence_path, runner_uid, runner_gid)
        os.chmod(evidence_path, 0o644)
        print(
            "SYSTEMD_TCB_EVIDENCE_ARTIFACT "
            f"path={evidence_path} key_sha256={evidence_payload['key_sha256']}"
        )
        print(
            "SYSTEMD_TCB_OBSERVATION_MAC_PASS "
            f"run_id={run_id} key_id={key_id} "
            f"processes_at_fork_snapshot={total_subtree_processes}"
        )
        print(
            "SYSTEMD_RUN_ENVELOPE_VERIFIED "
            f"status={verdict.status} code={verdict.code} "
            f"enrollment_digest={verified_identity.enrollment_record_digest}"
        )

        # Reuse the unit name to prove that a new activation has a distinct
        # InvocationID. A TCB must compare it to the enrollment-time ID.
        # systemd removes the transient unit object after stop (its live
        # InvocationID property is cleared). Recreate the same unit name through
        # the TCB manager and prove the new invocation gets a different ID.
        run(
            [
                "sudo", "systemd-run",
                "--quiet",
                "--no-block",
                f"--unit={unit}",
                "--property=Type=exec",
                f"--property=User={username}",
                f"--property=Group={groupname}",
                "--property=Delegate=yes",
                "--property=DelegateSubgroup=init",
                "--property=KillMode=control-group",
                "--property=TimeoutStopSec=3s",
                "/usr/bin/sleep",
                "60",
            ]
        )
        unit_started = True
        second = wait_for(
            unit,
            lambda p: p.get("ActiveState") == "active" and bool(p.get("InvocationID")),
        )
        second_invocation = second.get("InvocationID", "")
        if re.fullmatch(r"[0-9a-f]{32}", second_invocation) is None:
            raise RuntimeError(f"invalid restarted InvocationID: {second_invocation!r}")
        if second_invocation == first_invocation:
            raise RuntimeError("systemd restart reused InvocationID; enrollment substitution test failed")
        print(
            "SYSTEMD_INVOCATION_RESTART_MISMATCH_PASS "
            f"old={first_invocation} new={second_invocation}"
        )
        run(["sudo", "systemctl", "stop", unit])
        wait_for(
            unit,
            lambda p: p.get("ActiveState") == "inactive" and p.get("SubState") == "dead",
        )
        print("SYSTEMD_ENVELOPE_CLEANUP_PASS")
        unit_started = False
        run(["sudo", "systemctl", "reset-failed", unit], check=False)
        return 0
    finally:
        stop_unit()
        permission_marker.unlink(missing_ok=True)
        enrollment_gate.unlink(missing_ok=True)
        if tcb_store is not None:
            tcb_store.close()
        if tcb_key_fd is not None:
            os.close(tcb_key_fd)
        if tcb_directory is not None:
            shutil.rmtree(tcb_directory, ignore_errors=True)
        if events_fd is not None:
            os.close(events_fd)
        for _pid, _starttime, pidfd in descendant_pidfds:
            try:
                os.close(pidfd)
            except OSError:
                pass
        if root_entry_pin is not None:
            root_entry_pin.close()
        elif root_fd is not None:
            os.close(root_fd)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"SYSTEMD_ENVELOPE_PROBE_FAILED {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
