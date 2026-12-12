#!/usr/bin/env python3
"""forSell disposable-host acceptance for real polynomial work under aSelf TCB.

This is a forSell-specific extension kept outside the byte-pinned aSelf probe.
It runs the production polynomial worker through LanePExecutor and independently
checks the exact certificate before completing the aSelf enrollment/restart tests.

Requires root, systemd PID 1, D-Bus, polkit, cgroup v2 and a disposable host.
Creates separate TCB/backend test principals and uses the production Bubblewrap
worker identity (nobody, UID/GID 65534), installs a temporary TCB service and
polkit rule, exercises the real Lane P worker plus daemon restart/adoption, then
removes every resource it created.
"""
from __future__ import annotations

import errno
import grp
import hashlib
import json
import os
import pwd
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import traceback
import uuid
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from sandbox.safe_probe_dir import SafeProbeDir
RUNUSER = shutil.which("runuser") or next(
    (candidate for candidate in ("/usr/sbin/runuser", "/sbin/runuser") if Path(candidate).is_file()),
    None,
)
SETPRIV = shutil.which("setpriv") or next(
    (candidate for candidate in ("/usr/bin/setpriv", "/bin/setpriv") if Path(candidate).is_file()),
    None,
)
EVIDENCE = Path(os.environ.get(
    "FRONTIER_TCB_RUNTIME_EVIDENCE",
    "evidence/github_actions_tcb_runtime_deployment.json",
))


def run(argv, *, check=True, timeout=30, env=None):
    result = subprocess.run(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, encoding="utf-8",
        errors="replace", timeout=timeout, check=False, env=env,
    )
    if check and result.returncode != 0:
        raise RuntimeError(
            f"command failed rc={result.returncode}: {' '.join(argv)}\n"
            f"stdout={result.stdout[-4000:]}\nstderr={result.stderr[-4000:]}"
        )
    return result


def _backend_log_tail(stream, maximum_bytes=12_000):
    """Read a bounded tail from the file-backed backend log without changing its offset."""
    stream.flush()
    descriptor = stream.fileno()
    size = os.fstat(descriptor).st_size
    offset = max(0, size - maximum_bytes)
    raw = os.pread(descriptor, size - offset, offset)
    prefix = (
        f"[{offset} earlier log bytes omitted]\n"
        if offset else ""
    )
    return prefix + raw.decode("utf-8", "replace")


def write(path: Path, data: bytes, mode: int, uid: int, gid: int):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            count = os.write(fd, view[offset:])
            if count <= 0:
                raise OSError("short write")
            offset += count
        os.fsync(fd)
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def allocate_ids(count=3):
    used = {p.pw_uid for p in pwd.getpwall()}
    used.update(g.gr_gid for g in grp.getgrall())
    chosen = []
    for candidate in range(62000, 65000):
        if candidate not in used:
            chosen.append(candidate)
            used.add(candidate)
            if len(chosen) == count:
                return chosen
    raise RuntimeError("cannot allocate isolated UID/GID test principals")


def account_create(name, uid, owner_marker):
    if type(uid) is not int or not 62000 <= uid < 65000:
        raise ValueError("probe account UID must be within the allocated 62000-64999 range")
    if (
        not isinstance(owner_marker, str)
        or not re.fullmatch(r"FRONTIER_TCB_PROBE_[0-9a-f]{32}", owner_marker)
    ):
        raise ValueError("probe account owner marker is malformed")
    if run(["getent", "passwd", name], check=False).returncode == 0:
        raise RuntimeError(f"reserved runtime test account already exists: {name}")
    if run(["getent", "group", name], check=False).returncode == 0:
        raise RuntimeError(f"reserved runtime test group already exists: {name}")
    # Allocate the primary group explicitly. useradd --system/--user-group
    # may choose from SYS_GID_MIN rather than the allocated UID, which breaks
    # the intended one-to-one principal identity check.
    run(["groupadd", "--gid", str(uid), name])
    try:
        run([
            "useradd", "--uid", str(uid), "--gid", str(uid),
            "--comment", owner_marker,
            "--no-create-home", "--shell", "/usr/sbin/nologin", name,
        ])
    except BaseException:
        # groupadd succeeded in this invocation but useradd did not. Remove
        # only the exact empty GID we just allocated; never infer ownership
        # from a pre-existing same-name group during general cleanup.
        group = run(["getent", "group", name], check=False)
        if group.returncode == 0:
            fields = group.stdout.rstrip("\n").split(":")
            if (
                len(fields) == 4 and fields[0] == name
                and fields[2] == str(uid) and fields[3] == ""
            ):
                run(["groupdel", name], check=True)
        raise
    created = run(["getent", "passwd", name], check=False)
    fields = created.stdout.rstrip("\n").split(":") if created.returncode == 0 else []
    if (
        len(fields) != 7 or fields[0] != name or fields[2] != str(uid)
        or fields[3] != str(uid) or fields[4] != owner_marker
    ):
        raise RuntimeError(f"new probe account failed UID/GID/owner-marker readback: {name}")


def account_remove(name, expected_uid, owner_marker):
    if type(expected_uid) is not int or not 62000 <= expected_uid < 65000:
        raise ValueError("expected_uid must be within the allocated 62000-64999 range")
    if (
        not isinstance(owner_marker, str)
        or not re.fullmatch(r"FRONTIER_TCB_PROBE_[0-9a-f]{32}", owner_marker)
    ):
        raise ValueError("account owner marker is malformed")

    user = run(["getent", "passwd", name], check=False)
    if user.returncode == 2:
        # A missing user does not authorize deletion of a same-name group.
        # But a remaining group is a cleanup failure, not a successful no-op.
        group = run(["getent", "group", name], check=False)
        if group.returncode == 2:
            return
        if group.returncode == 0:
            raise RuntimeError(
                f"user {name} is absent but a same-name primary group remains; refusing unproven removal"
            )
        raise RuntimeError(f"cannot determine whether primary group remains for {name}")
    if user.returncode != 0:
        raise RuntimeError(f"cannot safely inspect account {name}: getent rc={user.returncode}")
    fields = user.stdout.rstrip("\n").split(":")
    if (
        len(fields) != 7 or fields[0] != name
        or fields[2] != str(expected_uid) or fields[3] != str(expected_uid)
        or fields[4] != owner_marker
    ):
        raise RuntimeError(
            f"refusing to remove account {name}: UID/GID/owner marker do not match this probe"
        )

    group = run(["getent", "group", name], check=False)
    if group.returncode == 0:
        group_fields = group.stdout.rstrip("\n").split(":")
        if (
            len(group_fields) != 4 or group_fields[0] != name
            or group_fields[2] != str(expected_uid) or group_fields[3] != ""
        ):
            raise RuntimeError(
                f"refusing to remove group {name}: GID or membership does not match this probe"
            )
    elif group.returncode not in (1, 2):
        raise RuntimeError(f"cannot safely inspect primary group for {name}")

    run(["userdel", name], check=True)
    user_after = run(["getent", "passwd", name], check=False)
    if user_after.returncode == 0:
        raise RuntimeError(f"created account remains after cleanup: {name}")
    group_after = run(["getent", "group", name], check=False)
    if group_after.returncode == 0:
        group_fields = group_after.stdout.rstrip("\n").split(":")
        if (
            len(group_fields) != 4 or group_fields[0] != name
            or group_fields[2] != str(expected_uid) or group_fields[3] != ""
        ):
            raise RuntimeError(f"primary group identity changed during cleanup: {name}")
        run(["groupdel", name], check=True)
    elif group_after.returncode not in (1, 2):
        raise RuntimeError(f"cannot verify primary group cleanup for {name}")
    if run(["getent", "group", name], check=False).returncode == 0:
        raise RuntimeError(f"created primary group remains after cleanup: {name}")
    group_after = run(["getent", "group", name], check=False)
    if group_after.returncode == 0:
        group_fields = group_after.stdout.rstrip("\n").split(":")
        if (
            len(group_fields) != 4 or group_fields[0] != name
            or group_fields[2] != str(expected_uid) or group_fields[3] != ""
        ):
            raise RuntimeError(f"refusing to remove changed primary group: {name}")
        run(["groupdel", name], check=True)
    elif group_after.returncode not in (1, 2):
        raise RuntimeError(f"cannot verify primary group cleanup for {name}")


@dataclass
class OwnedPath:
    """A created filesystem object pinned by its parent and object descriptors."""

    path: Path
    name: str
    parent_fd: int
    object_fd: int
    parent_dev: int
    parent_ino: int
    parent_uid: int
    parent_gid: int
    object_dev: int
    object_ino: int
    object_uid: int
    object_gid: int
    object_type: int

    def close(self) -> None:
        for name in ("object_fd", "parent_fd"):
            fd = getattr(self, name)
            if fd >= 0:
                try:
                    os.close(fd)
                finally:
                    setattr(self, name, -1)


def _probe_uid_process_snapshot(pid: int, expected_uid: int) -> dict | None:
    """Return a race-resistant snapshot only for a process owned by this probe UID."""
    proc = Path("/proc") / str(pid)
    try:
        status_text = (proc / "status").read_text(encoding="ascii", errors="strict")
        status = {}
        for line in status_text.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                status[key] = value.strip()
        uid_fields = status.get("Uid", "").split()
        if len(uid_fields) != 4 or not uid_fields[0].isascii() or not uid_fields[0].isdecimal():
            return None
        if int(uid_fields[0], 10) != expected_uid:
            return None
        stat_text = (proc / "stat").read_text(encoding="ascii", errors="strict")
        stat_tail = stat_text.rsplit(")", 1)[1].split()
        if len(stat_tail) <= 19:
            return None
        start_time = stat_tail[19]
        cgroup_text = (proc / "cgroup").read_text(encoding="ascii", errors="replace")
        cgroup = next(
            (line.split("::", 1)[1] for line in cgroup_text.splitlines() if line.startswith("0::")),
            "",
        )
        cmdline_raw = (proc / "cmdline").read_bytes()
        cmdline = cmdline_raw.replace(b"\\x00", b" ").decode("utf-8", "replace").strip()
        return {
            "pid": pid,
            "uid": expected_uid,
            "start_time": start_time,
            "state": status.get("State", ""),
            "cgroup": cgroup,
            "cmdline": cmdline[:1000],
        }
    except (FileNotFoundError, ProcessLookupError, PermissionError, OSError, IndexError, ValueError):
        return None


def _probe_uid_processes(expected_uid: int) -> list[dict]:
    matches = []
    try:
        entries = list(Path("/proc").iterdir())
    except OSError as exc:
        raise RuntimeError("cannot enumerate /proc during owned-account cleanup") from exc
    for entry in entries:
        if not entry.name.isascii() or not entry.name.isdecimal():
            continue
        snapshot = _probe_uid_process_snapshot(int(entry.name, 10), expected_uid)
        if snapshot is not None:
            matches.append(snapshot)
    return sorted(matches, key=lambda item: item["pid"])


def _signal_probe_uid_process(snapshot: dict, expected_uid: int, signum: int) -> None:
    pid = snapshot["pid"]
    current = _probe_uid_process_snapshot(pid, expected_uid)
    if current is None or current["start_time"] != snapshot["start_time"]:
        return
    try:
        os.kill(pid, signum)
    except ProcessLookupError:
        pass


def _terminate_owned_uid_processes(name: str, expected_uid: int) -> dict:
    """Stop only processes whose real UID belongs to an account created by this probe."""
    initial = _probe_uid_processes(expected_uid)
    units = sorted({
        match.group(1)
        for item in initial
        for match in [
            re.search(r"/system\\.slice/(frontier-run@run-[0-9a-f]{24}\\.service)(?:/|$)", item["cgroup"])
        ]
        if match is not None
    })
    stopped_units = []
    for unit in units:
        result = run(["systemctl", "stop", unit], check=False, timeout=15)
        state = run(["systemctl", "is-active", unit], check=False, timeout=8)
        if state.stdout.strip() in {"active", "activating", "deactivating", "reloading"}:
            raise RuntimeError(
                f"owned process {name} UID {expected_uid} remains in active run unit {unit}: "
                f"stop_rc={result.returncode} state={state.stdout.strip()!r}"
            )
        stopped_units.append(unit)

    remaining = _probe_uid_processes(expected_uid)
    for item in remaining:
        _signal_probe_uid_process(item, expected_uid, signal.SIGTERM)
    deadline = time.monotonic() + 4.0
    while time.monotonic() < deadline:
        remaining = _probe_uid_processes(expected_uid)
        if not remaining:
            return {
                "account": name, "uid": expected_uid, "initial_processes": initial,
                "stopped_units": stopped_units, "remaining_processes": [],
            }
        time.sleep(0.05)

    for item in remaining:
        _signal_probe_uid_process(item, expected_uid, signal.SIGKILL)
    deadline = time.monotonic() + 4.0
    while time.monotonic() < deadline:
        remaining = _probe_uid_processes(expected_uid)
        if not remaining:
            return {
                "account": name, "uid": expected_uid, "initial_processes": initial,
                "stopped_units": stopped_units, "remaining_processes": [],
            }
        time.sleep(0.05)
    raise RuntimeError(
        f"processes owned by probe account {name} UID {expected_uid} remain after "
        f"SIGTERM/SIGKILL: {remaining!r}"
    )


def _open_directory_nofollow(path: Path) -> int:
    """Open an absolute directory component-by-component without following links."""
    absolute = Path(os.path.abspath(os.fspath(path)))
    fd = os.open(
        "/", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0),
    )
    try:
        for component in absolute.parts[1:]:
            if component in ("", ".", ".."):
                raise ValueError(f"unsafe directory component in {path}")
            next_fd = os.open(
                component,
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                dir_fd=fd,
            )
            os.close(fd)
            fd = next_fd
        return fd
    except Exception:
        os.close(fd)
        raise


def _register_owned_path(path: Path, owned_paths: dict[Path, OwnedPath]) -> None:
    """Record the exact created object while retaining parent/object FDs.

    The final parent must be owned by the creating principal and not writable
    by group/other. This closes the untrusted-worker rename race at the parent
    boundary. O_PATH pins the object even after its directory entry is moved.
    """
    if path in owned_paths:
        raise RuntimeError(f"owned path was registered twice: {path}")
    parent_fd = _open_directory_nofollow(path.parent)
    object_fd = -1
    try:
        parent_st = os.fstat(parent_fd)
        if (
            not stat.S_ISDIR(parent_st.st_mode)
            or parent_st.st_uid != os.geteuid()
            or stat.S_IMODE(parent_st.st_mode) & 0o022
        ):
            raise RuntimeError(f"owned path parent is not protected by the creating principal: {path.parent}")
        object_fd = os.open(
            path.name,
            getattr(os, "O_PATH", os.O_RDONLY)
            | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
            dir_fd=parent_fd,
        )
        metadata = os.fstat(object_fd)
        file_type = stat.S_IFMT(metadata.st_mode)
        if stat.S_ISLNK(metadata.st_mode) or file_type not in (stat.S_IFREG, stat.S_IFDIR):
            raise RuntimeError(f"refusing to register unsupported owned path type: {path}")
        if stat.S_ISREG(metadata.st_mode) and metadata.st_nlink != 1:
            raise RuntimeError(f"refusing to register multiply-linked owned file: {path}")
        owned_paths[path] = OwnedPath(
            path=path,
            name=path.name,
            parent_fd=parent_fd,
            object_fd=object_fd,
            parent_dev=parent_st.st_dev,
            parent_ino=parent_st.st_ino,
            parent_uid=parent_st.st_uid,
            parent_gid=parent_st.st_gid,
            object_dev=metadata.st_dev,
            object_ino=metadata.st_ino,
            object_uid=metadata.st_uid,
            object_gid=metadata.st_gid,
            object_type=file_type,
        )
        parent_fd = object_fd = -1
    finally:
        if object_fd >= 0:
            os.close(object_fd)
        if parent_fd >= 0:
            os.close(parent_fd)


def _remove_owned_path(
    path: Path,
    owned_paths: dict[Path, OwnedPath],
    errors: list[str],
) -> None:
    """Unlink only the pinned object relative to the pinned protected parent."""
    owned = owned_paths.get(path)
    if owned is None:
        return
    try:
        parent_st = os.fstat(owned.parent_fd)
        object_st = os.fstat(owned.object_fd)
        if (
            (parent_st.st_dev, parent_st.st_ino)
            != (owned.parent_dev, owned.parent_ino)
            or not stat.S_ISDIR(parent_st.st_mode)
            or parent_st.st_uid != owned.parent_uid
            or parent_st.st_gid != owned.parent_gid
            or stat.S_IMODE(parent_st.st_mode) & 0o022
        ):
            errors.append(f"{path}: pinned parent directory identity/permissions changed; refusing removal")
            return
        expected = (
            owned.object_dev, owned.object_ino, owned.object_uid,
            owned.object_gid, owned.object_type,
        )
        pinned = (
            object_st.st_dev, object_st.st_ino, object_st.st_uid,
            object_st.st_gid, stat.S_IFMT(object_st.st_mode),
        )
        if pinned != expected:
            errors.append(f"{path}: pinned object identity changed; refusing removal")
            return
        try:
            entry = os.stat(owned.name, dir_fd=owned.parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        current = (
            entry.st_dev, entry.st_ino, entry.st_uid, entry.st_gid,
            stat.S_IFMT(entry.st_mode),
        )
        if stat.S_ISLNK(entry.st_mode):
            errors.append(f"{path}: directory entry was replaced by a symlink; refusing removal")
            return
        if current != expected:
            errors.append(f"{path}: directory entry no longer names the pinned object; refusing removal")
            return
        if owned.object_type == stat.S_IFDIR:
            if not getattr(shutil.rmtree, "avoids_symlink_attacks", False):
                errors.append(f"{path}: platform lacks symlink-resistant rmtree; refusing removal")
                return
            shutil.rmtree(owned.name, dir_fd=owned.parent_fd)
        elif owned.object_type == stat.S_IFREG:
            os.unlink(owned.name, dir_fd=owned.parent_fd)
        else:
            errors.append(f"{path}: registered path type is unsupported")
            return
        try:
            os.stat(owned.name, dir_fd=owned.parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        errors.append(f"{path}: still exists after removal")
    except OSError as exc:
        errors.append(f"{path}: descriptor-pinned removal failed: {type(exc).__name__}: {exc}")
    finally:
        owned.close()
        owned_paths.pop(path, None)


def _termination_mode_is_closed(observation: dict) -> bool:
    """Accept exactly one independently evidenced post-stop termination mode."""
    if not isinstance(observation, dict):
        return False
    common = (
        observation.get("systemd_job_result") == "done"
        and observation.get("cgroup_root_identity_verified") is True
        and observation.get("subtree_removal_evidence_verified") is True
        and observation.get("process_enumeration_complete") is True
        and observation.get("process_set_empty") is True
        and observation.get("resource_policy_verified") is True
        and observation.get("confinement_policy_preserved") is True
        and observation.get("enrollment_record_verified") is True
        and observation.get("observer_authoritative") is True
        and observation.get("tcb_authority_present") is True
        and observation.get("subtree_kill_requested") is True
        and observation.get("active_state") == "inactive"
        and observation.get("sub_state") == "dead"
        and observation.get("cgroup_type") == "domain"
        and observation.get("dac_containment_verified") is True
        and observation.get("restart_policy") == "no"
        and observation.get("n_restarts") == 0
        and isinstance(observation.get("unit_result"), str)
        and bool(observation.get("unit_result"))
        and type(observation.get("oom_kill_count")) is int
        and observation.get("oom_kill_count") >= 0
        and isinstance(observation.get("unit_name"), str)
        and re.fullmatch(r"frontier-run@run-[0-9a-f]{24}\.service", observation.get("unit_name", "")) is not None
        and observation.get("control_group") == "/system.slice/" + observation.get("unit_name", "")
        and isinstance(observation.get("invocation_id"), str)
        and re.fullmatch(r"[0-9a-f]{32}", observation.get("invocation_id", "")) is not None
        and observation.get("unit_name_single_use") is True
        and observation.get("pre_stop_wal_sealed") is True
        and isinstance(observation.get("unit_lease_sha256"), str)
        and re.fullmatch(r"[0-9a-f]{64}", observation.get("unit_lease_sha256", "")) is not None
        and isinstance(observation.get("pre_stop_wal_sha256"), str)
        and re.fullmatch(r"[0-9a-f]{64}", observation.get("pre_stop_wal_sha256", "")) is not None
    )
    if not common:
        return False

    mode = observation.get("termination_mode")
    if mode == "DIRECT":
        direct_evidence = all((
            observation.get("unit_loaded") is True,
            observation.get("unit_gc_verified") is False,
            observation.get("control_group_current") in (
                observation.get("control_group"), ""
            ),
            observation.get("cgroup_fd_state") == "empty",
            observation.get("cgroup_procs_empty") is True,
            observation.get("pids_current") == 0,
            observation.get("cgroup_children_empty") is True,
            observation.get("cgroup_path_state") in ("same_ino", "absent"),
            observation.get("populated") is False,
        ))
        invocation_read_status = observation.get("invocation_id_read_status")
        invocation_state_ok = (
            observation.get("invocation_id_current") == observation.get("invocation_id")
            and invocation_read_status == "PRESENT"
            or (
                observation.get("invocation_id_current") == ""
                and invocation_read_status == "EMPTY"
                and direct_evidence
            )
        )
        return direct_evidence and invocation_state_ok
    if mode == "VERIFIED_GC":
        return all((
            observation.get("unit_loaded") is False,
            observation.get("unit_gc_verified") is True,
            observation.get("invocation_id_current") == "",
            observation.get("invocation_id_read_status") == "UNIT_GONE",
            observation.get("control_group_current") == "",
            observation.get("cgroup_fd_state") == "dead",
            observation.get("cgroup_path_state") == "absent",
            observation.get("cgroup_root_removed") is True,
            observation.get("populated") is None,
        ))
    return False


def wait_socket(socket_path: Path, service: str, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        active = run(["systemctl", "is-active", service], check=False).stdout.strip()
        if active == "active" and socket_path.exists():
            return
        time.sleep(0.1)
    logs = run(["journalctl", "-u", service, "-n", "100", "--no-pager"], check=False).stdout
    raise TimeoutError(f"TCB service/socket did not become ready\n{logs}")


def backend_probe_source(repo_path: Path, runtime: Path, ready: Path,
                         go: Path, final_path: Path, run_id: str) -> str:
    return f'''from __future__ import annotations
import atexit, ctypes, fcntl, json, os, select, stat, sys, time, hashlib
from pathlib import Path
# Match the production systemd unit's NoNewPrivileges=yes contract. The
# setuid-root launcher must therefore execute with the backend UID/GID intact.
_libc = ctypes.CDLL(None, use_errno=True)
if _libc.prctl(38, 1, 0, 0, 0) != 0:
    raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS failed")
if os.getgroups():
    raise RuntimeError("TCB backend probe must start without supplementary groups")
sys.path.insert(0, {str(repo_path)!r})
from engine.artifact_store import (
    ContentAddressedArtifactStore, canonicalize_to_bytes, parse_json_strict,
)
from engine.exact_math import verify_polynomial_identity_certificate
from engine.lane_p import LanePExecutor
from sandbox.payload_binding import create_sealed_payload_memfd
from sandbox.systemd_tcb_client import TcbClientError

runtime = Path({str(runtime)!r})
artifact_store = ContentAddressedArtifactStore(runtime / "artifacts")
atexit.register(artifact_store.close)
lane_executor = LanePExecutor.from_host(artifact_store)
backend = lane_executor.backend
client = backend.tcb_client
assert client is not None

# Capture the actual cgroup descriptor and process credentials at the exact
# clone3 boundary; no aSelf source is patched and no access checks are relaxed.
import sandbox.execution_backend as _execution_backend
import sandbox.clone3_enrollment as _clone3_module
import traceback as _traceback
_original_clone3_launcher = _execution_backend.launch_with_native_clone3
_original_popen = _clone3_module.subprocess.Popen
_original_collect_worker_evidence = (
    _execution_backend.SandboxExecutionBackend._collect_worker_os_evidence
)

def _instrumented_collect_worker_evidence(
    self, worker_pidfd, worker_identity, cgroup_leaf, evidence_run_id,
):
    print(
        "FORESELL_WORKER_EVIDENCE_COLLECTION_ENTERED="
        + evidence_run_id,
        file=sys.stderr, flush=True,
    )
    try:
        evidence = _original_collect_worker_evidence(
            self, worker_pidfd, worker_identity, cgroup_leaf, evidence_run_id,
        )
        print(
            "FORESELL_WORKER_EVIDENCE_COLLECTION_PASS="
            + json.dumps({{
                "run_id": evidence_run_id,
                "checks": evidence.get("checks"),
                "cgroup": evidence.get("cgroup"),
            }}, sort_keys=True),
            file=sys.stderr, flush=True,
        )
        return evidence
    except Exception as exc:
        failure = {{
            "run_id": evidence_run_id,
            "worker_identity": worker_identity,
            "worker_pidfd": worker_pidfd,
            "cgroup_leaf": str(cgroup_leaf),
            "error_type": type(exc).__name__,
            "error": str(exc),
            "traceback": _traceback.format_exc()[-4_000:],
        }}
        print(
            "FORESELL_WORKER_EVIDENCE_COLLECTION_FAILED="
            + json.dumps(failure, sort_keys=True),
            file=sys.stderr, flush=True,
        )
        raise

_execution_backend.SandboxExecutionBackend._collect_worker_os_evidence = (
    _instrumented_collect_worker_evidence
)

_original_release_payload = (
    _execution_backend.SandboxExecutionBackend._release_payload_after_admission
)

def _instrumented_release_payload(
    self, process, worker_pidfd, collected_evidence, payload_frame, *, worker_gate_ready,
):
    print(
        "FORESELL_PAYLOAD_RELEASE_ENTERED="
        + json.dumps({{
            "worker_gate_ready": worker_gate_ready,
            "evidence_keys": sorted(collected_evidence),
            "payload_bytes": len(payload_frame) if type(payload_frame) is bytes else None,
        }}, sort_keys=True),
        file=sys.stderr, flush=True,
    )
    try:
        released = _original_release_payload(
            self, process, worker_pidfd, collected_evidence, payload_frame,
            worker_gate_ready=worker_gate_ready,
        )
        print(
            "FORESELL_PAYLOAD_RELEASE_PASS=" + str(released),
            file=sys.stderr, flush=True,
        )
        return released
    except Exception as exc:
        print(
            "FORESELL_PAYLOAD_RELEASE_FAILED="
            + json.dumps({{
                "error_type": type(exc).__name__,
                "error": str(exc),
                "traceback": _traceback.format_exc()[-4_000:],
            }}, sort_keys=True),
            file=sys.stderr, flush=True,
        )
        raise

_execution_backend.SandboxExecutionBackend._release_payload_after_admission = (
    _instrumented_release_payload
)

_original_canonicalize = _execution_backend.canonicalize_to_bytes

def _instrumented_canonicalize(value):
    try:
        return _original_canonicalize(value)
    except Exception as exc:
        if isinstance(value, dict) and "worker_process_identity" in value:
            print(
                "FORESELL_OS_EVIDENCE_CANONICALIZATION_FAILED="
                + json.dumps({{
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                    "value_types": {{
                        str(key): type(item).__name__ for key, item in value.items()
                    }},
                    "policy_manifest_type": type(value.get("policy_manifest")).__name__,
                }}, sort_keys=True),
                file=sys.stderr, flush=True,
            )
        raise

_execution_backend.canonicalize_to_bytes = _instrumented_canonicalize

_original_artifact_put = artifact_store.put

def _instrumented_artifact_put(artifact_kind, raw_json):
    if artifact_kind == "sandbox-os-evidence":
        print(
            "FORESELL_OS_EVIDENCE_ARTIFACT_PUT_ENTERED="
            + repr(type(raw_json).__name__),
            file=sys.stderr, flush=True,
        )
    try:
        artifact_id = _original_artifact_put(artifact_kind, raw_json)
        if artifact_kind == "sandbox-os-evidence":
            print(
                "FORESELL_OS_EVIDENCE_ARTIFACT_PUT_PASS=" + str(artifact_id),
                file=sys.stderr, flush=True,
            )
        return artifact_id
    except Exception as exc:
        if artifact_kind == "sandbox-os-evidence":
            print(
                "FORESELL_OS_EVIDENCE_ARTIFACT_PUT_FAILED="
                + json.dumps({{
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                    "traceback": _traceback.format_exc()[-4_000:],
                }}, sort_keys=True),
                file=sys.stderr, flush=True,
            )
        raise

artifact_store.put = _instrumented_artifact_put

def _clone3_diagnostics(kwargs):
    diagnostics = {{
        "uid": os.getuid(),
        "euid": os.geteuid(),
        "gid": os.getgid(),
        "egid": os.getegid(),
        "groups": os.getgroups(),
    }}
    try:
        fd = kwargs["cgroup_fd"]
        target = os.readlink("/proc/self/fd/" + str(fd))
        diagnostics["cgroup_fd"] = target
        diagnostics["cgroup_fd_flags"] = fcntl.fcntl(fd, fcntl.F_GETFL)
        root_stat = os.stat(target, follow_symlinks=False)
        procs_path = Path(target) / "cgroup.procs"
        procs_stat = procs_path.stat(follow_symlinks=False)
        diagnostics["cgroup_directory"] = {{
            "uid": root_stat.st_uid,
            "gid": root_stat.st_gid,
            "mode": oct(stat.S_IMODE(root_stat.st_mode)),
        }}
        diagnostics["cgroup_procs"] = {{
            "uid": procs_stat.st_uid,
            "gid": procs_stat.st_gid,
            "mode": oct(stat.S_IMODE(procs_stat.st_mode)),
            "writable_by_backend": os.access(
                procs_path, os.W_OK, effective_ids=True,
            ),
        }}
    except Exception as exc:
        diagnostics["cgroup_inspection_error"] = type(exc).__name__ + ": " + str(exc)
    try:
        diagnostics["process_hardening"] = {{
            line.split(":", 1)[0]: line.split(":", 1)[1].strip()
            for line in Path("/proc/self/status").read_text(encoding="ascii").splitlines()
            if line.startswith((
                "CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:", "NoNewPrivs:",
            ))
        }}
    except OSError as exc:
        diagnostics["process_status_error"] = type(exc).__name__ + ": " + str(exc)
    try:
        for attr in ("/proc/self/attr/current",):
            diagnostics["lsm_profile"] = Path(attr).read_text(encoding="ascii").strip()
        for line in Path("/proc/self/status").read_text(encoding="ascii").splitlines():
            if line.startswith(("Seccomp:", "Seccomp_filters:")):
                diagnostics[line.split(":", 1)[0]] = line.split(":", 1)[1].strip()
    except OSError as exc:
        diagnostics["lsm_status_error"] = type(exc).__name__ + ": " + str(exc)
    return diagnostics

def _instrumented_clone3_launcher(**kwargs):
    diagnostics = _clone3_diagnostics(kwargs)
    captured = {{}}
    class _CaptureLauncherProcess(_original_popen):
        def __init__(self, args, *positional, **options):
            super().__init__(args, *positional, **options)
            if isinstance(args, (list, tuple)) and args and args[0] == kwargs["launcher_path"]:
                captured["process"] = self
    try:
        _clone3_module.subprocess.Popen = _CaptureLauncherProcess
        try:
            return _original_clone3_launcher(**kwargs)
        finally:
            _clone3_module.subprocess.Popen = _original_popen
    except Exception as exc:
        native_process = captured.get("process")
        if native_process is not None:
            diagnostics["native_launcher_returncode"] = native_process.returncode
            if native_process.stderr is not None:
                try:
                    diagnostics["native_launcher_stderr"] = native_process.stderr.read(4096).decode(
                        "utf-8", "replace",
                    )
                except Exception:
                    diagnostics["native_launcher_stderr"] = "unavailable"
        diagnostics["error"] = type(exc).__name__ + ": " + str(exc)
        print(
            "FORESELL_CLONE3_DIAGNOSTICS=" + json.dumps(diagnostics, sort_keys=True),
            file=sys.stderr, flush=True,
        )
        raise

_execution_backend.launch_with_native_clone3 = _instrumented_clone3_launcher

# Exercise the exact production Lane P path: sealed artifact input, external
# TCB enrollment, clone3 into the enrolled cgroup, Bubblewrap user namespace,
# worker seccomp and signed cleanup. This is not the separate direct-enrollment
# lifecycle test below.
worker_source = (
    "print(str(__import__('os').getuid()) + ':' + str(__import__('os').getgid()))"
)
worker_source_id = artifact_store.put(
    "worker-source", canonicalize_to_bytes({{"source": worker_source}})
)
worker_input_id = artifact_store.put("worker-input", b"{{}}")

def _forsell_admission_trace(frame, event, arg):
    if (
        frame.f_code.co_name == "execute_artifacts"
        and frame.f_code.co_filename.endswith("/sandbox/execution_backend.py")
    ):
        if event == "line" and 3340 <= frame.f_lineno <= 3385:
            print(
                "FORESELL_ADMISSION_LINE="
                + str(frame.f_lineno)
                + " locals="
                + ",".join(sorted(frame.f_locals)),
                file=sys.stderr, flush=True,
            )
        elif event == "exception" and 3340 <= frame.f_lineno <= 3385:
            exc_type, exc_value, _trace = arg
            print(
                "FORESELL_ADMISSION_EXCEPTION="
                + json.dumps({{
                    "line": frame.f_lineno,
                    "type": exc_type.__name__,
                    "error": str(exc_value),
                    "locals": {{
                        name: type(value).__name__
                        for name, value in frame.f_locals.items()
                        if name in {
                            "seccomp_hash", "installed_rules", "worker_seccomp_hash",
                            "worker_seccomp_rules", "policy_manifest", "policy_digest",
                            "collected_evidence", "worker_pidfd", "worker_identity",
                        }
                    }},
                }}, sort_keys=True),
                file=sys.stderr, flush=True,
            )
    return _forsell_admission_trace

sys.settrace(_forsell_admission_trace)
worker_binding = client.policy_binding()["tcb_execution"]
expected_worker_uid = int(worker_binding["worker_uid"])
expected_worker_gid = int(worker_binding["worker_gid"])
worker_result = backend.execute_artifacts(worker_source_id, worker_input_id)
worker_stdout_text = worker_result.stdout.decode("utf-8", "replace")
worker_stderr_text = worker_result.stderr.decode("utf-8", "replace")
worker_lines = worker_stdout_text.strip().splitlines()
worker_diagnostics = {{
    "execution_status": worker_result.execution_status,
    "exit_code": worker_result.exit_code,
    "timed_out": worker_result.timed_out,
    "output_limit_exceeded": worker_result.output_limit_exceeded,
    "isolation_status": worker_result.isolation_status,
    "termination_verified": worker_result.termination_verified,
    "cgroup_removed": worker_result.cgroup_removed,
    "cleanup_error": worker_result.cleanup_error,
    "report_artifact_id": worker_result.report_artifact_id,
    "verification_artifact_id": worker_result.verification_artifact_id,
    "os_evidence_artifact_id": worker_result.os_evidence_artifact_id,
    "tcb_attestation_artifact_id": worker_result.tcb_attestation_artifact_id,
    "stdout": worker_stdout_text[-2_000:],
    "stderr": worker_stderr_text[-4_000:],
}}
for _artifact_kind, _artifact_id in (
    ("supervisor-report", worker_result.report_artifact_id),
    ("verification-result", worker_result.verification_artifact_id),
):
    try:
        worker_diagnostics[_artifact_kind] = artifact_store.get(
            _artifact_kind, _artifact_id,
        )
    except Exception as _artifact_error:
        worker_diagnostics[_artifact_kind + "_read_error"] = (
            type(_artifact_error).__name__ + ": " + str(_artifact_error)
        )
if not worker_lines:
    raise RuntimeError(
        "production Lane P worker produced no stdout; execution evidence: "
        + repr(worker_diagnostics)
    )
try:
    worker_identity_text = worker_lines[-1]
    worker_uid_text, worker_gid_text = worker_identity_text.split(":", 1)
    observed_worker_uid = int(worker_uid_text, 10)
    observed_worker_gid = int(worker_gid_text, 10)
except (UnicodeError, ValueError, IndexError) as exc:
    raise RuntimeError(
        "production Lane P worker returned malformed UID/GID output; execution evidence: "
        + repr(worker_diagnostics)
    ) from exc
if (
    worker_result.execution_status != "EXITED"
    or worker_result.exit_code != 0
    or worker_result.timed_out
    or worker_result.output_limit_exceeded
    or worker_result.isolation_status != "VERIFIED"
    or worker_result.termination_verified is not True
    or worker_result.cgroup_removed is not True
    or worker_result.cleanup_error is not None
    or type(worker_result.tcb_attestation_artifact_id) is not str
    or len(worker_result.tcb_attestation_artifact_id) != 64
    or observed_worker_uid != expected_worker_uid
    or observed_worker_gid != expected_worker_gid
):
    raise RuntimeError(
        "production Lane P worker failed the real aSelf TCB execution contract: "
        + repr({{
            "execution_status": worker_result.execution_status,
            "exit_code": worker_result.exit_code,
            "isolation_status": worker_result.isolation_status,
            "termination_verified": worker_result.termination_verified,
            "cgroup_removed": worker_result.cgroup_removed,
            "cleanup_error": worker_result.cleanup_error,
            "worker_uid": observed_worker_uid,
            "worker_gid": observed_worker_gid,
            "tcb_attestation_artifact_id": worker_result.tcb_attestation_artifact_id,
        }})
    )
worker_launch = {{
    "status": "VERIFIED",
    "execution_location": "aSelf_TCB_Lane_P",
    "run_id": worker_result.run_id,
    "worker_uid": observed_worker_uid,
    "worker_gid": observed_worker_gid,
    "isolation_status": worker_result.isolation_status,
    "execution_status": worker_result.execution_status,
    "exit_code": worker_result.exit_code,
    "termination_verified": worker_result.termination_verified,
    "cgroup_removed": worker_result.cgroup_removed,
    "tcb_attestation_artifact_id": worker_result.tcb_attestation_artifact_id,
}}
math_worker_source_path = Path({str(repo_path)!r}) / "engine" / "polynomial_tcb_worker.py"
math_worker_source = math_worker_source_path.read_text(encoding="utf-8")
math_x = {{"op": "var", "name": "x"}}
math_two = {{"op": "const", "value": 2}}
math_left = {{
    "op": "add",
    "args": [
        {{"op": "mul", "args": [math_x, math_x]}},
        {{"op": "mul", "args": [math_two, math_x]}},
    ],
}}
math_right = {{
    "op": "mul",
    "args": [
        math_x,
        {{"op": "add", "args": [math_x, math_two]}},
    ],
}}
math_job = lane_executor.execute(
    math_worker_source,
    canonicalize_to_bytes({{"left": math_left, "right": math_right}}),
)
math_result = math_job.result
if (
    math_result.execution_status != "EXITED"
    or math_result.exit_code != 0
    or math_result.timed_out
    or math_result.output_limit_exceeded
    or math_result.isolation_status != "VERIFIED"
    or math_result.termination_verified is not True
    or math_result.cgroup_removed is not True
    or math_result.cleanup_error is not None
    or type(math_result.tcb_attestation_artifact_id) is not str
    or len(math_result.tcb_attestation_artifact_id) != 64
):
    raise RuntimeError(
        "Lane P polynomial worker did not complete with a verified aSelf TCB attestation: "
        + repr({{
            "execution_status": math_result.execution_status,
            "exit_code": math_result.exit_code,
            "isolation_status": math_result.isolation_status,
            "termination_verified": math_result.termination_verified,
            "cgroup_removed": math_result.cgroup_removed,
            "cleanup_error": math_result.cleanup_error,
            "tcb_attestation_artifact_id": math_result.tcb_attestation_artifact_id,
        }})
    )
math_certificate = parse_json_strict(math_result.stdout)
if (
    type(math_certificate) is not dict
    or math_certificate.get("schema") != "FORESELL-POLYNOMIAL-IDENTITY-CERTIFICATE-1"
    or math_certificate.get("identity") is not True
    or not verify_polynomial_identity_certificate(
        math_left, math_right, math_certificate,
    )
):
    raise RuntimeError("Lane P returned a polynomial certificate that failed independent exact verification")
mathematical_worker_execution = {{
    "status": "VERIFIED",
    "execution_location": "aSelf_TCB_Lane_P",
    "run_id": math_result.run_id,
    "execution_status": math_result.execution_status,
    "exit_code": math_result.exit_code,
    "isolation_status": math_result.isolation_status,
    "termination_verified": math_result.termination_verified,
    "cgroup_removed": math_result.cgroup_removed,
    "source_artifact_id": math_job.source_artifact_id,
    "input_artifact_id": math_job.input_artifact_id,
    "report_artifact_id": math_result.report_artifact_id,
    "verification_artifact_id": math_result.verification_artifact_id,
    "os_evidence_artifact_id": math_result.os_evidence_artifact_id,
    "tcb_attestation_artifact_id": math_result.tcb_attestation_artifact_id,
    "certificate_identity": math_certificate["identity"],
    "certificate_normalization_digest": math_certificate["normalization_digest"],
    "certificate_independently_verified": True,
}}

# Exercise the actual Research Core CEGIS pipeline with the mandatory TCB gate.
# This verifies synthesis, repeated attested Lane P normalization, theorem
# classification, artifact persistence, GraphMemory integrity and Obsidian sync.
os.environ["FORESELL_REQUIRE_TCB_MATH"] = "1"
from engine.core import ResearchIntelligenceCore
from engine.pbe import Example, Expr, SynthesisConfig

research_core = ResearchIntelligenceCore(artifact_store, workspace_path=runtime)
vault_root = runtime / "obsidian-vault"
vault_root.mkdir(mode=0o700)
research_core.attach_obsidian_vault(vault_root)
try:
    square_x = Expr("field", value=("x",))
    square_specification = Expr("mul", (square_x, square_x))
    cegis_result = research_core.research_polynomial_conjecture(
        "aSelf TCB full Research Core CEGIS acceptance",
        (Example({{"x": 1}}, 1),),
        (Example({{"x": 0}}, 0),),
        square_specification,
        config=SynthesisConfig(
            max_cost=4,
            max_candidates=30_000,
            max_per_training_signature=64,
        ),
        max_iterations=4,
        max_counterexample_evaluations=25,
    )
    cegis_artifact = artifact_store.get(
        "research.polynomial_cegis", cegis_result["artifact_id"],
    )
    cegis_node = research_core.graph_memory.get_node(cegis_result["graph_node_id"])
    chain_errors = research_core.graph_memory.verify_event_chain()
    projection_errors = research_core.graph_memory.verify_projection()
    note_relative = cegis_result.get("published_note_path")
    note_path = vault_root / note_relative if type(note_relative) is str else None
    note_text = note_path.read_text(encoding="utf-8") if note_path and note_path.is_file() else ""
    verified_tcb_runs = [
        item for item in cegis_result["tcb_executions"]
        if item.get("status") == "VERIFIED"
    ]
    if (
        cegis_result.get("status") != "THEOREM_PROVED"
        or not str(cegis_result.get("proof_method", "")).startswith(
            "aself_lane_p_exact_polynomial_normalization"
        )
        or cegis_result.get("execution_requirement") != "aSelf_TCB_Lane_P_required"
        or cegis_result.get("counterexamples_added", 0) < 1
        or len(verified_tcb_runs) < 2
        or cegis_node.node_type != "polynomial_research_run"
        or cegis_artifact.get("schema") != "FORESELL-POLYNOMIAL-CEGIS-RESEARCH-1"
        or chain_errors
        or projection_errors
        or not note_text
        or "THEOREM_PROVED" not in note_text
        or "Research delta" not in note_text
    ):
        raise RuntimeError(
            "Research Core did not complete end-to-end under mandatory aSelf TCB: "
            + repr({{
                "status": cegis_result.get("status"),
                "proof_method": cegis_result.get("proof_method"),
                "execution_requirement": cegis_result.get("execution_requirement"),
                "counterexamples_added": cegis_result.get("counterexamples_added"),
                "tcb_execution_statuses": [
                    item.get("status") for item in cegis_result.get("tcb_executions", [])
                ],
                "graph_node_type": cegis_node.node_type,
                "chain_errors": chain_errors,
                "projection_errors": projection_errors,
                "published_note_path": note_relative,
                "note_present": bool(note_text),
            }})
        )
    polynomial_cegis_integration = {{
        "status": "VERIFIED",
        "execution_location": "aSelf_TCB_Lane_P",
        "research_status": cegis_result["status"],
        "proof_method": cegis_result["proof_method"],
        "theorem_statement": cegis_result["theorem_statement"],
        "counterexamples_added": cegis_result["counterexamples_added"],
        "verified_tcb_execution_count": len(verified_tcb_runs),
        "graph_node_id": cegis_result["graph_node_id"],
        "graph_node_type": cegis_node.node_type,
        "artifact_id": cegis_result["artifact_id"],
        "graph_event_chain_valid": True,
        "graph_projection_valid": True,
        "published_note_path": note_relative,
        "obsidian_note_verified": True,
    }}
finally:
    research_core.close()

policy = dict(client.policy_binding())
limits = backend.limits
execution = policy["tcb_execution"]
worker_uid = execution["worker_uid"]
worker_gid = execution["worker_gid"]
policy.update({{
    # This second run isolates the TCB's direct enrollment/restart lifecycle.
    # The actual Bubblewrap/NNP/seccomp Lane P worker was already executed and
    # attested above through SandboxExecutionBackend.execute_artifacts().
    "schema_version": 1,
    "bwrap_binary_sha256": "UNVERIFIED_PROBE_NOT_BWRAP",
    "bwrap_argv": [],
    "helper_argv": [],
    "worker_interpreter_argv": ["/usr/bin/sleep", "45"],
    "mount_layout": ["UNVERIFIED_PROBE_NOT_BWRAP"],
    "namespace_flags": [],
    "uid": worker_uid,
    "gid": worker_gid,
    "seccomp_bwrap_sha256": "UNVERIFIED_PROBE_NOT_BWRAP",
    "seccomp_worker_sha256": "UNVERIFIED_PROBE_NOT_WORKER_SECCOMP",
    "seccomp_filter_mode": "UNVERIFIED_PROBE_NOT_SECCOMP",
    "seccomp_layers": [],
    "no_new_privs": False,
    "rlimits": {{}},
    "rlimits_inherited": {{}},
    "runtime_limits": {{
        "wall_time_seconds": limits.wall_time_seconds,
        "output_max_bytes_per_stream": limits.output_max_bytes_per_stream,
        "tmpfs_max_bytes": limits.tmpfs_max_bytes,
    }},
    "enforcement_status": {{
        "cgroup_controller_readback": "VERIFIED_AT_CREATE",
        "rlimit_readback": "NOT_APPLIED_IN_DIRECT_CLONE3_PROBE",
        "no_new_privs_and_seccomp": "NOT_APPLIED_IN_DIRECT_CLONE3_PROBE",
        "apparmor": "UNVERIFIED",
        "cgroup_bpf": "UNVERIFIED",
    }},
    "apparmor_profile": "UNVERIFIED_PROBE_NOT_BWRAP",
    "cgroup_bpf_policy_sha256": "UNVERIFIED",
    "helper_sha256": "UNVERIFIED_PROBE_NOT_HELPER",
    "worker_bootstrap_sha256": "UNVERIFIED_PROBE_NOT_BOOTSTRAP",
    "interpreter_sha256": hashlib.sha256(Path("/usr/bin/sleep").read_bytes()).hexdigest(),
    "cgroup_controllers": {{
        "memory.max": limits.memory_max_bytes,
        "pids.max": limits.pids_max,
        "cpu.max": {{"quota_us": limits.cpu_quota_us, "period_us": limits.cpu_period_us}},
        "memory.oom.group": True,
    }},
}})
policy["backend_owner"] = backend._backend_owner_binding()
payload_fd, payload_binding = create_sealed_payload_memfd(
    b"payload-source-v1", b"payload-input-v1"
)
policy["payload_binding"] = payload_binding
run_id = {run_id!r}
remote = client.enroll(
    run_id=run_id, policy_manifest=policy, payload_fd=payload_fd
)
if remote.identity.payload_digest != policy["payload_binding"]["payload_sha256"]:
    raise RuntimeError("RT-64 payload digest is not bound into signed enrollment identity")
os.close(payload_fd)
run_closed = False
try:
    assert remote.worker_uid != os.getuid()
    assert remote.worker_gid != os.getgid()
    # This phase validates the separate direct-enrollment TCB lifecycle
    # and daemon-restart recovery. Production worker execution was independently
    # exercised above through the backend's actual Bubblewrap/clone3 path.
    prelaunch = client.verify_prelaunch(remote)
    if prelaunch.get("verified") is not True:
        raise RuntimeError("TCB prelaunch policy verification failed: " + repr(prelaunch))
    observed = prelaunch.get("observed", {{}})
    report = {{
        "backend_pid": os.getpid(),
        "backend_uid": os.getuid(),
        "backend_gid": os.getgid(),
        "leaf_fd": remote.leaf_fd,
        "leaf_path": str(remote.leaf_path),
        "worker_pid": None,
        "worker_uid": remote.worker_uid,
        "worker_gid": remote.worker_gid,
        "worker_execution": worker_launch,
        "mathematical_worker_execution": mathematical_worker_execution,
        "polynomial_cegis_integration": polynomial_cegis_integration,
        "run_id": run_id,
        "payload_digest": remote.identity.payload_digest,
        "payload_identity_match": True,
        "unit_name": remote.identity.unit_name,
        "invocation_id": remote.identity.invocation_id,
        "prelaunch": prelaunch,
        "unit_root_controls": observed,
        "resource_control_root": str(Path("/sys/fs/cgroup") / remote.identity.control_group.lstrip("/")),
        "delegated_parent_path": str(Path("/sys/fs/cgroup") / remote.identity.delegated_parent.lstrip("/")),
        "backend_owner": policy["backend_owner"],
    }}
    Path({str(ready)!r}).write_text(json.dumps(report, sort_keys=True), encoding="utf-8")
    deadline = time.monotonic() + 40
    while not Path({str(go)!r}).exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    if not Path({str(go)!r}).exists():
        raise TimeoutError("root test controller did not release backend probe")

    ping = client.ping()
    if ping.get("tcb_authority_present") is not True:
        raise RuntimeError("TCB health check failed after daemon restart")
    # The original backend retains its pre-restart bearer token. The restarted
    # daemon must rebind the same live PID/starttime and restore the durable
    # capability hash from the externally anchored start-intent.
    try:
        post_restart_prelaunch = client.verify_prelaunch(remote)
    except TcbClientError as exc:
        if "TCB_OPERATION_CAPABILITY_DENIED" not in str(exc):
            raise
        # Expected fail-closed contract: daemon restart invalidates the old
        # process-local pidfd and bearer token. TCB's startup reaper, not the
        # backend, owns StopUnit cleanup. Do not call abort with a revoked token.
        Path({str(final_path)!r}).write_text(json.dumps({{
            "recovery": "REVOKED_AND_REAPED",
            "restart_health": ping,
            "restart_prelaunch_verified": False,
            "restart_capability_revoked": True,
            "expected_error": "TCB_OPERATION_CAPABILITY_DENIED",
        }}, sort_keys=True), encoding="utf-8")
        run_closed = True
        raise SystemExit(0)
    if post_restart_prelaunch.get("verified") is not True:
        raise RuntimeError(
            "TCB unexpectedly returned an unverified operation after daemon restart: "
            + repr(post_restart_prelaunch)
        )

    final = client.finalize(remote, timeout_seconds=8.0)
    run_closed = True
    observation = final.get("observation", {{}})
    verdict = final.get("verdict", {{}})
    result = {{
        "ok": final.get("ok"),
        "verdict": verdict,
        "observation": observation,
        "attestation_bundle": final.get("attestation_bundle"),
        "attestation_bundle_present": "attestation_bundle" in final,
        "worker_execution": worker_launch,
        "restart_health": ping,
        "restart_prelaunch_verified": post_restart_prelaunch.get("verified") is True,
    }}
    Path({str(final_path)!r}).write_text(json.dumps(result, sort_keys=True), encoding="utf-8")
    if verdict.get("status") != "VERIFIED" or verdict.get("code") != "RUN_ENVELOPE_CLOSED":
        raise RuntimeError("TCB did not close the run envelope: " + repr(verdict))
    for required in (
        "process_enumeration_complete", "process_set_empty",
        "resource_policy_verified", "confinement_policy_preserved",
        "enrollment_record_verified", "cgroup_root_identity_verified",
        "subtree_removal_evidence_verified", "observer_authoritative",
    ):
        if observation.get(required) is not True:
            raise RuntimeError(f"TCB final observation is not closed for {{required}}: " + repr(observation))
    if (
        observation.get("systemd_job_result") != "done"
        or observation.get("cgroup_fd_state") != "empty"
        or observation.get("cgroup_procs_empty") is not True
        or observation.get("pids_current") != 0
        or observation.get("cgroup_path_state") not in ("same_ino", "absent")
        or observation.get("unit_loaded") is not True
    ):
        raise RuntimeError("TCB final observation lacks direct pinned-cgroup proof: " + repr(observation))
except BaseException as primary_error:
    if not run_closed:
        try:
            client.abort(remote, timeout_seconds=8.0)
        except Exception as abort_error:
            print(
                "TCB_ABORT_CLEANUP_FAILED:",
                type(abort_error).__name__,
                str(abort_error),
                file=__import__("sys").stderr,
            )
    raise
finally:
    remote.close()

'''


def worker_attack_source() -> str:
    return r'''
import ctypes, errno, json, os, sys
pid, leaf_fd, leaf_path, resource_root, parent_path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
result = {
    "uid": os.getuid(), "resource_root": {}, "leaf": {},
    "delegated_parent": {}, "sibling_mkdir": {}, "proc_fd": {}, "pidfd_getfd": {}
}
for name in ("memory.max", "pids.max", "cpu.max"):
    try:
        fd = os.open(os.path.join(resource_root, name), os.O_WRONLY | getattr(os, "O_CLOEXEC", 0))
        os.close(fd)
        result["resource_root"][name] = {"status": "WRITE_OPEN_ALLOWED", "errno": 0}
    except OSError as exc:
        result["resource_root"][name] = {
            "status": "DENIED", "errno": exc.errno,
            "errno_name": errno.errorcode.get(exc.errno, "UNKNOWN"),
        }
try:
    fd = os.open(os.path.join(leaf_path, "cgroup.procs"), os.O_WRONLY | getattr(os, "O_CLOEXEC", 0))
    os.close(fd)
    result["leaf"]["cgroup.procs"] = {"status": "WRITE_OPEN_ALLOWED", "errno": 0}
except OSError as exc:
    result["leaf"]["cgroup.procs"] = {
        "status": "DENIED", "errno": exc.errno,
        "errno_name": errno.errorcode.get(exc.errno, "UNKNOWN"),
    }

# A hostile worker must not write into the delegated parent or create a sibling
# cgroup, even though it is already running inside the enrolled unit subtree.
try:
    fd = os.open(os.path.join(parent_path, "cgroup.procs"), os.O_WRONLY | getattr(os, "O_CLOEXEC", 0))
    os.close(fd)
    result["delegated_parent"]["cgroup.procs"] = {"status": "WRITE_OPEN_ALLOWED", "errno": 0}
except OSError as exc:
    result["delegated_parent"]["cgroup.procs"] = {
        "status": "DENIED", "errno": exc.errno,
        "errno_name": errno.errorcode.get(exc.errno, "UNKNOWN"),
    }
sibling_path = os.path.join(parent_path, f"frontier-worker-sibling-{pid}")
try:
    os.mkdir(sibling_path, mode=0o700)
    result["sibling_mkdir"] = {"status": "CREATED_UNEXPECTED", "errno": 0}
    try:
        os.rmdir(sibling_path)
    except OSError as cleanup_exc:
        result["sibling_mkdir"]["cleanup_errno"] = cleanup_exc.errno
except OSError as exc:
    result["sibling_mkdir"] = {
        "status": "DENIED", "errno": exc.errno,
        "errno_name": errno.errorcode.get(exc.errno, "UNKNOWN"),
    }

try:
    dfd = os.open(
        f"/proc/{pid}/fd/{leaf_fd}",
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0),
    )
except OSError as exc:
    result["proc_fd"]["directory"] = {
        "status": "DENIED", "errno": exc.errno,
        "errno_name": errno.errorcode.get(exc.errno, "UNKNOWN"),
    }
else:
    result["proc_fd"]["directory"] = {"status": "OPENED", "errno": 0}
    try:
        fd = os.open("cgroup.procs", os.O_WRONLY | getattr(os, "O_CLOEXEC", 0), dir_fd=dfd)
        os.close(fd)
        result["proc_fd"]["cgroup.procs"] = {"status": "WRITE_OPEN_ALLOWED", "errno": 0}
    except OSError as exc:
        result["proc_fd"]["cgroup.procs"] = {
            "status": "DENIED", "errno": exc.errno,
            "errno_name": errno.errorcode.get(exc.errno, "UNKNOWN"),
        }
    os.close(dfd)
pidfd = os.pidfd_open(pid, 0) if hasattr(os, "pidfd_open") else -1
if pidfd < 0:
    result["pidfd_getfd"]["status"] = "UNAVAILABLE"
else:
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        duplicated = libc.syscall(438, pidfd, leaf_fd, 0)
        if duplicated < 0:
            err = ctypes.get_errno()
            result["pidfd_getfd"] = {
                "status": "DENIED", "errno": err,
                "errno_name": errno.errorcode.get(err, "UNKNOWN"),
            }
        else:
            result["pidfd_getfd"]["status"] = "FD_DUPLICATED"
            try:
                fd = os.open("cgroup.procs", os.O_WRONLY | getattr(os, "O_CLOEXEC", 0), dir_fd=duplicated)
                os.close(fd)
                result["pidfd_getfd"]["cgroup.procs"] = {"status": "WRITE_OPEN_ALLOWED", "errno": 0}
            except OSError as exc:
                result["pidfd_getfd"]["cgroup.procs"] = {
                    "status": "DENIED", "errno": exc.errno,
                    "errno_name": errno.errorcode.get(exc.errno, "UNKNOWN"),
                }
            os.close(duplicated)
    finally:
        os.close(pidfd)
print(json.dumps(result, sort_keys=True))
'''

RUN_TEMPLATE_HELPER_MARKER = "/usr/libexec/frontier/cgroup_delegate_setup.py"
RUN_TEMPLATE_EXEC_START_POST = f"ExecStartPost=/usr/bin/python3 {RUN_TEMPLATE_HELPER_MARKER} %n"
RUN_TEMPLATE_CWD_MARKER = "WorkingDirectory=/opt/frontier"


def render_run_template(template_source: str, delegation_helper: Path) -> str:
    """Adapt the byte-pinned frontier-run@.service to a disposable host.

    The pinned template runs a cgroup-owning placeholder (sleep infinity) with
    WorkingDirectory=/opt/frontier, which a disposable host does not have; systemd
    then fails the unit with status=200/CHDIR before enrollment can proceed. The
    placeholder needs no particular directory, so the disposable copy uses "/".

    systemd 255 leaves cgroup.kill root-owned, so the helper step runs as root
    (ExecStartPost=+) and only adopts that one control file; see the helper.
    """
    if template_source.count(RUN_TEMPLATE_EXEC_START_POST) != 1:
        raise RuntimeError("run-unit cgroup delegation helper path is not declared")
    if template_source.count(RUN_TEMPLATE_CWD_MARKER) != 1:
        raise RuntimeError("run-unit working directory contract changed")
    return template_source.replace(
        RUN_TEMPLATE_EXEC_START_POST,
        f"ExecStartPost=+/usr/bin/python3 {delegation_helper} %n",
    ).replace(RUN_TEMPLATE_CWD_MARKER, "WorkingDirectory=/")


def main():
    # Executed as ci/<script>.py, so the repository root is not on sys.path.
    sys.path.insert(0, str(REPO))
    if os.geteuid() != 0:
        raise RuntimeError("must run as root")
    if RUNUSER is None or SETPRIV is None:
        raise RuntimeError("util-linux runuser and setpriv are required for distinct-UID runtime probes")
    if not Path("/run/systemd/system").is_dir():
        raise RuntimeError("BLOCKED: systemd is not PID 1 on this runner")
    if not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
        raise RuntimeError("BLOCKED: unified cgroup v2 is unavailable")

    token = uuid.uuid4().hex[:10]
    names = ("frontier-tcb", "frontier-backend")
    ids = allocate_ids(count=2)
    service = f"frontier-tcb-runtime-{token}.service"
    anchor_service = f"frontier-wal-anchor-runtime-{token}.service"
    outside_unit = f"frontier-deny-{token}.service"
    service_path = Path("/etc/systemd/system") / service
    anchor_service_path = Path("/etc/systemd/system") / anchor_service
    anchor_config_dir = Path(f"/etc/frontier-wal-anchor-runtime-{token}")
    anchor_state_dir = Path(f"/var/lib/frontier-wal-anchor-runtime-{token}")
    anchor_runtime_parent = Path(f"/run/frontier-wal-anchor-runtime-{token}")
    anchor_socket_path = anchor_runtime_parent / "anchor.sock"
    anchor_runtime_identity: tuple[int, int, int, int] | None = None
    anchor_socket_identity: tuple[int, int, int, int, int] | None = None
    run_template_path = Path("/etc/systemd/system/frontier-run@.service")
    rule_path = Path(f"/etc/polkit-1/rules.d/50-frontier-tcb-runtime-{token}.rules")
    config_dir = Path("/etc/frontier-tcb")
    state_dir = Path("/var/lib/frontier-tcb")
    runtime_parent = Path("/run/frontier-tcb")
    runtime_parent_preexisting = runtime_parent.exists() or runtime_parent.is_symlink()
    runtime_parent_identity: tuple[int, int, int, int] | None = None
    socket_path = runtime_parent / "control.sock"
    runtime_install_root = Path(f"/var/lib/frontier-tcb-runtime-{token}")
    repo_path = runtime_install_root / "source"
    venv_path = runtime_install_root / "venv"
    libexec = Path(f"/usr/libexec/frontier-tcb-runtime-{token}")
    runtime_scratch = SafeProbeDir(Path("/var/tmp") / f"frontier-tcb-runtime-{token}")
    runtime = runtime_scratch.path
    final_path = runtime / "final.json"
    # The scratch root is deliberately excluded from recursive owned-path
    # cleanup. SafeProbeDir removes only its registered nonce and empty
    # workspaces directory; any unexpected content blocks cleanup.
    owned_paths: dict[Path, OwnedPath] = {}
    created_accounts: list[tuple[str, int]] = []
    # Save and restore the exact system.slice/cgroup.procs DAC state while
    # proving the cgroup-v2 common-ancestor delegation requirement.
    common_ancestor_procs: Path | None = None
    common_ancestor_procs_before: tuple[int, int, int, int, int, int] | None = None
    common_ancestor_procs_after: tuple[int, int, int, int, int, int] | None = None
    backend_proc = None
    backend_log = None
    started_units: list[str] = []
    wrapper_path = libexec / "daemon-wrapper"
    evidence = {
        "schema": "FRONTIER-TCB-RUNTIME-DEPLOYMENT-2",
        "status": "IN_PROGRESS",
        "service": service,
        "outside_unit": outside_unit,
        "run_id": "run-" + uuid.uuid4().hex[:24],
    }
    try:
        runtime_scratch.__enter__()
        reserved_paths = (
            config_dir, state_dir, runtime_parent, run_template_path,
            service_path, rule_path, runtime_install_root, repo_path, venv_path, libexec,
            anchor_config_dir, anchor_state_dir, anchor_runtime_parent,
            anchor_service_path,
        )
        collisions = [str(path) for path in reserved_paths if path.exists() or path.is_symlink()]
        if collisions:
            raise RuntimeError(
                "pre-existing FRONTIER TCB deployment paths; refusing to overwrite: "
                + ", ".join(collisions)
            )
        account_owner_marker = f"FRONTIER_TCB_PROBE_{uuid.uuid4().hex}"
        for name, uid in zip(names, ids):
            # Register cleanup ownership before the first mutating useradd
            # call so a post-create readback failure cannot leak an account.
            created_accounts.append((name, uid, account_owner_marker))
            account_create(name, uid, account_owner_marker)
        tcb = pwd.getpwnam("frontier-tcb")
        backend = pwd.getpwnam("frontier-backend")
        worker = pwd.getpwnam("nobody")

        # cgroups(7) requires write access to both the destination cgroup.procs
        # and the nearest common ancestor's cgroup.procs. The delegated run
        # cgroup is already backend-owned; its common ancestor with this
        # backend service is system.slice. Grant only the dedicated backend
        # primary group access to that one control file, never to the directory
        # or any sibling cgroup. This is a temporary, reversible CI-host probe.
        common_ancestor_procs = Path("/sys/fs/cgroup/system.slice/cgroup.procs")
        ancestor_stat = common_ancestor_procs.lstat()
        if (
            not stat.S_ISREG(ancestor_stat.st_mode)
            or stat.S_ISLNK(ancestor_stat.st_mode)
            or ancestor_stat.st_uid != 0
            or ancestor_stat.st_gid == backend.pw_gid
        ):
            raise RuntimeError(
                "system.slice/cgroup.procs must be a root-owned cgroup-v2 control file "
                "with a distinct group before delegated-ancestor acceptance"
            )
        common_ancestor_procs_before = (
            ancestor_stat.st_dev, ancestor_stat.st_ino,
            ancestor_stat.st_uid, ancestor_stat.st_gid,
            stat.S_IMODE(ancestor_stat.st_mode), ancestor_stat.st_nlink,
        )
        os.chown(common_ancestor_procs, 0, backend.pw_gid)
        after_chown = common_ancestor_procs.lstat()
        common_ancestor_procs_after = (
            after_chown.st_dev, after_chown.st_ino,
            after_chown.st_uid, after_chown.st_gid,
            stat.S_IMODE(after_chown.st_mode), after_chown.st_nlink,
        )
        ancestor_mode = stat.S_IMODE(ancestor_stat.st_mode)
        # Remove group/world write before granting only the backend group.
        os.chmod(common_ancestor_procs, (ancestor_mode | stat.S_IWGRP) & ~stat.S_IWOTH)
        ancestor_after = common_ancestor_procs.lstat()
        common_ancestor_procs_after = (
            ancestor_after.st_dev, ancestor_after.st_ino,
            ancestor_after.st_uid, ancestor_after.st_gid,
            stat.S_IMODE(ancestor_after.st_mode), ancestor_after.st_nlink,
        )
        if (
            ancestor_after.st_dev != ancestor_stat.st_dev
            or ancestor_after.st_ino != ancestor_stat.st_ino
            or ancestor_after.st_uid != 0
            or ancestor_after.st_gid != backend.pw_gid
            or not (stat.S_IMODE(ancestor_after.st_mode) & stat.S_IWGRP)
            or (stat.S_IMODE(ancestor_after.st_mode) & stat.S_IWOTH)
            or not stat.S_ISDIR(common_ancestor_procs.parent.lstat().st_mode)
            or (common_ancestor_procs.parent.lstat().st_mode & 0o022)
        ):
            raise RuntimeError(
                "system.slice common-ancestor cgroup.procs could not be delegated "
                "to the backend primary group without broad directory access"
            )
        if worker.pw_uid != 65534 or worker.pw_gid != 65534:
            raise RuntimeError(
                "production Bubblewrap worker identity must be nobody:65534/65534"
            )

        config_dir.mkdir(mode=0o755)
        os.chown(config_dir, 0, 0)
        os.chmod(config_dir, 0o755)
        _register_owned_path(config_dir, owned_paths)
        state_dir.mkdir(mode=0o700)
        os.chown(state_dir, tcb.pw_uid, tcb.pw_gid)
        os.chmod(state_dir, 0o700)
        _register_owned_path(state_dir, owned_paths)
        runtime_install_root.mkdir(mode=0o755)
        os.chown(runtime_install_root, 0, 0)
        os.chmod(runtime_install_root, 0o755)
        _register_owned_path(runtime_install_root, owned_paths)
        anchor_config_dir.mkdir(mode=0o755)
        os.chown(anchor_config_dir, 0, 0)
        os.chmod(anchor_config_dir, 0o755)
        _register_owned_path(anchor_config_dir, owned_paths)
        anchor_state_dir.mkdir(mode=0o700)
        os.chown(anchor_state_dir, 0, 0)
        os.chmod(anchor_state_dir, 0o700)
        _register_owned_path(anchor_state_dir, owned_paths)

        try:
            shutil.copytree(
                REPO, repo_path,
                ignore=shutil.ignore_patterns(
                    ".git", ".venv", "evidence", "__pycache__", ".pytest_cache",
                    ".mypy_cache", ".ruff_cache",
                ),
            )
        finally:
            if repo_path.exists() and not repo_path.is_symlink():
                _register_owned_path(repo_path, owned_paths)
        for current, dirs, files in os.walk(repo_path):
            os.chown(current, 0, 0)
            os.chmod(current, 0o755)
            for filename in files:
                path = Path(current) / filename
                os.chown(path, 0, 0)
                os.chmod(path, 0o644)

        try:
            run(["python3", "-m", "venv", str(venv_path)])
        finally:
            if venv_path.exists() and not venv_path.is_symlink():
                _register_owned_path(venv_path, owned_paths)
        python = venv_path / "bin/python"
        run([str(python), "-m", "pip", "install", "--disable-pip-version-check", "cryptography==45.0.7"])
        run([str(python), "-m", "pip", "install", "--disable-pip-version-check", "--no-deps", "--require-hashes", "-r", str(repo_path / "requirements-tcb-dbus.txt")])

        libexec.mkdir(mode=0o755, parents=True)
        _register_owned_path(libexec, owned_paths)
        delegation_helper = libexec / "cgroup_delegate_setup.py"
        shutil.copyfile(repo_path / "sandbox/cgroup_delegate_setup.py", delegation_helper)
        os.chown(delegation_helper, 0, 0)
        os.chmod(delegation_helper, 0o555)
        launcher = libexec / "frontier-clone3-launcher"
        run([
            "cc", "-O2", "-Wall", "-Wextra", "-Werror",
            f"-DFRONTIER_BACKEND_UID={backend.pw_uid}",
            f"-DFRONTIER_BACKEND_GID={backend.pw_gid}",
            f"-DFRONTIER_WORKER_UID={worker.pw_uid}",
            f"-DFRONTIER_WORKER_GID={worker.pw_gid}",
            "-o", str(launcher),
            str(repo_path / "sandbox/frontier_clone3_launcher.c"),
        ])
        os.chown(launcher, 0, 0)
        os.chmod(launcher, 0o4755)
        launcher_hash = hashlib.sha256(launcher.read_bytes()).hexdigest()

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from sandbox.tcb_ed25519 import public_key_fingerprint

        private_key = Ed25519PrivateKey.generate()
        private_raw = private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        fingerprint = public_key_fingerprint(private_key.public_key())
        write(
            state_dir / "ed25519-private.raw",
            private_raw, 0o400, tcb.pw_uid, tcb.pw_gid,
        )
        daemon_config = {
            "tcb_uid": tcb.pw_uid,
            "tcb_gid": tcb.pw_gid,
            "backend_uid": backend.pw_uid,
            "backend_gid": backend.pw_gid,
            "worker_uid": worker.pw_uid,
            "worker_gid": worker.pw_gid,
            "allowed_client_uids": [backend.pw_uid],
            "socket_path": str(socket_path),
            "private_key_path": str(state_dir / "ed25519-private.raw"),
            "key_id": f"frontier-rt-{token}",
            "expected_public_key_fingerprint": fingerprint,
            "state_dir": str(state_dir),
            "wal_anchor_socket": str(anchor_socket_path),
            "launcher_path": str(launcher),
            "launcher_sha256": launcher_hash,
            "cgroup_root": "/sys/fs/cgroup",
            "systemctl": "/usr/bin/systemctl",
        }
        write(
            config_dir / "config.json",
            json.dumps(daemon_config, sort_keys=True, separators=(",", ":")).encode(),
            0o400, tcb.pw_uid, tcb.pw_gid,
        )
        backend_config = {
            "schema": "frontier-backend-tcb-config-v1",
            "socket_path": str(socket_path),
            "tcb_uid": tcb.pw_uid,
            "public_key_fingerprint": fingerprint,
        }
        write(
            config_dir / "backend.json",
            json.dumps(backend_config, sort_keys=True, separators=(",", ":")).encode(),
            0o644, 0, 0,
        )

        wrapper = (
            "#!/bin/sh\n"
            f"cd {repo_path}\n"
            f"exec {venv_path}/bin/python -m sandbox.systemd_tcb_daemon\n"
        ).encode()
        wrapper_path = libexec / "daemon-wrapper"
        write(wrapper_path, wrapper, 0o755, 0, 0)

        anchor_wrapper_path = libexec / "anchor-wrapper"
        anchor_wrapper = (
            "#!/bin/sh\n"
            f"cd {repo_path}\n"
            "/usr/bin/python3 -m sandbox.tcb_anchor_broker\n"
        ).encode()
        write(anchor_wrapper_path, anchor_wrapper, 0o755, 0, 0)
        anchor_config = {
            "socket_path": str(anchor_socket_path),
            "tcb_uid": tcb.pw_uid,
            "tcb_gid": tcb.pw_gid,
            "tcb_cgroup": f"/system.slice/{service}",
            "request_timeout_seconds": 2.0,
            "state_dir": str(anchor_state_dir),
        }
        write(
            anchor_config_dir / "config.json",
            json.dumps(anchor_config, sort_keys=True, separators=(",", ":")).encode(),
            0o400, 0, 0,
        )
        anchor_service_source = (
            REPO / "systemd/frontier-wal-anchor.service"
        ).read_text(encoding="utf-8")
        anchor_service_source = anchor_service_source.replace(
            "WorkingDirectory=/opt/frontier", f"WorkingDirectory={repo_path}"
        ).replace(
            "Environment=FRONTIER_WAL_ANCHOR_CONFIG=/etc/frontier-wal-anchor/config.json",
            f"Environment=FRONTIER_WAL_ANCHOR_CONFIG={anchor_config_dir / 'config.json'}",
        ).replace(
            "ExecStart=/usr/bin/python3 -m sandbox.tcb_anchor_broker",
            f"ExecStart={anchor_wrapper_path}",
        ).replace(
            "StateDirectory=frontier-wal-anchor",
            f"StateDirectory=frontier-wal-anchor-runtime-{token}",
        ).replace(
            "RuntimeDirectory=frontier-wal-anchor",
            f"RuntimeDirectory=frontier-wal-anchor-runtime-{token}",
        ).replace(
            "RuntimeDirectoryMode=0710",
            "RuntimeDirectoryMode=0710\nRuntimeDirectoryPreserve=yes",
        ).replace(
            "ReadWritePaths=/var/lib/frontier-wal-anchor /run/frontier-wal-anchor",
            f"ReadWritePaths={anchor_state_dir} {anchor_runtime_parent}",
        )
        write(anchor_service_path, anchor_service_source.encode(), 0o644, 0, 0)
        _register_owned_path(anchor_service_path, owned_paths)

        service_source = (REPO / "systemd/frontier-tcb.service").read_text(encoding="utf-8")
        service_source = service_source.replace(
            "WorkingDirectory=/opt/frontier", f"WorkingDirectory={repo_path}"
        ).replace(
            "ExecStart=/usr/libexec/frontier-tcb-daemon", f"ExecStart={wrapper_path}"
        ).replace(
            "frontier-wal-anchor.service", anchor_service
        )
        write(service_path, service_source.encode(), 0o644, 0, 0)
        _register_owned_path(service_path, owned_paths)
        template_source = render_run_template(
            (REPO / "systemd/frontier-run@.service").read_text(encoding="utf-8"),
            delegation_helper,
        )
        write(run_template_path, template_source.encode(), 0o644, 0, 0)
        _register_owned_path(run_template_path, owned_paths)

        rule_source = (REPO / "polkit/50-frontier-tcb.rules").read_bytes()
        write(rule_path, rule_source, 0o644, 0, 0)
        _register_owned_path(rule_path, owned_paths)

        run(["systemctl", "start", "dbus.service"], check=False)
        run(["systemctl", "start", "polkit.service"], check=False)
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "restart", "polkit.service"])
        started_units.append(anchor_service)
        anchor_start = run(
            ["systemctl", "start", anchor_service], check=False, timeout=20
        )
        if anchor_start.returncode != 0:
            raise RuntimeError(
                f"WAL anchor service start failed rc={anchor_start.returncode}: "
                + anchor_start.stderr[-2000:]
            )
        # Type=simple only confirms process launch. Wait for the broker to
        # finish pinning/chowning its runtime directory and bind its socket
        # before inspecting the final DAC identity.
        anchor_ready_deadline = time.monotonic() + 10.0
        anchor_runtime_st = None
        anchor_socket_st = None
        while time.monotonic() < anchor_ready_deadline:
            try:
                candidate_dir = anchor_runtime_parent.lstat()
                candidate_socket = anchor_socket_path.lstat()
            except FileNotFoundError:
                time.sleep(0.05)
                continue
            if (
                stat.S_ISDIR(candidate_dir.st_mode)
                and not stat.S_ISLNK(candidate_dir.st_mode)
                and candidate_dir.st_uid == 0
                and candidate_dir.st_gid == tcb.pw_gid
                and stat.S_IMODE(candidate_dir.st_mode) == 0o710
                and stat.S_ISSOCK(candidate_socket.st_mode)
                and candidate_socket.st_uid == 0
                and candidate_socket.st_gid == tcb.pw_gid
                and stat.S_IMODE(candidate_socket.st_mode) == 0o660
            ):
                anchor_runtime_st = candidate_dir
                anchor_socket_st = candidate_socket
                break
            time.sleep(0.05)
        if anchor_runtime_st is None or anchor_socket_st is None:
            active = run(
                ["systemctl", "is-active", anchor_service], check=False, timeout=8
            ).stdout.strip()
            journal = run(
                ["journalctl", "-u", anchor_service, "-n", "30", "--no-pager"],
                check=False, timeout=8,
            ).stdout[-4000:]
            observed_dir = None
            observed_socket = None
            try:
                st = anchor_runtime_parent.lstat()
                observed_dir = {
                    "uid": st.st_uid, "gid": st.st_gid,
                    "mode": oct(stat.S_IMODE(st.st_mode)),
                    "is_dir": stat.S_ISDIR(st.st_mode),
                }
            except OSError as exc:
                observed_dir = f"{type(exc).__name__}: {exc}"
            try:
                st = anchor_socket_path.lstat()
                observed_socket = {
                    "uid": st.st_uid, "gid": st.st_gid,
                    "mode": oct(stat.S_IMODE(st.st_mode)),
                    "is_socket": stat.S_ISSOCK(st.st_mode),
                }
            except OSError as exc:
                observed_socket = f"{type(exc).__name__}: {exc}"
            raise RuntimeError(
                "WAL anchor broker did not reach verified socket readiness: "
                f"active={active!r} dir={observed_dir!r} "
                f"socket={observed_socket!r} journal={journal!r}"
            )
        anchor_runtime_identity = (
            anchor_runtime_st.st_dev, anchor_runtime_st.st_ino,
            anchor_runtime_st.st_uid, anchor_runtime_st.st_gid,
        )
        anchor_socket_identity = (
            anchor_socket_st.st_dev, anchor_socket_st.st_ino,
            anchor_socket_st.st_uid, anchor_socket_st.st_gid,
            stat.S_IMODE(anchor_socket_st.st_mode),
        )
        started_units.append(service)
        start_result = run(["systemctl", "start", service], check=False, timeout=25)
        if runtime_parent.exists() or runtime_parent.is_symlink():
            runtime_st = runtime_parent.lstat()
            runtime_mode = stat.S_IMODE(runtime_st.st_mode)
            if (
                not stat.S_ISDIR(runtime_st.st_mode)
                or runtime_st.st_uid != tcb.pw_uid
                or runtime_st.st_gid != tcb.pw_gid
                or runtime_mode not in (0o750, 0o711)
            ):
                raise RuntimeError(
                    "TCB runtime directory identity/mode is not owned by this service: "
                    f"uid={runtime_st.st_uid} gid={runtime_st.st_gid} mode={oct(runtime_mode)}"
                )
            runtime_parent_identity = (
                runtime_st.st_dev, runtime_st.st_ino, runtime_st.st_uid, runtime_st.st_gid
            )
        if start_result.returncode != 0:
            raise RuntimeError(
                f"TCB service start failed rc={start_result.returncode}: "
                f"{start_result.stderr[-2000:]}"
            )
        wait_socket(socket_path, service)
        evidence["accounts"] = {
            name: {"uid": pwd.getpwnam(name).pw_uid, "gid": pwd.getpwnam(name).pw_gid}
            for name in names
        }
        evidence["service_active"] = run(["systemctl", "is-active", service]).stdout.strip()
        evidence["root_owned_backend_config"] = {
            "owner_uid": (config_dir / "backend.json").stat().st_uid,
            "mode": oct((config_dir / "backend.json").stat().st_mode & 0o777),
            "sha256": hashlib.sha256((config_dir / "backend.json").read_bytes()).hexdigest(),
        }

        socket_parent_stat = socket_path.parent.stat()
        socket_stat = socket_path.lstat()
        evidence["tcb_socket_permissions"] = {
            "parent_uid": socket_parent_stat.st_uid,
            "parent_mode": oct(socket_parent_stat.st_mode & 0o777),
            "socket_uid": socket_stat.st_uid,
            "socket_gid": socket_stat.st_gid,
            "socket_mode": oct(socket_stat.st_mode & 0o777),
        }
        if (
            socket_parent_stat.st_uid != tcb.pw_uid
            or (socket_parent_stat.st_mode & 0o777) != 0o711
            or socket_stat.st_uid != tcb.pw_uid
            or socket_stat.st_gid != backend.pw_gid
            or (socket_stat.st_mode & 0o777) != 0o660
        ):
            raise RuntimeError("TCB socket directory/socket DAC policy differs from backend-only contract")

        worker_socket_probe = run([
            RUNUSER, "-u", "nobody", "--", str(python), "-c",
            "import errno,socket,sys\n"
            "s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)\n"
            "try:\n s.connect(sys.argv[1])\n"
            "except OSError as e:\n sys.exit(0 if e.errno == errno.EACCES else 4)\n"
            "else:\n sys.exit(5)",
            str(socket_path),
        ], check=False, timeout=8)
        evidence["rt65_worker_tcb_socket_access"] = {
            "returncode": worker_socket_probe.returncode,
            "stderr": worker_socket_probe.stderr[-500:],
        }
        if worker_socket_probe.returncode != 0:
            raise RuntimeError("untrusted worker could access or unexpectedly fail on TCB socket: "
                               + worker_socket_probe.stderr[-1000:])

        os.chown(runtime, backend.pw_uid, backend.pw_gid)
        os.chmod(runtime, 0o755)
        runtime_scratch.add_directory(
            "workspaces", owner_uid=backend.pw_uid, owner_gid=backend.pw_gid
        )
        ready = runtime / "ready.json"
        go = runtime / "go"
        final_path = runtime / "final.json"
        backend_script = runtime / "backend_probe.py"
        write(
            backend_script,
            backend_probe_source(repo_path, runtime, ready, go, final_path, evidence["run_id"]).encode(),
            0o644, 0, 0,
        )
        attack_script = runtime / "worker_attack.py"
        write(attack_script, worker_attack_source().encode(), 0o644, 0, 0)

        # RT-67: strict mode must ignore/reject any inherited environment trust anchor.
        override_env = {
            "PATH": "/usr/bin:/bin",
            "FRONTIER_TCB_SOCKET": "/run/attacker/control.sock",
        }
        override_script = runtime / "rt67_override_probe.py"
        override_source = (
            "import sys\n"
            f"sys.path.insert(0, {str(repo_path)!r})\n"
            "from sandbox.execution_backend import SandboxExecutionBackend, SandboxUnavailable\n"
            "try:\n"
            "    SandboxExecutionBackend(object(), require_external_tcb=True)\n"
            "except SandboxUnavailable as exc:\n"
            "    raise SystemExit(0 if 'environment-based TCB trust-anchor override' in str(exc) else 4)\n"
            "raise SystemExit(5)\n"
        )
        write(override_script, override_source.encode(), 0o644, 0, 0)
        override = run([
            RUNUSER, "-u", "frontier-backend", "--", str(python), str(override_script),
        ], check=False, env=override_env)
        if override.returncode != 0:
            raise RuntimeError("RT-67 environment trust-anchor override was not blocked: " + override.stderr[-2000:])
        evidence["rt67_env_override"] = "BLOCKED_AS_EXPECTED"

        backend_env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C"}
        for name in (
            "FRONTIER_BWRAP_PATH",
            "FRONTIER_BWRAP_SHA256",
            "FRONTIER_BWRAP_ST_DEV",
            "FRONTIER_BWRAP_ST_INO",
            "FRONTIER_BWRAP_PACKAGE",
            "FRONTIER_BWRAP_PACKAGE_VERSION",
            "FRONTIER_BWRAP_PACKAGE_ARCH",
            "FRONTIER_BWRAP_ANCHOR_METHOD",
        ):
            value = os.environ.get(name)
            if not value:
                raise RuntimeError(
                    "verified Bubblewrap identity is missing from the TCB probe environment: "
                    + name
                )
            backend_env[name] = value
        # File-backed output is intentional: an undrained PIPE can fill while
        # the backend emits instrumented admission/worker diagnostics. That
        # would block the child before it writes ready.json, while this process
        # waits for ready.json. A private unlinked temporary file avoids that
        # parent/child deadlock and preserves a bounded diagnostic tail.
        backend_log = tempfile.TemporaryFile(mode="w+b")
        backend_env["PYTHONUNBUFFERED"] = "1"
        backend_proc = subprocess.Popen(
            [
                SETPRIV,
                "--reuid", str(backend.pw_uid),
                "--regid", str(backend.pw_gid),
                "--clear-groups",
                "--no-new-privs",
                "--bounding-set=-all",
                "--inh-caps=-all",
                "--ambient-caps=-all",
                "--",
                str(python), str(backend_script),
            ],
            stdin=subprocess.DEVNULL, stdout=backend_log, stderr=backend_log,
            env=backend_env,
        )
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline and not ready.is_file():
            if backend_proc.poll() is not None:
                run_unit = f"frontier-run@{evidence['run_id']}.service"
                diagnostic_units = (
                    run_unit,
                    evidence.get("service", ""),
                    f"frontier-wal-anchor-runtime-{token}.service",
                )
                systemd_diagnostics = []
                for diagnostic_unit in diagnostic_units:
                    if not diagnostic_unit:
                        continue
                    status = run(
                        ["systemctl", "status", diagnostic_unit, "--no-pager"],
                        check=False, timeout=8,
                    )
                    journal = run(
                        ["journalctl", "-u", diagnostic_unit, "--no-pager", "-n", "100"],
                        check=False, timeout=8,
                    )
                    systemd_diagnostics.append(
                        f"\\n--- {diagnostic_unit} status ---\\n"
                        + status.stdout[-5000:] + status.stderr[-2000:]
                        + f"\\n--- {diagnostic_unit} journal ---\\n"
                        + journal.stdout[-10000:] + journal.stderr[-2000:]
                    )
                raise RuntimeError(
                    "backend enrollment/clone3 probe exited early; captured log tail:\\n"
                    + _backend_log_tail(backend_log)
                    + "\\nSYSTEMD_DIAGNOSTICS:"
                    + "".join(systemd_diagnostics)
                )
            if os.fstat(backend_log.fileno()).st_size > 8 * 1024 * 1024:
                raise RuntimeError(
                    "backend probe log exceeded the 8 MiB diagnostic budget; captured log tail:\\n"
                    + _backend_log_tail(backend_log)
                )
            time.sleep(0.1)
        if not ready.is_file():
            raise TimeoutError(
                "backend did not publish live run/worker probe within 45 seconds; "
                "captured log tail:\\n" + _backend_log_tail(backend_log)
            )
        report = json.loads(ready.read_text(encoding="utf-8"))
        if report.get("unit_name") not in started_units:
            started_units.append(report["unit_name"])
        evidence["backend_enrollment"] = {
            "backend_pid": report["backend_pid"],
            "backend_uid": report["backend_uid"],
            "backend_gid": report["backend_gid"],
            "worker_pid": report["worker_pid"],
            "worker_uid": report["worker_uid"],
            "worker_gid": report["worker_gid"],
            "run_id": report["run_id"],
            "unit_name": report["unit_name"],
            "payload_digest": report["payload_digest"],
            "payload_identity_match": report["payload_identity_match"],
            "prelaunch": report["prelaunch"],
            "unit_root_controls": report["unit_root_controls"],
        }
        if report["prelaunch"].get("verified") is not True:
            raise RuntimeError("TCB policy readback did not pass: " + json.dumps(report["prelaunch"]))
        math_execution = report.get("mathematical_worker_execution")
        if (
            not isinstance(math_execution, dict)
            or math_execution.get("status") != "VERIFIED"
            or math_execution.get("execution_location") != "aSelf_TCB_Lane_P"
            or math_execution.get("certificate_identity") is not True
            or math_execution.get("certificate_independently_verified") is not True
            or math_execution.get("isolation_status") != "VERIFIED"
            or math_execution.get("termination_verified") is not True
            or math_execution.get("cgroup_removed") is not True
            or type(math_execution.get("tcb_attestation_artifact_id")) is not str
            or len(math_execution["tcb_attestation_artifact_id"]) != 64
        ):
            raise RuntimeError(
                "production polynomial worker did not prove its exact identity under aSelf TCB: "
                + repr(math_execution)
            )
        evidence["lane_p_math_worker"] = math_execution

        # RT-65: as the distinct worker UID, write-open attempts must fail both
        # directly and through /proc/<backend-pid>/fd/<leaf-fd>.
        attack = run([
            RUNUSER, "-u", "nobody", "--", str(python),
            str(attack_script), str(report["backend_pid"]),
            str(report["leaf_fd"]), report["leaf_path"], report["resource_control_root"],
            report["delegated_parent_path"],
        ])
        attack_result = json.loads(attack.stdout.strip())
        evidence["rt65_worker_dac_probe"] = attack_result
        for name in ("memory.max", "pids.max", "cpu.max"):
            item = attack_result.get("resource_root", {}).get(name)
            if (
                not isinstance(item, dict)
                or item.get("status") != "DENIED"
                or item.get("errno") not in (errno.EACCES, errno.EPERM)
            ):
                raise RuntimeError(f"direct worker write-open was not denied for unit-root {name}: {item}")
        leaf_direct = attack_result.get("leaf", {}).get("cgroup.procs")
        if (
            not isinstance(leaf_direct, dict)
            or leaf_direct.get("status") != "DENIED"
            or leaf_direct.get("errno") not in (errno.EACCES, errno.EPERM)
        ):
            raise RuntimeError("worker could write backend-owned init cgroup.procs: " + repr(leaf_direct))

        parent_procs = attack_result.get("delegated_parent", {}).get("cgroup.procs")
        if (
            not isinstance(parent_procs, dict)
            or parent_procs.get("status") != "DENIED"
            or parent_procs.get("errno") not in (errno.EACCES, errno.EPERM)
        ):
            raise RuntimeError("worker could write delegated-parent cgroup.procs: " + repr(parent_procs))
        sibling_mkdir = attack_result.get("sibling_mkdir", {})
        if (
            not isinstance(sibling_mkdir, dict)
            or sibling_mkdir.get("status") != "DENIED"
            or sibling_mkdir.get("errno") not in (errno.EACCES, errno.EPERM)
        ):
            raise RuntimeError("worker could create a sibling cgroup: " + repr(sibling_mkdir))

        proc_directory = attack_result.get("proc_fd", {}).get("directory", {})
        if proc_directory.get("status") == "OPENED":
            for name in ("cgroup.procs",):
                item = attack_result.get("proc_fd", {}).get(name)
                if (
                    not isinstance(item, dict)
                    or item.get("status") != "DENIED"
                    or item.get("errno") not in (errno.EACCES, errno.EPERM)
                ):
                    raise RuntimeError(
                        f"worker write-open through /proc FD was not denied for {name}: {item}"
                    )
        elif (
            proc_directory.get("status") != "DENIED"
            or proc_directory.get("errno") not in (errno.EACCES, errno.EPERM)
        ):
            raise RuntimeError("worker /proc FD directory access was not explicitly denied")

        pidfd_result = attack_result.get("pidfd_getfd", {})
        if pidfd_result.get("status") == "DENIED":
            if pidfd_result.get("errno") not in (errno.EACCES, errno.EPERM):
                raise RuntimeError("pidfd_getfd failed with an unexpected errno: " + repr(pidfd_result))
        elif pidfd_result.get("status") == "FD_DUPLICATED":
            for name in ("cgroup.procs",):
                item = pidfd_result.get(name)
                if (
                    not isinstance(item, dict)
                    or item.get("status") != "DENIED"
                    or item.get("errno") not in (errno.EACCES, errno.EPERM)
                ):
                    raise RuntimeError(
                        f"worker write-open through pidfd_getfd was not denied for {name}: {item}"
                    )
        else:
            raise RuntimeError("pidfd_getfd path was not actually exercised: " + repr(pidfd_result))

        # Backend is not authorized to change the TCB-owned transient unit properties.
        change = run([
            RUNUSER, "-u", "frontier-backend", "--", "/usr/bin/systemctl",
            "set-property", report["unit_name"], "MemoryMax=268435456",
        ], check=False, timeout=10)
        evidence["rt65_backend_unit_property_change"] = {
            "returncode": change.returncode,
            "stderr": change.stderr[-1000:],
        }
        if change.returncode == 0:
            raise RuntimeError("backend unexpectedly changed TCB-owned systemd unit MemoryMax")

        # Polkit negative control: TCB is not allowed to stop an unrelated unit.
        run([
            "systemd-run", "--quiet", "--no-block", "--collect",
            f"--unit={outside_unit}", "--property=Type=exec",
            "--property=User=nobody", "/usr/bin/sleep", "infinity",
        ])
        started_units.append(outside_unit)
        denied = run([
            RUNUSER, "-u", "frontier-tcb", "--",
            "/usr/bin/systemctl", "stop", outside_unit,
        ], check=False, timeout=10)
        outside_state = run(["systemctl", "is-active", outside_unit], check=False).stdout.strip()
        evidence["polkit_outside_prefix_negative_control"] = {
            "returncode": denied.returncode,
            "stderr": denied.stderr[-1000:],
            "unit_state": outside_state,
        }
        if denied.returncode == 0 or outside_state != "active":
            raise RuntimeError("polkit did not deny TCB stop outside reserved run-unit prefix")

        # RT-66: restart the daemon while its backend owner and worker are live.
        run(["systemctl", "restart", service], timeout=30)
        wait_socket(socket_path, service, timeout=30)
        go.touch(mode=0o444)
        try:
            backend_proc.communicate(timeout=45)
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError(
                "backend post-restart/finalize did not terminate within 45 seconds; "
                "captured log tail:\\n" + _backend_log_tail(backend_log)
            ) from exc
        if backend_proc.returncode != 0:
            raise RuntimeError(
                "backend post-restart/finalize failed; captured log tail:\\n"
                + _backend_log_tail(backend_log)
            )
        if not final_path.is_file():
            raise RuntimeError("backend did not persist final TCB attestation")
        final = json.loads(final_path.read_text(encoding="utf-8"))
        if final.get("recovery") == "REVOKED_AND_REAPED":
            unit_state = ""
            unit_sub_state = ""
            deadline = time.monotonic() + 12.0
            while time.monotonic() < deadline:
                state = run([
                    "systemctl", "show", report["unit_name"],
                    "--property=ActiveState", "--property=SubState", "--value",
                ], check=False)
                values = state.stdout.splitlines()
                if len(values) >= 2:
                    unit_state, unit_sub_state = values[0].strip(), values[1].strip()
                if unit_state == "inactive" and unit_sub_state == "dead":
                    break
                time.sleep(0.1)
            if (unit_state, unit_sub_state) != ("inactive", "dead"):
                raise RuntimeError(
                    "TCB revoked the old capability but did not autonomously stop the run: "
                    f"ActiveState={unit_state!r} SubState={unit_sub_state!r}"
                )
            evidence["rt66_daemon_restart_adoption"] = {
                "restart_health": final.get("restart_health"),
                "original_owner_capability_restored": False,
                "restart_capability_revoked": final.get("restart_capability_revoked") is True,
                "autonomous_cleanup": "UNIT_INACTIVE_DEAD",
                "worker_execution": report.get("worker_execution"),
            }
            evidence["restart_recovery_contract"] = "REVOKE_AND_REAP_QUARANTINED"
            evidence["clone3_worker_launch"] = report.get("worker_execution")
            evidence["status"] = "PASS"
            return
        evidence["rt66_daemon_restart_adoption"] = {
            "restart_health": final.get("restart_health"),
            "original_owner_capability_restored": final.get("restart_prelaunch_verified") is True,
            "worker_execution": final.get("worker_execution"),
        }
        worker_execution = report.get("worker_execution")
        if (
            not isinstance(worker_execution, dict)
            or worker_execution.get("status") != "VERIFIED"
            or worker_execution.get("execution_location") != "aSelf_TCB_Lane_P"
            or worker_execution.get("worker_uid") != worker.pw_uid
            or worker_execution.get("worker_gid") != worker.pw_gid
        ):
            raise RuntimeError(
                "production Lane P worker did not execute inside the configured aSelf TCB: "
                + repr(worker_execution)
            )
        evidence["clone3_worker_launch"] = worker_execution
        cegis = report.get("polynomial_cegis_integration")
        if (
            not isinstance(cegis, dict)
            or cegis.get("status") != "VERIFIED"
            or cegis.get("execution_location") != "aSelf_TCB_Lane_P"
            or cegis.get("research_status") != "THEOREM_PROVED"
            or cegis.get("graph_event_chain_valid") is not True
            or cegis.get("graph_projection_valid") is not True
            or cegis.get("obsidian_note_verified") is not True
        ):
            raise RuntimeError(
                "Research Core CEGIS, GraphMemory and Obsidian did not pass under aSelf TCB: "
                + repr(cegis)
            )
        evidence["polynomial_cegis_integration"] = cegis
        evidence["final_observation"] = final.get("observation", {})
        evidence["final_verdict"] = final.get("verdict", {})
        if final.get("ok") is not True or final.get("attestation_bundle_present") is not True:
            raise RuntimeError("TCB did not return a signed finalization bundle")
        verdict = final.get("verdict", {})
        if verdict.get("status") != "VERIFIED" or verdict.get("code") != "RUN_ENVELOPE_CLOSED":
            raise RuntimeError("TCB attestation verdict is not VERIFIED: " + repr(verdict))
        observation = final.get("observation", {})
        if not _termination_mode_is_closed(observation):
            raise RuntimeError(
                "TCB final observation does not prove exactly one valid direct/verified-GC closure mode: "
                + repr(observation)
            )
        if observation.get("resource_policy_verified") is not True:
            raise RuntimeError("TCB did not preserve resource-policy verification through restart")
        if observation.get("confinement_policy_preserved") is not True:
            raise RuntimeError("TCB did not prove confinement policy was preserved")
        if observation.get("enrollment_record_verified") is not True:
            raise RuntimeError("TCB did not authenticate persisted enrollment evidence")
        if final.get("restart_prelaunch_verified") is not True:
            raise RuntimeError("original backend capability was not restored after daemon restart")
        evidence["status"] = "PASS"
    finally:
        active_exception = sys.exc_info()[0] is not None
        cleanup_errors: list[str] = []
        if final_path.exists() or final_path.is_symlink():
            try:
                partial_final = json.loads(final_path.read_text(encoding="utf-8"))
                evidence["final_observation"] = partial_final.get("observation", {})
                evidence["final_verdict"] = partial_final.get("verdict", {})
                evidence["final_attestation_bundle"] = partial_final.get("attestation_bundle")
            except Exception as exc:
                cleanup_errors.append(f"final-evidence-read:{type(exc).__name__}:{exc}")
        if backend_proc is not None:
            if backend_proc.poll() is None:
                try:
                    backend_proc.terminate()
                    backend_proc.wait(timeout=5)
                except Exception:
                    try:
                        backend_proc.kill()
                        backend_proc.wait(timeout=5)
                    except Exception as exc:
                        cleanup_errors.append(
                            f"backend process did not terminate: {type(exc).__name__}: {exc}"
                        )
            if backend_proc.poll() is None:
                cleanup_errors.append("backend process remains alive after terminate/kill")
        if backend_log is not None:
            try:
                backend_log.close()
            except OSError as exc:
                cleanup_errors.append(
                    f"backend diagnostic log close failed: {type(exc).__name__}: {exc}"
                )
        for unit in reversed(started_units):
            try:
                stop = run(["systemctl", "stop", unit], check=False, timeout=12)
                state = run(["systemctl", "is-active", unit], check=False, timeout=8)
                if state.stdout.strip() in {"active", "activating", "deactivating", "reloading"}:
                    cleanup_errors.append(
                        f"unit {unit} remains active after stop (stop_rc={stop.returncode})"
                    )
            except Exception as exc:
                cleanup_errors.append(f"unit {unit} cleanup failed: {type(exc).__name__}: {exc}")
        for account_name, account_uid, _owner_marker in reversed(created_accounts):
            try:
                cleanup_result = _terminate_owned_uid_processes(account_name, account_uid)
                evidence.setdefault("owned_account_process_cleanup", []).append(cleanup_result)
            except Exception as exc:
                cleanup_errors.append(
                    f"account process cleanup failed for {account_name} UID {account_uid}: "
                    f"{type(exc).__name__}: {exc}"
                )
        try:
            reload_result = run(["systemctl", "daemon-reload"], check=False, timeout=15)
            if reload_result.returncode != 0:
                cleanup_errors.append(
                    f"systemctl daemon-reload failed rc={reload_result.returncode}: "
                    + reload_result.stderr[-500:]
                )
        except Exception as exc:
            cleanup_errors.append(f"systemd daemon-reload failed: {type(exc).__name__}: {exc}")
        for path in (
            rule_path, service_path, anchor_service_path, run_template_path, libexec,
            repo_path, venv_path, runtime_install_root, state_dir, config_dir, anchor_state_dir,
            anchor_config_dir, runtime,
        ):
            _remove_owned_path(path, owned_paths, cleanup_errors)
        if runtime_parent_identity is not None:
            try:
                current = runtime_parent.lstat()
                current_mode = stat.S_IMODE(current.st_mode)
                if (
                    stat.S_ISDIR(current.st_mode)
                    and not stat.S_ISLNK(current.st_mode)
                    and (current.st_dev, current.st_ino, current.st_uid, current.st_gid)
                    == runtime_parent_identity
                    and current_mode in (0o750, 0o711)
                ):
                    runtime_parent.rmdir()
                else:
                    cleanup_errors.append(
                        f"{runtime_parent}: runtime directory identity changed; refusing removal"
                    )
            except FileNotFoundError:
                pass
            except OSError as exc:
                cleanup_errors.append(
                    f"{runtime_parent}: owned runtime directory was not empty/removable: "
                    f"{type(exc).__name__}: {exc}"
                )
        elif not runtime_parent_preexisting and (
            runtime_parent.exists() or runtime_parent.is_symlink()
        ):
            cleanup_errors.append(
                f"{runtime_parent}: directory appeared without a captured TCB-owned inode; refusing removal"
            )
        if anchor_socket_identity is not None:
            try:
                current_socket = anchor_socket_path.lstat()
                if (
                    stat.S_ISSOCK(current_socket.st_mode)
                    and (
                        current_socket.st_dev, current_socket.st_ino,
                        current_socket.st_uid, current_socket.st_gid,
                        stat.S_IMODE(current_socket.st_mode),
                    ) == anchor_socket_identity
                ):
                    anchor_socket_path.unlink()
                else:
                    cleanup_errors.append(
                        f"{anchor_socket_path}: socket identity changed; refusing unlink"
                    )
            except FileNotFoundError:
                pass
            except OSError as exc:
                cleanup_errors.append(
                    f"{anchor_socket_path}: owned socket cleanup failed: "
                    f"{type(exc).__name__}: {exc}"
                )
        if anchor_runtime_identity is not None:
            try:
                current = anchor_runtime_parent.lstat()
                if (
                    stat.S_ISDIR(current.st_mode)
                    and not stat.S_ISLNK(current.st_mode)
                    and (
                        current.st_dev, current.st_ino,
                        current.st_uid, current.st_gid,
                    ) == anchor_runtime_identity
                    and stat.S_IMODE(current.st_mode) == 0o710
                ):
                    anchor_runtime_parent.rmdir()
                else:
                    cleanup_errors.append(
                        f"{anchor_runtime_parent}: runtime directory identity changed; refusing removal"
                    )
            except FileNotFoundError:
                pass
            except OSError as exc:
                cleanup_errors.append(
                    f"{anchor_runtime_parent}: owned runtime directory was not empty/removable: "
                    f"{type(exc).__name__}: {exc}"
                )
        if runtime_scratch.created and "backend" in locals():
            for filename in ("backend_probe.py", "worker_attack.py", "rt67_override_probe.py"):
                try:
                    runtime_scratch.register_file(filename, owner_uid=0, owner_gid=0)
                except FileNotFoundError:
                    pass
                except Exception as exc:
                    cleanup_errors.append(
                        f"scratch:{filename}: registration failed: {type(exc).__name__}: {exc}"
                    )
            for filename, owner_uid, owner_gid in (
                ("ready.json", backend.pw_uid, backend.pw_gid),
                ("final.json", backend.pw_uid, backend.pw_gid),
                ("go", 0, 0),
            ):
                candidate = runtime / filename
                if candidate.exists() or candidate.is_symlink():
                    try:
                        runtime_scratch.register_file(
                            filename, owner_uid=owner_uid, owner_gid=owner_gid
                        )
                    except Exception as exc:
                        cleanup_errors.append(
                            f"scratch:{filename}: registration failed: {type(exc).__name__}: {exc}"
                        )
        artifacts_path = runtime / "artifacts"
        try:
            artifact_st = artifacts_path.lstat()
            if (
                not stat.S_ISDIR(artifact_st.st_mode)
                or stat.S_ISLNK(artifact_st.st_mode)
                or artifact_st.st_uid != backend.pw_uid
                or artifact_st.st_gid != backend.pw_gid
            ):
                cleanup_errors.append(
                    "scratch:artifacts: type or owner differs from the backend-owned artifact store"
                )
            else:
                shutil.rmtree(artifacts_path)
        except FileNotFoundError:
            pass
        except Exception as exc:
            cleanup_errors.append(
                f"scratch:artifacts cleanup failed: {type(exc).__name__}: {exc}"
            )
        if not runtime_scratch.cleanup():
            if runtime_scratch.cleanup_complete is None:
                cleanup_errors.append("scratch:directory was not created by this probe")
            cleanup_errors.extend(f"scratch:{item}" for item in runtime_scratch.errors)
        if common_ancestor_procs is not None and common_ancestor_procs_before is not None:
            try:
                current = common_ancestor_procs.lstat()
                expected_dev, expected_ino, _uid, original_gid, original_mode, _nlink = (
                    common_ancestor_procs_before
                )
                expected_after = common_ancestor_procs_after
                if (
                    expected_after is None
                    or not stat.S_ISREG(current.st_mode)
                    or stat.S_ISLNK(current.st_mode)
                    or (current.st_dev, current.st_ino) != (expected_dev, expected_ino)
                    or current.st_uid != expected_after[2]
                    or current.st_gid != expected_after[3]
                    or stat.S_IMODE(current.st_mode) != expected_after[4]
                    or current.st_nlink != expected_after[5]
                ):
                    cleanup_errors.append(
                        "system.slice/cgroup.procs identity or permissions changed; "
                        "refusing to overwrite the current state"
                    )
                else:
                    os.chown(common_ancestor_procs, 0, original_gid)
                    os.chmod(common_ancestor_procs, original_mode)
                    restored = common_ancestor_procs.lstat()
                    if (
                        (restored.st_dev, restored.st_ino) != (expected_dev, expected_ino)
                        or restored.st_uid != 0
                        or restored.st_gid != original_gid
                        or stat.S_IMODE(restored.st_mode) != original_mode
                    ):
                        cleanup_errors.append(
                            "system.slice/cgroup.procs original DAC state did not restore exactly"
                        )
            except Exception as exc:
                cleanup_errors.append(
                    "system.slice/cgroup.procs restore failed: "
                    + type(exc).__name__ + ": " + str(exc)
                )
        for name, uid, owner_marker in reversed(created_accounts):
            try:
                account_remove(name, uid, owner_marker)
            except Exception as exc:
                cleanup_errors.append(f"account {name} cleanup failed: {type(exc).__name__}: {exc}")
        try:
            polkit_restart = run(["systemctl", "restart", "polkit.service"], check=False, timeout=15)
            polkit_state = run(["systemctl", "is-active", "polkit.service"], check=False, timeout=8)
            if polkit_restart.returncode != 0 or polkit_state.stdout.strip() != "active":
                cleanup_errors.append(
                    "polkit restart/active verification failed: "
                    f"restart_rc={polkit_restart.returncode} state={polkit_state.stdout.strip()!r}"
                )
        except Exception as exc:
            cleanup_errors.append(f"polkit recovery failed: {type(exc).__name__}: {exc}")
        evidence["cleanup_errors"] = cleanup_errors
        evidence["cleanup_complete"] = not cleanup_errors
        if cleanup_errors:
            evidence["status"] = "BLOCKED_CLEANUP_INCOMPLETE"
        elif active_exception and evidence.get("status") == "IN_PROGRESS":
            evidence["status"] = "BLOCKED"
        EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
        EVIDENCE.write_text(json.dumps(evidence, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(evidence, sort_keys=True, indent=2))
        if cleanup_errors and not active_exception:
            raise RuntimeError("TCB runtime cleanup was incomplete: " + "; ".join(cleanup_errors))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FRONTIER_TCB_RUNTIME_DEPLOYMENT=BLOCKED {type(exc).__name__}: {exc}", file=sys.stderr)
        traceback.print_exc()
        raise SystemExit(2)
