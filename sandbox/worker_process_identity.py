"""Resolve Bubblewrap status PIDs across procfs and nested PID namespaces.

The JSON status PID is expressed in the PID namespace from which Bubblewrap
was invoked. A procfs mount can be rooted in an ancestor PID namespace, so
using that value directly as /proc/<pid> is unsafe. Pin the status process
first with pidfd_open(), map it through pidfd fdinfo NSpid, then resolve the
actual application child and pin that process separately.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Callable


class WorkerIdentityError(RuntimeError):
    """Bubblewrap's status PID cannot be bound to one live application worker."""


def _read_nspid_file(path: Path) -> tuple[int, ...]:
    try:
        lines = path.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError) as exc:
        raise WorkerIdentityError(f"cannot read NSpid data from {path}: {type(exc).__name__}") from exc
    matches = [line for line in lines if line.startswith("NSpid:")]
    if len(matches) != 1:
        raise WorkerIdentityError(f"kernel did not expose one unambiguous NSpid row in {path}")
    try:
        values = tuple(int(item, 10) for item in matches[0].split()[1:])
    except ValueError as exc:
        raise WorkerIdentityError(f"malformed NSpid row in {path}") from exc
    if not values or any(value <= 0 for value in values):
        raise WorkerIdentityError(f"invalid NSpid values in {path}")
    return values


def _caller_pid_namespace_index(proc_root: Path) -> int:
    values = _read_nspid_file(proc_root / "self" / "status")
    if values[-1] != os.getpid():
        raise WorkerIdentityError(
            "procfs NSpid mapping does not terminate at the caller's getpid()"
        )
    return len(values) - 1


def _read_stat(pid: int, proc_root: Path) -> dict[str, object]:
    try:
        raw = (proc_root / str(pid) / "stat").read_text(encoding="ascii")
    except (OSError, UnicodeError) as exc:
        raise WorkerIdentityError(
            f"cannot read procfs stat for procfs-pid {pid}: {type(exc).__name__}"
        ) from exc
    # comm is parenthesized but may itself contain ')' and whitespace.
    close = raw.rfind(")")
    if close < 0 or not raw.startswith(f"{pid} ("):
        raise WorkerIdentityError("malformed /proc PID stat record")
    fields = raw[close + 2 :].split()
    # Suffix begins at field 3 (state); ppid is field 4, starttime is field 22.
    if len(fields) <= 19:
        raise WorkerIdentityError("truncated /proc PID stat record")
    state = fields[0]
    if state in {"Z", "X", "x"}:
        raise WorkerIdentityError(f"process {pid} is not live (state={state})")
    try:
        parent_pid = int(fields[1], 10)
    except ValueError as exc:
        raise WorkerIdentityError("invalid parent PID in /proc stat record") from exc
    start_time = fields[19]
    if parent_pid <= 0 or not start_time.isascii() or not start_time.isdecimal():
        raise WorkerIdentityError("incomplete parent/start-time identity in /proc stat")
    return {
        "procfs_pid": pid,
        "parent_procfs_pid": parent_pid,
        "start_time": start_time,
        "state": state,
    }


def _read_cgroup(procfs_pid: int, proc_root: Path) -> str:
    try:
        lines = (proc_root / str(procfs_pid) / "cgroup").read_text(
            encoding="ascii"
        ).splitlines()
    except (OSError, UnicodeError) as exc:
        raise WorkerIdentityError(
            f"cannot read cgroup identity for procfs-pid {procfs_pid}: {type(exc).__name__}"
        ) from exc
    unified = [line[3:] for line in lines if line.startswith("0::")]
    if len(unified) != 1 or not unified[0].startswith("/"):
        raise WorkerIdentityError("process has no unambiguous cgroup-v2 identity")
    return unified[0]


def _pid_namespace_identity(procfs_pid: int, proc_root: Path) -> tuple[int, int]:
    try:
        st = os.stat(proc_root / str(procfs_pid) / "ns" / "pid")
    except OSError as exc:
        raise WorkerIdentityError(
            f"cannot pin PID namespace for procfs-pid {procfs_pid}: {type(exc).__name__}"
        ) from exc
    return st.st_dev, st.st_ino


def _pidfd_info(pidfd: int, proc_root: Path) -> dict[str, object]:
    path = proc_root / "self" / "fdinfo" / str(pidfd)
    try:
        lines = path.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError) as exc:
        raise WorkerIdentityError("cannot read kernel pidfd fdinfo") from exc
    pid_lines = [line for line in lines if line.startswith("Pid:")]
    nspid_lines = [line for line in lines if line.startswith("NSpid:")]
    if len(pid_lines) != 1 or len(nspid_lines) != 1:
        raise WorkerIdentityError("kernel pidfd fdinfo lacks unique Pid and NSpid fields")
    try:
        procfs_pid = int(pid_lines[0].split()[1], 10)
        nspid = tuple(int(item, 10) for item in nspid_lines[0].split()[1:])
    except (IndexError, ValueError) as exc:
        raise WorkerIdentityError("kernel pidfd target is malformed or exited") from exc
    if procfs_pid <= 1 or not nspid or nspid[0] != procfs_pid:
        raise WorkerIdentityError("kernel pidfd target is not visible in the procfs PID namespace")
    return {"procfs_pid": procfs_pid, "nspid": nspid}


def _snapshot(
    procfs_pid: int,
    proc_root: Path,
    expected_cgroup: str,
    caller_pidns_index: int,
    *,
    require_child_pidns: bool,
) -> dict[str, object]:
    result = _read_stat(procfs_pid, proc_root)
    cgroup_path = _read_cgroup(procfs_pid, proc_root)
    if cgroup_path != expected_cgroup:
        raise WorkerIdentityError(
            f"procfs-pid {procfs_pid} is outside the exact run cgroup"
        )
    nspid = _read_nspid_file(proc_root / str(procfs_pid) / "status")
    if nspid[0] != procfs_pid or len(nspid) <= caller_pidns_index:
        raise WorkerIdentityError("process NSpid mapping does not include the caller PID namespace")
    if require_child_pidns and len(nspid) <= caller_pidns_index + 1:
        raise WorkerIdentityError("process is not in a child PID namespace of the supervisor")
    namespace = _pid_namespace_identity(procfs_pid, proc_root)
    return {
        **result,
        "nspid": list(nspid),
        "caller_pid": nspid[caller_pidns_index],
        "cgroup_path": cgroup_path,
        "pid_namespace_dev": namespace[0],
        "pid_namespace_ino": namespace[1],
        "_pid_namespace": namespace,
    }


def _read_children(procfs_pid: int, proc_root: Path) -> tuple[int, ...]:
    path = proc_root / str(procfs_pid) / "task" / str(procfs_pid) / "children"
    try:
        raw = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError) as exc:
        raise WorkerIdentityError(
            f"cannot read direct children of procfs-pid {procfs_pid}: {type(exc).__name__}"
        ) from exc
    if not raw:
        return ()
    try:
        children = tuple(int(value, 10) for value in raw.split())
    except ValueError as exc:
        raise WorkerIdentityError("malformed /proc task children list") from exc
    if any(value <= 1 for value in children) or len(set(children)) != len(children):
        raise WorkerIdentityError("invalid or duplicate PID in /proc task children list")
    return children


def _read_cgroup_procs(leaf: Path) -> set[int]:
    try:
        raw = (leaf / "cgroup.procs").read_text(encoding="ascii")
        values = {int(line, 10) for line in raw.splitlines() if line.strip()}
    except (OSError, UnicodeError, ValueError) as exc:
        raise WorkerIdentityError(
            f"cannot read authoritative run cgroup.procs at {leaf}: {type(exc).__name__}"
        ) from exc
    if not values or any(value <= 1 for value in values):
        try:
            events = (leaf / "cgroup.events").read_text(encoding="ascii").strip()
        except (OSError, UnicodeError) as exc:
            events = f"<unreadable:{type(exc).__name__}>"
        raise WorkerIdentityError(
            f"run cgroup.procs is empty or malformed path={str(leaf)!r} "
            f"raw={raw!r} cgroup_events={events!r}"
        )
    return values


def _cgroup_contains(
    members: set[int], identity: dict[str, object]
) -> bool:
    return (
        int(identity["procfs_pid"]) in members
        or int(identity["caller_pid"]) in members
    )


def _close_unique(fds: list[int]) -> None:
    for fd in set(fds):
        try:
            os.close(fd)
        except OSError:
            pass


def open_worker_pidfd(
    bwrap_status_pid: int,
    cgroup_leaf: str | os.PathLike[str],
    *,
    proc_root: str | os.PathLike[str] = "/proc",
    cgroup_root: str | os.PathLike[str] = "/sys/fs/cgroup",
    pidfd_open: Callable[[int, int], int] | None = None,
    pidfd_info: Callable[[int], dict[str, object]] | None = None,
) -> tuple[int, dict[str, object]]:
    """Map Bubblewrap's namespace-relative status PID and pin the app worker.

    pidfd_open() receives PIDs in the caller's namespace. pidfd fdinfo maps
    those PIDs to the procfs mount's PID namespace. This prevents confusing a
    namespace-relative PID with /proc/<pid> when procfs is mounted by an
    ancestor namespace.
    """
    if type(bwrap_status_pid) is not int or bwrap_status_pid <= 1:
        raise WorkerIdentityError("Bubblewrap status PID must be an exact integer greater than 1")
    proc = Path(proc_root)
    root = Path(cgroup_root)
    leaf = Path(cgroup_leaf)
    try:
        relative = leaf.relative_to(root)
    except ValueError as exc:
        raise WorkerIdentityError("run cgroup leaf is outside the unified cgroup root") from exc
    if not relative.parts or any(part in ("", ".", "..") for part in relative.parts):
        raise WorkerIdentityError("run cgroup leaf path is not a strict descendant")
    expected_cgroup = "/" + relative.as_posix()
    caller_index = _caller_pid_namespace_index(proc)
    opener = pidfd_open or getattr(os, "pidfd_open", None)
    if opener is None:
        raise WorkerIdentityError("kernel pidfd_open support is required")
    info_reader = pidfd_info or (lambda fd: _pidfd_info(fd, proc))

    opened: list[int] = []
    worker_fd: int | None = None
    try:
        status_fd = opener(bwrap_status_pid, 0)
        if type(status_fd) is not int or status_fd < 0:
            raise WorkerIdentityError("pidfd_open returned an invalid status descriptor")
        opened.append(status_fd)
        status_info = info_reader(status_fd)
        status_procfs_pid = int(status_info["procfs_pid"])
        status_nspid = tuple(status_info["nspid"])
        if (
            len(status_nspid) <= caller_index + 1
            or status_nspid[caller_index] != bwrap_status_pid
        ):
            raise WorkerIdentityError(
                "Bubblewrap status PID does not map to the pinned pidfd in caller namespace"
            )
        status_identity = _snapshot(
            status_procfs_pid, proc, expected_cgroup, caller_index,
            require_child_pidns=True,
        )
        if tuple(status_identity["nspid"]) != status_nspid:
            raise WorkerIdentityError("status pidfd and procfs NSpid mappings disagree")
        if not _cgroup_contains(_read_cgroup_procs(leaf), status_identity):
            raise WorkerIdentityError("Bubblewrap status process is absent from run cgroup.procs")

        status_parent = _snapshot(
            int(status_identity["parent_procfs_pid"]),
            proc,
            expected_cgroup,
            caller_index,
            require_child_pidns=False,
        )
        if status_parent["_pid_namespace"] == status_identity["_pid_namespace"]:
            # The status PID is already the application command process.
            worker_identity = status_identity
            init_identity = status_parent
            worker_fd = status_fd
            worker_caller_pid = bwrap_status_pid
            status_role = "application_worker"
        else:
            # The status PID is Bubblewrap's PID-namespace init/reaper.
            init_identity = status_identity
            init_procfs_pid = int(init_identity["procfs_pid"])
            candidates: list[dict[str, object]] = []
            for child_procfs_pid in _read_children(init_procfs_pid, proc):
                try:
                    child = _snapshot(
                        child_procfs_pid,
                        proc,
                        expected_cgroup,
                        caller_index,
                        require_child_pidns=True,
                    )
                except WorkerIdentityError:
                    continue
                if (
                    child["parent_procfs_pid"] == init_procfs_pid
                    and child["_pid_namespace"] == init_identity["_pid_namespace"]
                ):
                    candidates.append(child)
            if len(candidates) != 1:
                raise WorkerIdentityError(
                    "Bubblewrap init must have exactly one direct application child "
                    f"in the run cgroup; found {len(candidates)}"
                )
            worker_identity = candidates[0]
            worker_caller_pid = int(worker_identity["caller_pid"])
            worker_fd = opener(worker_caller_pid, 0)
            if type(worker_fd) is not int or worker_fd < 0:
                raise WorkerIdentityError("pidfd_open returned an invalid worker descriptor")
            opened.append(worker_fd)
            worker_info = info_reader(worker_fd)
            if (
                int(worker_info["procfs_pid"]) != int(worker_identity["procfs_pid"])
                or tuple(worker_info["nspid"]) != tuple(worker_identity["nspid"])
            ):
                raise WorkerIdentityError(
                    "worker pidfd does not identify the resolved direct child"
                )
            status_role = "pid_namespace_init"

        worker_procfs_pid = int(worker_identity["procfs_pid"])
        init_procfs_pid = int(init_identity["procfs_pid"])
        if worker_identity["parent_procfs_pid"] != init_procfs_pid:
            raise WorkerIdentityError("application worker is not a direct child of PID-namespace init")
        if worker_identity["_pid_namespace"] != init_identity["_pid_namespace"]:
            raise WorkerIdentityError("worker and PID-namespace init have different namespace inodes")

        init_parent = _snapshot(
            int(init_identity["parent_procfs_pid"]),
            proc,
            expected_cgroup,
            caller_index,
            require_child_pidns=False,
        )
        if init_parent["_pid_namespace"] == worker_identity["_pid_namespace"]:
            raise WorkerIdentityError("PID-namespace init parent is not outside the worker PID namespace")

        cgroup_members = _read_cgroup_procs(leaf)
        if not _cgroup_contains(cgroup_members, worker_identity):
            raise WorkerIdentityError("resolved worker is absent from run cgroup.procs")
        if not _cgroup_contains(cgroup_members, init_identity):
            raise WorkerIdentityError("PID-namespace init is absent from run cgroup.procs")

        worker_after = _snapshot(
            worker_procfs_pid, proc, expected_cgroup, caller_index,
            require_child_pidns=True,
        )
        init_after = _snapshot(
            init_procfs_pid, proc, expected_cgroup, caller_index,
            require_child_pidns=True,
        )
        init_parent_after = _snapshot(
            int(init_identity["parent_procfs_pid"]),
            proc,
            expected_cgroup,
            caller_index,
            require_child_pidns=False,
        )
        worker_info_after = info_reader(worker_fd)
        cgroup_after = _read_cgroup_procs(leaf)
        if (
            worker_after != worker_identity
            or init_after != init_identity
            or init_parent_after != init_parent
            or int(worker_info_after["procfs_pid"]) != worker_procfs_pid
            or tuple(worker_info_after["nspid"]) != tuple(worker_identity["nspid"])
            or not _cgroup_contains(cgroup_after, worker_identity)
            or not _cgroup_contains(cgroup_after, init_identity)
        ):
            raise WorkerIdentityError(
                "worker, init, pidfd, cgroup, or PID namespace identity changed"
            )

        if status_fd != worker_fd:
            os.close(status_fd)
        return worker_fd, {
            "status_pid": bwrap_status_pid,
            "status_procfs_pid": status_procfs_pid,
            "status_nspid": list(status_nspid),
            "status_pid_role": status_role,
            "caller_pid_namespace_index": caller_index,
            "pid": worker_caller_pid,
            "procfs_pid": worker_procfs_pid,
            "parent_procfs_pid": init_procfs_pid,
            "start_time": worker_identity["start_time"],
            "nspid": worker_identity["nspid"],
            "cgroup_path": worker_identity["cgroup_path"],
            "pid_namespace_dev": worker_identity["pid_namespace_dev"],
            "pid_namespace_ino": worker_identity["pid_namespace_ino"],
            "init_start_time": init_identity["start_time"],
            "identity_source": "bwrap_status+pidfd_fdinfo_nspid+procfs_process_tree+cgroup.procs",
            "identity_verified": True,
        }
    except Exception:
        _close_unique(opened)
        raise
