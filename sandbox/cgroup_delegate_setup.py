#!/usr/bin/env python3
"""Grant only the enrolled backend/TCB group write access to its run cgroup.kill.

This runs as frontier-backend in ExecStartPost of the exact delegated run unit.
The unit cgroup directory and control file must already be owned by that account.
The TCB has frontier-backend as a supplementary group; worker credentials are
cleared before execution and are independently checked against cgroup DAC.
"""
from __future__ import annotations

import grp
import os
import pwd
import re
import stat
import sys

_UNIT_RE = re.compile(r"frontier-run@run-[0-9a-f]{24}\.service", re.ASCII)
_CGROUP_PREFIX = "/system.slice/"


def resolve_unit_cgroup(unit_name: str, proc_cgroup: str) -> str:
    if type(unit_name) is not str or _UNIT_RE.fullmatch(unit_name) is None:
        raise ValueError("run unit name is not an exact enrolled frontier-run instance")
    unified = [
        line[3:]
        for line in proc_cgroup.splitlines()
        if line.startswith("0::")
    ]
    if len(unified) != 1:
        raise ValueError("process does not have one unified cgroup-v2 membership")
    expected = _CGROUP_PREFIX + unit_name
    # systemd >= 254 starts control processes (ExecStartPost=) of a Delegate=yes unit in the
    # unit .control subgroup. Exactly that one child is accepted, nothing deeper.
    allowed = {expected, expected + "/init", expected + "/.control"}
    if unified[0] not in allowed:
        raise ValueError(
            "ExecStartPost is not running in its exact delegated run cgroup "
            f"(found {unified[0]!r}, allowed {sorted(allowed)!r})"
        )
    return expected


def _read_control_file(directory_fd: int, name: str, limit: int = 128) -> str:
    fd = os.open(
        name,
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        dir_fd=directory_fd,
    )
    try:
        raw = os.read(fd, limit + 1)
        if len(raw) > limit:
            raise ValueError(name + " exceeded its bounded read size")
        return raw.decode("ascii", "strict").strip()
    finally:
        os.close(fd)


def grant_group_write_to_cgroup_kill(
    directory_fd: int,
    *,
    backend_uid: int,
    backend_gid: int,
) -> tuple[int, int, int]:
    """Use the backend-owned cgroup inode to add only its group-write bit."""
    directory_st = os.fstat(directory_fd)
    if (
        not stat.S_ISDIR(directory_st.st_mode)
        or directory_st.st_uid != backend_uid
        or directory_st.st_gid != backend_gid
        or _read_control_file(directory_fd, "cgroup.type") != "domain"
    ):
        raise PermissionError("delegated run cgroup ownership/type does not match frontier-backend")

    fd = os.open(
        "cgroup.kill",
        os.O_WRONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        dir_fd=directory_fd,
    )
    try:
        before = os.fstat(fd)
        mode = stat.S_IMODE(before.st_mode)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != backend_uid
            or before.st_gid != backend_gid
            or not (mode & stat.S_IWUSR)
            or (mode & stat.S_IWOTH)
        ):
            raise PermissionError("cgroup.kill is not a private backend-owned control file")

        os.fchmod(fd, mode | stat.S_IWGRP)
        after = os.fstat(fd)
        if (
            (before.st_dev, before.st_ino, before.st_uid, before.st_gid)
            != (after.st_dev, after.st_ino, after.st_uid, after.st_gid)
            or not (stat.S_IMODE(after.st_mode) & stat.S_IWGRP)
            or (stat.S_IMODE(after.st_mode) & stat.S_IWOTH)
        ):
            raise PermissionError("cgroup.kill group delegation could not be verified")
        return after.st_dev, after.st_ino, stat.S_IMODE(after.st_mode)
    finally:
        os.close(fd)


def configure_current_run_unit(
    unit_name: str,
    *,
    cgroup_root: str = "/sys/fs/cgroup",
    proc_cgroup_path: str = "/proc/self/cgroup",
) -> tuple[int, int, int]:
    uid, gid = os.geteuid(), os.getegid()
    if (
        pwd.getpwuid(uid).pw_name != "frontier-backend"
        or grp.getgrgid(gid).gr_name != "frontier-backend"
    ):
        raise PermissionError("cgroup delegation helper must run as frontier-backend")

    with open(proc_cgroup_path, "r", encoding="ascii") as stream:
        cgroup_path = resolve_unit_cgroup(unit_name, stream.read())

    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    root_fd = os.open(cgroup_root, flags)
    try:
        slice_fd = os.open("system.slice", flags, dir_fd=root_fd)
        try:
            unit_fd = os.open(unit_name, flags, dir_fd=slice_fd)
            try:
                result = grant_group_write_to_cgroup_kill(
                    unit_fd, backend_uid=uid, backend_gid=gid,
                )
            finally:
                os.close(unit_fd)
        finally:
            os.close(slice_fd)
    finally:
        os.close(root_fd)
    print(
        "FRONTIER_CGROUP_KILL_GROUP_ACCESS=PASS "
        f"unit={unit_name} cgroup={cgroup_path} "
        f"device={result[0]} inode={result[1]} mode={oct(result[2])}",
        flush=True,
    )
    return result


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        raise SystemExit("usage: cgroup_delegate_setup.py frontier-run@run-<24 hex>.service")
    configure_current_run_unit(args[0])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
