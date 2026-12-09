from __future__ import annotations

import os
import stat

import pytest

from sandbox.cgroup_delegate_setup import (
    grant_group_write_to_cgroup_kill,
    resolve_unit_cgroup,
)


def test_resolves_only_the_exact_run_unit_or_its_init_subgroup():
    unit = "frontier-run@run-" + "a" * 24 + ".service"
    expected = "/system.slice/" + unit
    assert resolve_unit_cgroup(unit, "0::" + expected + "/init\n") == expected
    assert resolve_unit_cgroup(unit, "0::" + expected + "\n") == expected
    with pytest.raises(ValueError, match="exact delegated"):
        resolve_unit_cgroup(unit, "0::/system.slice/frontier-run@run-" + "b" * 24 + ".service/init\n")
    with pytest.raises(ValueError):
        resolve_unit_cgroup("../" + unit, "0::" + expected + "/init\n")


def test_grants_only_group_write_to_the_pinned_backend_owned_cgroup_kill(tmp_path):
    cgroup = tmp_path / "run"
    cgroup.mkdir()
    (cgroup / "cgroup.type").write_text("domain\n", encoding="ascii")
    (cgroup / "cgroup.procs").write_text("", encoding="ascii")
    (cgroup / "cgroup.kill").write_text("", encoding="ascii")
    os.chmod(cgroup, 0o755)
    os.chmod(cgroup / "cgroup.procs", 0o200)
    os.chmod(cgroup / "cgroup.kill", 0o200)

    directory_fd = os.open(cgroup, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        device, inode, mode = grant_group_write_to_cgroup_kill(
            directory_fd, backend_uid=os.getuid(), backend_gid=os.getgid(),
        )
    finally:
        os.close(directory_fd)

    control = (cgroup / "cgroup.kill").stat()
    assert (control.st_dev, control.st_ino) == (device, inode)
    assert stat.S_IMODE(control.st_mode) == mode
    assert mode & stat.S_IWGRP
    assert not (mode & stat.S_IWOTH)
    assert stat.S_IMODE((cgroup / "cgroup.procs").stat().st_mode) == 0o200


def test_refuses_foreign_owned_cgroup_kill(tmp_path):
    cgroup = tmp_path / "run"
    cgroup.mkdir()
    (cgroup / "cgroup.type").write_text("domain\n", encoding="ascii")
    (cgroup / "cgroup.kill").write_text("", encoding="ascii")
    os.chmod(cgroup / "cgroup.kill", 0o202)
    directory_fd = os.open(cgroup, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        with pytest.raises(PermissionError, match="private backend-owned"):
            grant_group_write_to_cgroup_kill(
                directory_fd, backend_uid=os.getuid(), backend_gid=os.getgid(),
            )
    finally:
        os.close(directory_fd)
