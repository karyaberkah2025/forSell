"""systemd 255 leaves cgroup.kill root:root; only the root ExecStartPost=+ step may adopt it."""
from __future__ import annotations

import os
import stat
from types import SimpleNamespace

import pytest

import sandbox.cgroup_delegate_setup as helper

UID = GID = 62001
UNIT = "frontier-run@run-" + "c" * 24 + ".service"
needs_root = pytest.mark.skipif(os.geteuid() != 0, reason="needs root to chown the fixture")


def _cgroup(tmp_path, *, kill_owner=(0, 0), kill_mode=0o200, dir_owner=(UID, GID)):
    directory = tmp_path / "run"
    directory.mkdir()
    (directory / "cgroup.type").write_text("domain\n", encoding="ascii")
    (directory / "cgroup.kill").write_text("", encoding="ascii")
    os.chmod(directory / "cgroup.kill", kill_mode)
    os.chown(directory / "cgroup.kill", *kill_owner)
    os.chown(directory, *dir_owner)
    os.chmod(directory, 0o755)
    return directory


def _grant(directory, **kwargs):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        return helper.grant_group_write_to_cgroup_kill(fd, backend_uid=UID, backend_gid=GID, **kwargs)
    finally:
        os.close(fd)


@needs_root
def test_root_step_adopts_the_default_root_owned_cgroup_kill(tmp_path):
    directory = _cgroup(tmp_path)
    device, inode, mode = _grant(directory, adopt_root_owned=True)
    after = (directory / "cgroup.kill").stat()
    assert (after.st_uid, after.st_gid) == (UID, GID)
    assert stat.S_IMODE(after.st_mode) == mode == 0o220
    assert (after.st_dev, after.st_ino) == (device, inode)


@needs_root
def test_without_the_root_step_a_root_owned_cgroup_kill_is_still_refused(tmp_path):
    directory = _cgroup(tmp_path)
    with pytest.raises(PermissionError, match="private backend-owned"):
        _grant(directory)
    assert (directory / "cgroup.kill").stat().st_uid == 0


@needs_root
def test_a_foreign_owner_is_never_adopted(tmp_path):
    directory = _cgroup(tmp_path, kill_owner=(4242, 4242))
    with pytest.raises(PermissionError, match="private backend-owned"):
        _grant(directory, adopt_root_owned=True)
    assert (directory / "cgroup.kill").stat().st_uid == 4242


@needs_root
def test_a_world_writable_cgroup_kill_is_not_adopted(tmp_path):
    directory = _cgroup(tmp_path, kill_mode=0o202)
    with pytest.raises(PermissionError, match="private backend-owned"):
        _grant(directory, adopt_root_owned=True)
    assert (directory / "cgroup.kill").stat().st_uid == 0


@needs_root
def test_a_directory_not_owned_by_the_backend_is_refused_before_any_chown(tmp_path):
    directory = _cgroup(tmp_path, dir_owner=(4242, 4242))
    with pytest.raises(PermissionError, match="ownership/type"):
        _grant(directory, adopt_root_owned=True)
    assert (directory / "cgroup.kill").stat().st_uid == 0


def _identity(monkeypatch, euid, egid):
    monkeypatch.setattr(helper.pwd, "getpwnam", lambda name: SimpleNamespace(pw_uid=UID))
    monkeypatch.setattr(helper.grp, "getgrnam", lambda name: SimpleNamespace(gr_gid=GID))
    monkeypatch.setattr(helper.os, "geteuid", lambda: euid)
    monkeypatch.setattr(helper.os, "getegid", lambda: egid)


def _tree(tmp_path, membership):
    root = tmp_path / "cg"
    (root / "system.slice" / UNIT).mkdir(parents=True)
    proc = tmp_path / "proc_cgroup"
    proc.write_text("0::" + membership + "\n", encoding="ascii")
    return str(root), str(proc)


@pytest.mark.parametrize(
    "euid,egid,expected_adopt",
    [(0, 0, True), (UID, GID, False)],
)
def test_only_root_or_the_backend_may_run_and_only_root_adopts(tmp_path, monkeypatch, euid, egid, expected_adopt):
    seen = {}

    def fake_grant(directory_fd, **kwargs):
        seen.update(kwargs)
        return (1, 2, 0o220)

    root, proc = _tree(tmp_path, "/system.slice/" + UNIT + "/.control")
    _identity(monkeypatch, euid, egid)
    monkeypatch.setattr(helper, "grant_group_write_to_cgroup_kill", fake_grant)
    assert helper.configure_current_run_unit(UNIT, cgroup_root=root, proc_cgroup_path=proc) == (1, 2, 0o220)
    assert seen == {"backend_uid": UID, "backend_gid": GID, "adopt_root_owned": expected_adopt}


def test_any_other_identity_is_refused_before_touching_cgroups(tmp_path, monkeypatch):
    root, proc = _tree(tmp_path, "/system.slice/" + UNIT)
    _identity(monkeypatch, 4242, 4242)
    with pytest.raises(PermissionError, match="must run as frontier-backend"):
        helper.configure_current_run_unit(UNIT, cgroup_root=root, proc_cgroup_path=proc)
