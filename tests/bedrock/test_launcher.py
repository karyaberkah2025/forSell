import importlib.machinery
import importlib.util
import os
import stat
from types import SimpleNamespace

import pytest

PATH = os.path.join(os.path.dirname(__file__), "..", "..", "deploy", "bedrock-launch")
_loader = importlib.machinery.SourceFileLoader("bedrock_launch", PATH)
_spec = importlib.util.spec_from_loader("bedrock_launch", _loader)
L = importlib.util.module_from_spec(_spec)
_loader.exec_module(L)

ARGS = L.unit_args("a", "128", L.IMG + "/vmlinuz", L.IMG + "/initramfs.gz", "")


def _split(args):
    i = args.index("--")
    head = args[:i]
    return [head[j + 1] for j, x in enumerate(head) if x == "-p"], args[i + 1:]


def test_runs_as_separate_unprivileged_user():
    props, _ = _split(ARGS)
    for p in ("User=bedrock-vm0", "Group=bedrock-vm0", "NoNewPrivileges=yes", "CapabilityBoundingSet="):
        assert p in props
    assert "Group=bedrock" not in props

def test_kernel_enforced_resource_limits():
    props, _ = _split(ARGS)
    for p in ("MemoryMax=512M", "TasksMax=32", "CPUQuota=100%", "LimitFSIZE=1073741824",
              "LimitCORE=0", "LimitNOFILE=512", "RuntimeMaxSec=900"):
        assert p in props
    props256, _ = _split(L.unit_args("a", "256", L.IMG + "/k", L.IMG + "/i", ""))
    assert "MemoryMax=640M" in props256


def test_filesystem_network_devices_closed():
    props, _ = _split(ARGS)
    for p in ("PrivateNetwork=yes", "ProtectHome=yes", "ProtectSystem=strict", "PrivateTmp=yes",
              "ProtectProc=invisible", "DevicePolicy=closed", "DeviceAllow=/dev/kvm rw",
              "RestrictAddressFamilies=AF_UNIX", "SystemCallArchitectures=native",
              "ReadWritePaths=/var/lib/bedrock/run/a"):
        assert p in props


def test_qemu_keeps_seccomp_and_minimal_config():
    _, q = _split(ARGS)
    opts = q[q.index("-sandbox") + 1].split(",")
    assert opts[0] == "on"
    for part in ("obsolete=deny", "elevateprivileges=deny", "spawn=deny", "resourcecontrol=deny"):
        assert part in opts
    for flag in ("-nodefaults", "-no-user-config"):
        assert flag in q
    assert q[q.index("-nic") + 1] == "none"
    assert q[q.index("-name") + 1] == "bedrock-a"


def test_rejects_invalid_run_names():
    for bad in ("../x", "a b", "", "_x", "a;b", "a" * 49):
        with pytest.raises(SystemExit):
            L.check_run(bad)
    L.check_run("run-1_ok")


def test_rejects_unsafe_cmdline_and_images():
    for bad in ("a;b", "$(x)", "a\nb", "x" * 201, "`id`"):
        assert not L.CMD_RE.fullmatch(bad)
    assert L.CMD_RE.fullmatch("bedrock.scn=logflood")
    for bad in ("/tmp/vmlinuz", "/var/lib/bedrock/img/../../../etc/passwd"):
        with pytest.raises(SystemExit):
            L.check_img(bad)


def test_runs_are_isolated_from_each_other():
    props, _ = _split(ARGS)
    for p in ("PrivatePIDs=yes", "PrivateIPC=yes",
              "TemporaryFileSystem=/var/lib/bedrock/run:ro /dev/shm:ro",
              "BindPaths=/var/lib/bedrock/run/a", "ReadWritePaths=/var/lib/bedrock/run/a"):
        assert p in props


ALLOWED_QEMU_OPTS = {
    "-name", "-enable-kvm", "-cpu", "-m", "-sandbox", "-nodefaults", "-no-user-config",
    "-display", "-monitor", "-serial", "-chardev", "-nic", "-no-reboot",
    "-kernel", "-initrd", "-append",
}


def test_qemu_exposes_only_allowlisted_options():
    _, q = _split(ARGS)
    opts = {a for a in q if a.startswith("-")}
    assert opts <= ALLOWED_QEMU_OPTS, opts - ALLOWED_QEMU_OPTS
    for bad in ("-drive", "-hda", "-hdb", "-cdrom", "-fsdev", "-virtfs", "-device", "-netdev",
                "-usb", "-net", "-parallel", "-spice", "-vnc", "-qmp", "-gdb", "-incoming",
                "-snapshot", "-add-fd", "-object"):
        assert bad not in q
    assert q[q.index("-monitor") + 1] == "none"
    assert q[q.index("-display") + 1] == "none"
    assert [q[i + 1] for i, a in enumerate(q) if a == "-serial"] == [
        "file:/var/lib/bedrock/run/a/serial.log", "chardev:brk"]
    assert q[q.index("-chardev") + 1].startswith(
        "socket,id=brk,path=/var/lib/bedrock/run/a/sock/b.sock,server=on")


def test_uid_per_run_props():
    props, _ = _split(L.unit_args("a", "128", L.IMG + "/k", L.IMG + "/i", "", uid=61005))
    for p in ("User=bedrock-vm5", "Group=bedrock-vm5", "SupplementaryGroups=kvm", "UMask=0007"):
        assert p in props
    assert "Group=bedrock" not in props


def _fake_runs(tmp_path, uids):
    for i, u in enumerate(uids):
        d = tmp_path / f"r{i}"
        d.mkdir()
        (d / "created").write_text("")
        (d / "uid").write_text(str(u))


class _Acct:
    def __init__(self, name):
        self.pw_name = name
        self.gr_name = name


def _pool_accounts(monkeypatch, missing=()):
    def lookup(u):
        if u in missing or not (L.UID_BASE <= u < L.UID_BASE + L.UID_COUNT):
            raise KeyError(u)
        return _Acct(L.vm_name(u))

    monkeypatch.setattr(L.pwd, "getpwuid", lookup)
    monkeypatch.setattr(L.grp, "getgrgid", lookup)


def test_alloc_uid_picks_lowest_free(tmp_path, monkeypatch):
    monkeypatch.setattr(L, "BASE", str(tmp_path))
    _pool_accounts(monkeypatch)
    assert L.alloc_uid() == 61000
    _fake_runs(tmp_path, [61000, 61001, 61003])
    assert L.alloc_uid() == 61002


def test_alloc_uid_ignores_destroyed_runs_and_skips_uids_without_pool_account(tmp_path, monkeypatch):
    monkeypatch.setattr(L, "BASE", str(tmp_path))
    _pool_accounts(monkeypatch)
    d = tmp_path / "gone"
    d.mkdir()
    (d / "uid").write_text("61000")   # tanpa marker created = run sudah dihancurkan
    assert L.alloc_uid() == 61000
    _pool_accounts(monkeypatch, missing={61000})
    assert L.alloc_uid() == 61001


def test_alloc_uid_exhaustion_exits(tmp_path, monkeypatch):
    monkeypatch.setattr(L, "BASE", str(tmp_path))
    _pool_accounts(monkeypatch)
    _fake_runs(tmp_path, range(L.UID_BASE, L.UID_BASE + L.UID_COUNT))
    with pytest.raises(SystemExit):
        L.alloc_uid()


def test_alloc_uid_refuses_when_pool_accounts_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(L, "BASE", str(tmp_path))
    _pool_accounts(monkeypatch, missing=set(range(L.UID_BASE, L.UID_BASE + L.UID_COUNT)))
    with pytest.raises(SystemExit):
        L.alloc_uid()


def test_uid_pool_is_exactly_128_dedicated_ids():
    # The BedRock Monitor is deliberately not imported: aSelf TCB owns host
    # lifecycle. Keep the launcher's per-run UID pool explicit and bounded.
    assert L.UID_BASE == 61000
    assert L.UID_COUNT == 128


def test_prepare_socket_dirs_separates_vm_and_control_access(monkeypatch):
    calls = []
    monkeypatch.setattr(L.grp, "getgrnam", lambda name: SimpleNamespace(gr_gid=812))
    monkeypatch.setattr(L.os, "mkdir", lambda *args: calls.append(("mkdir", args)))
    monkeypatch.setattr(L.os, "chown", lambda *args: calls.append(("chown", args)))
    monkeypatch.setattr(L.os, "chmod", lambda *args: calls.append(("chmod", args)))

    L.prepare_socket_dirs("/run/test", 61000, 900)

    assert calls == [
        ("mkdir", ("/run/test/sock", 0o700)),
        ("chown", ("/run/test/sock", 61000, 900)),
        ("chmod", ("/run/test/sock", 0o700)),
        ("mkdir", ("/run/test/control", 0o710)),
        ("chown", ("/run/test/control", 0, 812)),
        ("chmod", ("/run/test/control", 0o710)),
    ]


def test_promote_broker_socket_moves_into_protected_dir_before_chown(monkeypatch):
    calls = []
    destination = "/run/test/control/b.sock"
    dest_states = [
        SimpleNamespace(st_mode=stat.S_IFSOCK | 0o770, st_uid=61000, st_gid=900),
        SimpleNamespace(st_mode=stat.S_IFSOCK | 0o770, st_uid=61000, st_gid=812),
        SimpleNamespace(st_mode=stat.S_IFSOCK | 0o660, st_uid=61000, st_gid=812),
    ]
    missing = {"value": True}

    def fake_lstat(path):
        if path == "/run/test/control":
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o710, st_uid=0, st_gid=812)
        if path == "/run/test/sock/b.sock":
            return SimpleNamespace(st_mode=stat.S_IFSOCK | 0o770, st_uid=61000, st_gid=900)
        if path == destination and missing["value"]:
            missing["value"] = False
            raise FileNotFoundError(path)
        if path == destination:
            return dest_states.pop(0)
        raise AssertionError(path)

    monkeypatch.setattr(L.os, "lstat", fake_lstat)
    monkeypatch.setattr(L.grp, "getgrnam", lambda name: SimpleNamespace(gr_gid=812))
    monkeypatch.setattr(L.os, "rename", lambda *args: calls.append(("rename", args)))
    monkeypatch.setattr(L.os, "chown", lambda *args, **kwargs: calls.append(("chown", args, kwargs)))
    monkeypatch.setattr(L.os, "chmod", lambda *args, **kwargs: calls.append(("chmod", args, kwargs)))

    L.promote_broker_socket("/run/test/sock/b.sock", destination, 61000)

    assert calls == [
        ("rename", ("/run/test/sock/b.sock", destination)),
        ("chown", (destination, -1, 812), {"follow_symlinks": False}),
        ("chmod", (destination, 0o660), {}),
    ]


def test_promote_broker_socket_rejects_symlink_before_privileged_mutation(monkeypatch):
    calls = []

    def fake_lstat(path):
        if path == "/run/test/control":
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o710, st_uid=0, st_gid=812)
        if path == "/run/test/sock/b.sock":
            return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=61000, st_gid=900)
        raise AssertionError(path)

    monkeypatch.setattr(L.os, "lstat", fake_lstat)
    monkeypatch.setattr(L.grp, "getgrnam", lambda name: SimpleNamespace(gr_gid=812))
    monkeypatch.setattr(L.os, "rename", lambda *args: calls.append("rename"))
    monkeypatch.setattr(L.os, "chown", lambda *args, **kwargs: calls.append("chown"))
    monkeypatch.setattr(L.os, "chmod", lambda *args, **kwargs: calls.append("chmod"))

    with pytest.raises(RuntimeError):
        L.promote_broker_socket("/run/test/sock/b.sock", "/run/test/control/b.sock", 61000)

    assert calls == []


def test_promote_broker_socket_rejects_writable_destination_directory(monkeypatch):
    calls = []
    monkeypatch.setattr(L.grp, "getgrnam", lambda name: SimpleNamespace(gr_gid=812))
    monkeypatch.setattr(L.os, "lstat", lambda path: SimpleNamespace(
        st_mode=stat.S_IFDIR | 0o730, st_uid=0, st_gid=812))
    monkeypatch.setattr(L.os, "rename", lambda *args: calls.append("rename"))
    with pytest.raises(RuntimeError):
        L.promote_broker_socket("/run/test/sock/b.sock", "/run/test/control/b.sock", 61000)
    assert calls == []

