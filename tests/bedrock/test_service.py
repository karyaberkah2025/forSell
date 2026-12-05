import os

import pytest

from bedrock import service
from bedrock.anchor import AnchorCorrupt, FileAnchor
from bedrock.drivers import FakeVM
from bedrock.file_ledger import LedgerRolledBack
from bedrock.monitor import Denied
from bedrock.service import Insecure, build_monitor, subkey

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="Monitor tidak boleh root")

KEY = bytes(range(32))


@pytest.fixture
def paths(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    os.chmod(state, 0o700)
    key = tmp_path / "key"
    key.write_bytes(KEY)
    os.chmod(key, 0o600)
    return str(state), str(key)


def boot(paths):
    state, key = paths
    return build_monitor(state, key, FakeVM(), "d")


def test_builds_monitor_and_boots_from_files(paths):
    m, v = boot(paths)
    assert m.epoch == 1
    assert m.ledger.entries() == [("_monitor", "BOOT")]
    cert = v.issue("a", ["ping"], "d", m.epoch)
    m.admit_certified("a", cert)
    assert m.ledger.events("a") == ["ADMIT"]
    m.ledger.close()


def test_rejects_loose_state_dir(paths):
    os.chmod(paths[0], 0o750)
    with pytest.raises(Insecure, match="longgar"):
        boot(paths)


def test_rejects_loose_key_file(paths):
    os.chmod(paths[1], 0o640)
    with pytest.raises(Insecure, match="longgar"):
        boot(paths)


def test_rejects_symlinked_key(paths, tmp_path):
    link = tmp_path / "keylink"
    os.symlink(paths[1], link)
    with pytest.raises(Insecure, match="symlink"):
        build_monitor(paths[0], str(link), FakeVM(), "d")


def test_rejects_short_key(paths):
    with open(paths[1], "wb") as f:
        f.write(b"x" * 31)
    with pytest.raises(Insecure, match="32 byte"):
        boot(paths)


def test_rejects_state_that_is_not_a_directory(paths, tmp_path):
    f = tmp_path / "afile"
    f.write_bytes(b"")
    os.chmod(f, 0o600)
    with pytest.raises(Insecure, match="direktori"):
        build_monitor(str(f), paths[1], FakeVM(), "d")


def test_refuses_to_run_as_root(paths, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with pytest.raises(Insecure, match="root"):
        boot(paths)


def test_refuses_to_run_as_vm_uid(paths, monkeypatch):
    me = os.geteuid()
    monkeypatch.setattr(service.pwd, "getpwnam", lambda name: type("P", (), {"pw_uid": me})())
    with pytest.raises(Insecure, match="uid VM"):
        boot(paths)


def test_subkeys_are_separated():
    assert subkey(KEY, b"anchor") != subkey(KEY, b"cert")
    assert subkey(KEY, b"anchor") != KEY
    assert len(subkey(KEY, b"anchor")) == 32


def test_anchor_is_signed_with_its_own_subkey(paths):
    m, _ = boot(paths)
    m.ledger.close()
    path = os.path.join(paths[0], "anchor.json")
    assert FileAnchor(path, subkey(KEY, b"anchor")).load()[0] == 1
    for wrong in (subkey(KEY, b"cert"), KEY):
        with pytest.raises(AnchorCorrupt):
            FileAnchor(path, wrong).load()


def test_certificate_from_previous_boot_is_stale(paths):
    m1, v1 = boot(paths)
    cert = v1.issue("a", ["ping"], "d", m1.epoch)
    m1.ledger.close()
    m2, _ = boot(paths)
    assert m2.epoch == 2
    with pytest.raises(Denied):
        m2.admit_certified("a", cert)
    assert m2.ledger.events("a") == ["REJECT"]
    m2.ledger.close()


def test_truncated_ledger_refuses_boot(paths):
    m, _ = boot(paths)
    m.ledger.close()
    os.truncate(os.path.join(paths[0], "ledger.jsonl"), 0)
    with pytest.raises(LedgerRolledBack):
        boot(paths)


def test_refuses_to_run_as_per_run_vm_uid(paths, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 61005)
    with pytest.raises(Insecure, match="uid VM"):
        boot(paths)
