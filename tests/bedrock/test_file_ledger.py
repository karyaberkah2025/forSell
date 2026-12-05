import os

import pytest

from bedrock.drivers import FakeVM
from bedrock.file_ledger import FileLedger, LedgerBroken, LedgerCorrupt, LedgerLocked
from bedrock.monitor import Monitor

EVS = ["ADMIT", "START", "DESTROY"]


def make(tmp_path):
    p = str(tmp_path / "ledger.jsonl")
    L = FileLedger(p)
    for e in EVS:
        L.append("a", e)
    return p, L


def test_persist_and_reopen(tmp_path):
    p, L = make(tmp_path)
    L.close()
    L2 = FileLedger(p)
    assert L2.events("a") == EVS and L2.verify()
    L2.append("b", "REJECT")
    L2.close()
    L3 = FileLedger(p)
    assert L3.events("b") == ["REJECT"] and L3.verify()
    L3.close()


def test_torn_tail_is_dropped(tmp_path):
    p, L = make(tmp_path)
    L.close()
    good = os.path.getsize(p)
    with open(p, "ab") as f:
        f.write(b'{"run":"a","ev')
    L2 = FileLedger(p)
    assert L2.torn_tail_dropped
    assert os.path.getsize(p) == good
    assert L2.events("a") == EVS
    L2.append("z", "REJECT")
    assert L2.verify()
    L2.close()


def test_tamper_in_middle_is_fatal(tmp_path):
    p, L = make(tmp_path)
    L.close()
    with open(p, "rb") as f:
        data = f.read()
    assert b'"START"' in data
    with open(p, "wb") as f:
        f.write(data.replace(b'"START"', b'"ADMIT"'))
    with pytest.raises(LedgerCorrupt):
        FileLedger(p)


def test_deleted_line_is_fatal(tmp_path):
    p, L = make(tmp_path)
    L.close()
    with open(p, "rb") as f:
        lines = f.read().splitlines(keepends=True)
    with open(p, "wb") as f:
        f.write(lines[0] + lines[2])
    with pytest.raises(LedgerCorrupt):
        FileLedger(p)


def test_garbage_complete_line_is_fatal(tmp_path):
    p, L = make(tmp_path)
    L.close()
    with open(p, "ab") as f:
        f.write(b"garbage\n")
    with pytest.raises(LedgerCorrupt):
        FileLedger(p)


def test_second_writer_refused(tmp_path):
    p, L = make(tmp_path)
    with pytest.raises(LedgerLocked):
        FileLedger(p)
    L.close()
    FileLedger(p).close()


def test_fsync_on_every_append(tmp_path, monkeypatch):
    calls = []
    real = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: (calls.append(fd), real(fd))[1])
    L = FileLedger(str(tmp_path / "l.jsonl"))
    base = len(calls)
    for _ in range(3):
        L.append("a", "ADMIT")
    assert len(calls) == base + 3
    L.close()


def test_fsync_failure_poisons_ledger(tmp_path, monkeypatch):
    L = FileLedger(str(tmp_path / "l.jsonl"))
    L.append("a", "ADMIT")

    def boom(fd):
        raise OSError("disk")

    monkeypatch.setattr(os, "fsync", boom)
    with pytest.raises(OSError):
        L.append("a", "START")
    monkeypatch.undo()
    with pytest.raises(LedgerBroken):
        L.append("a", "DESTROY")
    assert L.events("a") == ["ADMIT"]
    L.close()


def test_file_mode_forced_private(tmp_path):
    p = str(tmp_path / "l.jsonl")
    open(p, "w").close()
    os.chmod(p, 0o644)
    L = FileLedger(p)
    assert os.stat(p).st_mode & 0o777 == 0o600
    L.close()


def test_monitor_works_with_file_ledger(tmp_path):
    p = str(tmp_path / "l.jsonl")
    m = Monitor(FakeVM(), FileLedger(p))
    m.issue("a", "VALID")
    m.admit("a")
    m.start("a")
    m.finish("a")
    m.ledger.close()
    L = FileLedger(p)
    assert L.events("a") == EVS
    L.close()
