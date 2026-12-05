import os

import pytest

from bedrock.anchor import AnchorCorrupt, AnchorRegression, FileAnchor
from bedrock.drivers import FakeVM
from bedrock.file_ledger import FileLedger, LedgerBroken, LedgerRolledBack
from bedrock.monitor import Monitor

KEY = b"a" * 32


def paths(tmp_path):
    return str(tmp_path / "l.jsonl"), str(tmp_path / "anchor.json")


def make(tmp_path, n=3):
    lp, ap = paths(tmp_path)
    L = FileLedger(lp, anchor=FileAnchor(ap, KEY))
    for i in range(n):
        L.append("r%d" % i, "REJECT")
    L.close()
    return lp, ap


def test_normal_reopen_and_append_updates_anchor(tmp_path):
    lp, ap = make(tmp_path)
    L = FileLedger(lp, anchor=FileAnchor(ap, KEY))
    assert L.events("r0") == ["REJECT"] and L.verify()
    L.append("r3", "REJECT")
    L.close()
    assert FileAnchor(ap, KEY).load()[0] == 4


def test_clean_truncation_detected(tmp_path):
    lp, ap = make(tmp_path)
    with open(lp, "rb") as f:
        lines = f.read().splitlines(keepends=True)
    with open(lp, "wb") as f:
        f.write(b"".join(lines[:2]))
    FileLedger(lp).close()   # tanpa anchor: pemotongan rapi TIDAK terdeteksi (celah 3a)
    with pytest.raises(LedgerRolledBack):
        FileLedger(lp, anchor=FileAnchor(ap, KEY))


def test_deleted_ledger_detected(tmp_path):
    lp, ap = make(tmp_path)
    os.remove(lp)
    with pytest.raises(LedgerRolledBack):
        FileLedger(lp, anchor=FileAnchor(ap, KEY))


def test_replaced_ledger_detected(tmp_path):
    lp, ap = make(tmp_path)
    op = str(tmp_path / "other.jsonl")
    O = FileLedger(op)
    for i in range(3):
        O.append("z%d" % i, "REJECT")
    O.close()
    with open(op, "rb") as src, open(lp, "wb") as dst:
        dst.write(src.read())
    with pytest.raises(LedgerRolledBack):
        FileLedger(lp, anchor=FileAnchor(ap, KEY))


def test_missing_anchor_detected_unless_adopted(tmp_path):
    lp, ap = make(tmp_path)
    os.remove(ap)
    with pytest.raises(LedgerRolledBack):
        FileLedger(lp, anchor=FileAnchor(ap, KEY))
    L = FileLedger(lp, anchor=FileAnchor(ap, KEY), adopt_existing=True)
    L.close()
    assert FileAnchor(ap, KEY).load()[0] == 3


def test_tampered_anchor_detected(tmp_path):
    lp, ap = make(tmp_path)
    with open(ap) as f:
        raw = f.read()
    assert '"count":3' in raw
    with open(ap, "w") as f:
        f.write(raw.replace('"count":3', '"count":2'))
    with pytest.raises(AnchorCorrupt):
        FileLedger(lp, anchor=FileAnchor(ap, KEY))


def test_anchor_with_wrong_key_detected(tmp_path):
    lp, ap = make(tmp_path)
    with pytest.raises(AnchorCorrupt):
        FileLedger(lp, anchor=FileAnchor(ap, b"b" * 32))


def test_crash_window_one_entry_ahead_is_recovered(tmp_path):
    lp, ap = make(tmp_path)
    L = FileLedger(lp)   # tulis tanpa anchor = mensimulasikan crash sebelum anchor
    L.append("x", "REJECT")
    L.close()
    L2 = FileLedger(lp, anchor=FileAnchor(ap, KEY))
    assert L2.events("x") == ["REJECT"]
    L2.close()
    assert FileAnchor(ap, KEY).load()[0] == 4


def test_two_entries_ahead_is_tamper(tmp_path):
    lp, ap = make(tmp_path)
    L = FileLedger(lp)
    L.append("x", "REJECT")
    L.append("y", "REJECT")
    L.close()
    with pytest.raises(LedgerRolledBack):
        FileLedger(lp, anchor=FileAnchor(ap, KEY))


def test_anchor_store_failure_poisons_ledger(tmp_path, monkeypatch):
    lp, ap = paths(tmp_path)
    a = FileAnchor(ap, KEY)
    L = FileLedger(lp, anchor=a)
    L.append("r0", "REJECT")

    def boom(count, head):
        raise OSError("anchor")

    monkeypatch.setattr(a, "store", boom)
    with pytest.raises(OSError):
        L.append("r1", "REJECT")
    with pytest.raises(LedgerBroken):
        L.append("r2", "REJECT")
    L.close()
    monkeypatch.undo()
    L2 = FileLedger(lp, anchor=FileAnchor(ap, KEY))
    assert L2.events("r1") == ["REJECT"]   # ada di ledger; anchor tertinggal satu
    L2.close()
    assert FileAnchor(ap, KEY).load()[0] == 2


def test_anchor_cannot_go_backwards(tmp_path):
    _, ap = paths(tmp_path)
    a = FileAnchor(ap, KEY)
    a.store(5, "h")
    a.store(5, "h")   # idempotent
    with pytest.raises(AnchorRegression):
        a.store(4, "h")
    with pytest.raises(AnchorRegression):
        a.store(5, "lain")


def test_anchor_file_mode_private(tmp_path):
    _, ap = paths(tmp_path)
    FileAnchor(ap, KEY).store(1, "h")
    assert os.stat(ap).st_mode & 0o777 == 0o600


def test_first_use_creates_empty_anchor(tmp_path):
    lp, ap = paths(tmp_path)
    L = FileLedger(lp, anchor=FileAnchor(ap, KEY))
    L.close()
    assert FileAnchor(ap, KEY).load() == (0, "0" * 64)


def test_monitor_boot_refuses_rolled_back_ledger(tmp_path):
    lp, ap = paths(tmp_path)
    for _ in range(2):
        m = Monitor.boot(FakeVM(), FileLedger(lp, anchor=FileAnchor(ap, KEY)))
        assert m.epoch >= 1
        m.ledger.close()
    os.remove(lp)   # upaya mereset epoch
    with pytest.raises(LedgerRolledBack):
        Monitor.boot(FakeVM(), FileLedger(lp, anchor=FileAnchor(ap, KEY)))
