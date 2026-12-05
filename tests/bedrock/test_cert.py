import dataclasses

import pytest

from bedrock.cert import Certificate, Verifier
from bedrock.drivers import FakeVM
from bedrock.file_ledger import FileLedger
from bedrock.monitor import BadState, Denied, Monitor

KEY = b"k" * 32
POL = "policy-1"
V = Verifier(KEY)


def ledger(tmp_path):
    return FileLedger(str(tmp_path / "l.jsonl"))


def boot(tmp_path):
    return Monitor.boot(FakeVM(), ledger(tmp_path), verifier=V, policy_digest=POL)


def test_valid_certificate_admits(tmp_path):
    m = boot(tmp_path)
    cert = V.issue("a", ["ping"], POL, m.epoch)
    m.admit_certified("a", cert)
    assert m.ledger.events("a") == ["ADMIT"]
    assert m.state["a"] == "ADMITTED"
    assert m.caps["a"] == ("ping",)
    m.start("a")
    m.finish("a")
    assert m.ledger.events("a") == ["ADMIT", "START", "DESTROY"]
    assert m.driver.list() == set()
    m.ledger.close()


def make_bad(case, m):
    good = V.issue("a", ["ping"], POL, m.epoch)
    if case == "tampered_caps":
        return dataclasses.replace(good, caps=("ping", "read_file"))
    if case == "tampered_nonce":
        return dataclasses.replace(good, nonce="aa")
    if case == "other_run":
        return V.issue("b", ["ping"], POL, m.epoch)
    if case == "wrong_key":
        return Verifier(b"x" * 32).issue("a", ["ping"], POL, m.epoch)
    if case == "future_epoch":
        return V.issue("a", ["ping"], POL, m.epoch + 1)
    if case == "past_epoch":
        return V.issue("a", ["ping"], POL, m.epoch - 1)
    if case == "wrong_policy":
        return V.issue("a", ["ping"], "policy-2", m.epoch)
    if case == "bad_mac":
        return dataclasses.replace(good, mac="0" * 64)
    return {"run": "a"}   # not_a_cert


@pytest.mark.parametrize("case", [
    "tampered_caps", "tampered_nonce", "other_run", "wrong_key", "future_epoch",
    "past_epoch", "wrong_policy", "bad_mac", "not_a_cert"])
def test_invalid_certificates_denied(tmp_path, case):
    m = boot(tmp_path)
    cert = make_bad(case, m)
    with pytest.raises(Denied):
        m.admit_certified("a", cert)
    assert m.ledger.events("a") == ["REJECT"]
    assert m.state["a"] == "DESTROYED"
    assert "a" not in m.caps
    assert m.driver.list() == set()
    m.ledger.close()


def test_old_certificate_rejected_after_restart(tmp_path):
    m = boot(tmp_path)
    cert = V.issue("a", ["ping"], POL, m.epoch)
    m.ledger.close()
    m2 = boot(tmp_path)
    assert m2.epoch == m.epoch + 1
    with pytest.raises(Denied):
        m2.admit_certified("a", cert)
    assert m2.ledger.events("a") == ["REJECT"]
    m2.ledger.close()


def test_certificate_cannot_be_reused_for_same_run(tmp_path):
    m = boot(tmp_path)
    cert = V.issue("a", ["ping"], POL, m.epoch)
    m.admit_certified("a", cert)
    m.finish("a")
    with pytest.raises(BadState):
        m.admit_certified("a", cert)
    m.ledger.close()


def test_no_verifier_fails_closed(tmp_path):
    m = Monitor.boot(FakeVM(), ledger(tmp_path))
    cert = V.issue("a", ["ping"], POL, m.epoch)
    with pytest.raises(Denied):
        m.admit_certified("a", cert)
    assert m.ledger.events("a") == ["REJECT"]
    m.ledger.close()


def test_verifier_rejects_weak_key():
    with pytest.raises(ValueError):
        Verifier(b"short")
    with pytest.raises(ValueError):
        Verifier("k" * 32)


def test_verifier_check_never_raises():
    for bad in [None, 1, "x", {}, Certificate(1, 2, 3, 4, 5, 6),
                Certificate("a", ["ping"], "p", 1, "n", "m"),
                Certificate("a", ("ping",), "p", 1, "n", "\u00e9")]:
        assert V.check(bad, "a", 1) is False


def test_reserved_run_names_refused(tmp_path):
    m = boot(tmp_path)
    for name in ["_monitor", "", "_x"]:
        with pytest.raises(ValueError):
            m.admit_certified(name, V.issue("a", [], POL, m.epoch))
    m.ledger.close()
def test_non_canonical_caps_rejected():
    good = V.issue("a", ["ping", "read_file"], POL, 1)
    assert V.check(good, "a", 1) is True
    reordered = dataclasses.replace(good, caps=("read_file", "ping"))
    assert V.check(reordered, "a", 1) is False
    dup_caps = ("ping", "ping")
    mac = V._mac("a", dup_caps, POL, 1, "n")
    dup = Certificate("a", dup_caps, POL, 1, "n", mac)
    assert V.check(dup, "a", 1) is False
