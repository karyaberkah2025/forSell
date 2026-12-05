import pytest
from bedrock.drivers import FakeVM
from bedrock.monitor import BadState, Denied, Down, Monitor


def make():
    vm = FakeVM()
    return Monitor(vm), vm


def test_unknown_or_missing_cert_denied():
    m, vm = make()
    m.issue("a", "UNKNOWN")
    with pytest.raises(Denied):
        m.admit("a")
    with pytest.raises(Denied):
        m.admit("b")
    assert vm.list() == set()
    assert m.ledger.events("a") == ["REJECT"]


def test_happy_path_and_terminal():
    m, vm = make()
    m.issue("a", "VALID")
    m.admit("a")
    m.start("a")
    m.finish("a")
    assert m.ledger.events("a") == ["ADMIT", "START", "DESTROY"]
    assert vm.list() == set()
    with pytest.raises(BadState):
        m.start("a")


def test_crash_recovery_destroys_and_never_resumes():
    m, vm = make()
    m.issue("a", "VALID")
    m.admit("a")
    m.start("a")
    m.crash()
    with pytest.raises(Down):
        m.finish("a")
    m.recover()
    assert vm.list() == set()
    assert m.ledger.events("a")[-1] == "RECOVER"
    with pytest.raises(BadState):
        m.start("a")


def test_stale_cert_rejected_after_recovery():
    m, _ = make()
    m.issue("a", "VALID")
    m.crash()
    m.recover()
    with pytest.raises(Denied):
        m.admit("a")


def test_orphan_vm_destroyed_on_recovery():
    m, vm = make()
    vm.create("ghost")
    m.crash()
    m.recover()
    assert vm.list() == set()


def test_ledger_written_before_vm_created():
    seen = []

    class Spy(FakeVM):
        def create(self, run):
            seen.append(list(m.ledger.events(run)))
            super().create(run)

    m = Monitor(Spy())
    m.issue("a", "VALID")
    m.admit("a")
    assert seen == [["ADMIT"]]


def test_failed_create_leaves_no_vm():
    class Boom(FakeVM):
        def create(self, run):
            raise RuntimeError("gagal")

    vm = Boom()
    m = Monitor(vm)
    m.issue("a", "VALID")
    with pytest.raises(RuntimeError):
        m.admit("a")
    assert m.ledger.events("a") == ["ADMIT", "DESTROY"]
    assert vm.list() == set()


def test_ledger_tamper_detected():
    m, _ = make()
    m.issue("a", "VALID")
    m.admit("a")
    assert m.ledger.verify()
    m.ledger._entries[0]["event"] = "START"
    assert not m.ledger.verify()
