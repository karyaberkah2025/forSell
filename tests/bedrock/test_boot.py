import pytest

from bedrock.drivers import FakeVM
from bedrock.file_ledger import FileLedger
from bedrock.monitor import BadState, Denied, Monitor
from bedrock.replay import ReplayError, replay


def ledger(tmp_path):
    return FileLedger(str(tmp_path / "l.jsonl"))


class FlakyVM(FakeVM):
    def __init__(self):
        super().__init__()
        self.fail = True

    def destroy(self, run):
        if self.fail:
            self.fail = False
            raise RuntimeError("gagal")
        super().destroy(run)


def test_replay_valid_sequences():
    states, boots = replay([
        ("a", "ADMIT"), ("a", "START"), ("a", "DESTROY"),
        ("b", "REJECT"), ("c", "ADMIT"), ("_monitor", "BOOT"),
        ("c", "RECOVER"), ("d", "ADMIT"), ("d", "START"),
    ])
    assert states == {"a": "DESTROYED", "b": "DESTROYED",
                      "c": "DESTROYED", "d": "RUNNING"}
    assert boots == 1


BAD = [
    [("a", "START")],
    [("a", "ADMIT"), ("a", "ADMIT")],
    [("a", "ADMIT"), ("a", "DESTROY"), ("a", "START")],
    [("a", "DESTROY")],
    [("a", "REJECT"), ("a", "ADMIT")],
    [("_monitor", "X")],
    [("_other", "BOOT")],
]


@pytest.mark.parametrize("seq", BAD)
def test_replay_rejects_invalid(seq):
    with pytest.raises(ReplayError):
        replay(seq)


def test_boot_destroys_live_runs_and_orphans(tmp_path):
    vm = FakeVM()
    m = Monitor(vm, ledger(tmp_path))
    m.issue("a", "VALID")
    m.admit("a")
    m.start("a")
    vm.create("ghost")
    m.ledger.close()   # "crash": proses mati tanpa finish
    m2 = Monitor.boot(vm, ledger(tmp_path))
    assert vm.list() == set()
    assert m2.state["a"] == "DESTROYED"
    assert m2.ledger.events("a") == ["ADMIT", "START", "RECOVER"]
    assert m2.ledger.events("_monitor") == ["BOOT"]
    assert m2.epoch == 1
    with pytest.raises(BadState):
        m2.start("a")
    m2.ledger.close()


def test_epoch_increases_across_restarts(tmp_path):
    epochs = []
    for _ in range(3):
        m = Monitor.boot(FakeVM(), ledger(tmp_path))
        epochs.append(m.epoch)
        m.ledger.close()
    assert epochs == [1, 2, 3]


def test_boot_refuses_inconsistent_ledger(tmp_path):
    L = ledger(tmp_path)
    L.append("a", "START")
    L.close()
    L = ledger(tmp_path)
    with pytest.raises(ReplayError):
        Monitor.boot(FakeVM(), L)
    assert L.events("_monitor") == []   # tidak menulis apa pun
    L.close()


def test_crash_during_recovery_is_retried(tmp_path):
    vm = FlakyVM()
    m = Monitor(vm, ledger(tmp_path))
    m.issue("a", "VALID")
    m.admit("a")
    m.start("a")
    m.ledger.close()
    L = ledger(tmp_path)
    with pytest.raises(RuntimeError):
        Monitor.boot(vm, L)
    L.close()
    L2 = ledger(tmp_path)
    m2 = Monitor.boot(vm, L2)
    assert vm.list() == set()
    assert m2.epoch == 2
    assert L2.events("_monitor") == ["BOOT", "BOOT"]
    assert L2.events("a")[-1] == "RECOVER"
    L2.close()


def test_verdict_before_restart_is_not_honored(tmp_path):
    m = Monitor.boot(FakeVM(), ledger(tmp_path))
    m.issue("a", "VALID")
    m.ledger.close()
    m2 = Monitor.boot(FakeVM(), ledger(tmp_path))
    with pytest.raises(Denied):
        m2.admit("a")
    assert m2.ledger.events("a") == ["REJECT"]
    m2.ledger.close()


def test_reserved_run_names_refused(tmp_path):
    m = Monitor.boot(FakeVM(), ledger(tmp_path))
    for name in ["_monitor", "", "_x"]:
        with pytest.raises(ValueError):
            m.issue(name, "VALID")
    m.ledger.close()
