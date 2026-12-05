import os

from bedrock.drivers import QemuVM


class FakeProc:
    def __init__(self):
        self.killed = False

    def kill(self):
        self.killed = True

    def wait(self, timeout=None):
        return 0


def test_destroy_kills_owned_process_even_if_proc_scan_misses_it(tmp_path):
    vm = QemuVM("/k", "/i", workdir=str(tmp_path))
    p = FakeProc()
    vm._popen["x"] = p
    vm._procs = lambda: {}   # jendela exec: cmdline tak terbaca
    vm.destroy("x")
    assert p.killed


def test_destroy_keeps_scanning_until_quiet(tmp_path, monkeypatch):
    vm = QemuVM("/k", "/i", workdir=str(tmp_path))
    seq = iter([{}, {"x": [4242]}, {}, {}, {}, {}, {}])
    vm._procs = lambda: next(seq)
    killed = []
    monkeypatch.setattr(os, "kill", lambda pid, sig: killed.append(pid))
    vm.destroy("x")
    assert killed == [4242]
