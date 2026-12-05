import pytest

from bedrock.drivers import SystemdQemuVM


class Done:
    def __init__(self, rc=0, err=""):
        self.returncode, self.stderr, self.stdout = rc, err, ""


def make(tmp_path):
    return SystemdQemuVM("/k", "/i", base=str(tmp_path))


def test_create_existing_run_is_rejected(tmp_path, monkeypatch):
    vm = make(tmp_path)
    monkeypatch.setattr(vm, "_run", lambda *a: Done(3))
    with pytest.raises(FileExistsError):
        vm.create("a")


def test_invalid_run_name_never_reaches_launcher(tmp_path, monkeypatch):
    vm = make(tmp_path)
    calls = []
    monkeypatch.setattr(vm, "_run", lambda *a: calls.append(a) or Done(0))
    for bad in ("../x", "a b", "", "_x", "a;b"):
        for op in (vm.create, vm.start, vm.destroy):
            with pytest.raises(ValueError):
                op(bad)
    assert calls == []


def test_paths_live_under_run_dir(tmp_path):
    vm = make(tmp_path)
    assert vm.log_path("a") == f"{tmp_path}/a/serial.log"
    assert vm.sock_path("a") == f"{tmp_path}/a/control/b.sock"


def test_failed_destroy_raises(tmp_path, monkeypatch):
    vm = make(tmp_path)
    monkeypatch.setattr(vm, "_run", lambda *a: Done(5, "unit masih aktif"))
    with pytest.raises(RuntimeError):
        vm.destroy("a")
