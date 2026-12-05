import os
import time

import pytest

from bedrock.monitor import Monitor

KERNEL = os.environ.get("BEDROCK_KERNEL")
INITRD = os.environ.get("BEDROCK_INITRD")
REQUIRE = os.environ.get("BEDROCK_REQUIRE_VM") == "1"
AVAILABLE = bool(KERNEL and INITRD and os.path.exists("/dev/kvm"))

# Di CI (REQUIRE=1) tes ini TIDAK boleh di-skip: kalau VM tak tersedia, gagal.
pytestmark = pytest.mark.skipif(
    not AVAILABLE and not REQUIRE, reason="butuh KVM + kernel + initrd")

@pytest.fixture
def vm(make_vm):
    return make_vm()

def wait_for(cond, timeout=90):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.2)
    return False

def read_log(vm, run):
    try:
        with open(vm.log_path(run), errors="replace") as f:
            return [l.strip() for l in f.read().splitlines()]
    except FileNotFoundError:
        return []

def test_guest_boots_without_network_and_is_destroyed(vm):
    m = Monitor(vm)
    m.issue("a", "VALID")
    m.admit("a")
    m.start("a")
    assert wait_for(lambda: "BEDROCK_GUEST_DONE" in read_log(vm, "a")), read_log(vm, "a")[-20:]
    assert "NETDEVS: lo" in read_log(vm, "a")   # tamu hanya punya loopback
    m.finish("a")
    assert vm.list() == set()
    assert vm._procs() == {}
    assert m.ledger.events("a") == ["ADMIT", "START", "DESTROY"]

def test_destroy_really_kills_process(vm):
    vm.create("b")
    vm.start("b")
    assert wait_for(lambda: "b" in vm._procs(), 20)
    vm.destroy("b")
    assert "b" not in vm._procs()
    vm.destroy("b")   # idempotent

def test_second_vm_for_same_run_refused(vm):
    vm.create("c")
    with pytest.raises(FileExistsError):
        vm.create("c")

def test_orphan_vm_destroyed_after_monitor_restart(vm, make_vm):
    vm.create("x")
    vm.start("x")
    assert wait_for(lambda: "x" in vm._procs(), 20)
    # Monitor baru dengan driver baru (simulasi proses yang restart)
    m = Monitor(make_vm())
    m.crash()
    m.recover()
    assert vm._procs() == {}
    assert vm.list() == set()
