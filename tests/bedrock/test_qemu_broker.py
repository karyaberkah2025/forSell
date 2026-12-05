import os
import threading
import time

import pytest

from bedrock.broker import Broker
from bedrock.channel import serve
from bedrock.monitor import Monitor

KERNEL = os.environ.get("BEDROCK_KERNEL")
INITRD = os.environ.get("BEDROCK_INITRD")
REQUIRE = os.environ.get("BEDROCK_REQUIRE_VM") == "1"
AVAILABLE = bool(KERNEL and INITRD and os.path.exists("/dev/kvm"))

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

def test_guest_requests_are_mediated_by_broker(vm):
    m = Monitor(vm)
    broker = Broker(["ping"])
    out = []
    m.issue("a", "VALID")
    m.admit("a")
    m.start("a")
    t = threading.Thread(
        target=lambda: out.append(serve(vm.sock_path("a"), broker, timeout=80)))
    t.start()
    ok = wait_for(lambda: "BROKER_DONE" in read_log(vm, "a"))
    log = read_log(vm, "a")
    m.finish("a")
    t.join(10)
    assert ok, log[-25:]
    assert any(l.startswith("BROKER1:") and '"result":"pong"' in l for l in log), log[-25:]
    assert any(l.startswith("BROKER2:") and '"error":"DENIED"' in l for l in log), log[-25:]
    assert broker.violations == 1
    assert out == ["EOF"]
    assert vm.list() == set()
