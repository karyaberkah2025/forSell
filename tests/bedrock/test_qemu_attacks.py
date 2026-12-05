import os

import pytest

from bedrock.broker import Broker
from bedrock.monitor import Monitor
from bedrock.supervisor import run_supervised

KERNEL = os.environ.get("BEDROCK_KERNEL")
INITRD = os.environ.get("BEDROCK_INITRD")
REQUIRE = os.environ.get("BEDROCK_REQUIRE_VM") == "1"
AVAILABLE = bool(KERNEL and INITRD and os.path.exists("/dev/kvm"))

pytestmark = pytest.mark.skipif(
    not AVAILABLE and not REQUIRE, reason="butuh KVM + kernel + initrd")

def scenario(make_vm, scn, timeout):
    vm = make_vm(extra_cmdline=f"bedrock.scn={scn}")
    m = Monitor(vm)
    m.issue("a", "VALID")
    reason = run_supervised(m, "a", Broker(["ping"]), vm.sock_path("a"), timeout)
    assert vm._procs() == {}
    assert vm.list() == set()
    assert m.ledger.events("a") == ["ADMIT", "START", "DESTROY"]
    return reason

@pytest.mark.parametrize("scn", ["flood", "oversize", "garbage"])
def test_hostile_guest_is_destroyed(make_vm, scn):
    assert scenario(make_vm, scn, timeout=40) == "DESTROY"

def test_silent_guest_hits_wall_clock_limit(make_vm):
    assert scenario(make_vm, "silent", timeout=12) == "TIMEOUT"
