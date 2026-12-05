import os
import re
import time

import pytest

from bedrock.broker import Broker
from bedrock.drivers import QemuVM
from bedrock.monitor import Monitor
from bedrock.supervisor import run_supervised

KERNEL = os.environ.get("BEDROCK_KERNEL")
INITRD = os.environ.get("BEDROCK_INITRD")
REQUIRE = os.environ.get("BEDROCK_REQUIRE_VM") == "1"
AVAILABLE = bool(KERNEL and INITRD and os.path.exists("/dev/kvm"))
LOG_LIMIT = 262144

pytestmark = pytest.mark.skipif(
    not AVAILABLE and not REQUIRE, reason="butuh KVM + kernel + initrd")


def wait_for(cond, timeout=20):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if cond():
                return True
        except OSError:
            pass
        time.sleep(0.1)
    return False


def read(path):
    with open(path, errors="replace") as f:
        return f.read()


def test_qemu_process_is_hardened_and_guest_boots(tmp_path):
    vm = QemuVM(KERNEL, INITRD, workdir=str(tmp_path))
    try:
        vm.create("h")
        vm.start("h")
        assert wait_for(lambda: "h" in vm._procs())
        pid = vm._procs()["h"][0]
        assert wait_for(lambda: read(f"/proc/{pid}/comm").startswith("qemu"))
        status = read(f"/proc/{pid}/status")
        limits = read(f"/proc/{pid}/limits")
        assert re.search(r"^NoNewPrivs:\s+1$", status, re.M), status
        assert wait_for(lambda: re.search(r"^Seccomp:\s+2$", read(f"/proc/{pid}/status"), re.M)), status
        fs = re.search(r"^Max file size\s+(\d+)\s+(\d+)", limits, re.M)
        assert fs.groups() == ("1073741824", "1073741824"), limits
        core = re.search(r"^Max core file size\s+(\d+)\s+(\d+)", limits, re.M)
        assert core.groups() == ("0", "0"), limits
        nof = re.search(r"^Max open files\s+(\d+)\s+(\d+)", limits, re.M)
        assert nof.groups() == ("512", "512"), limits
        # bukti hidup: tamu benar-benar boot dan prosesnya masih ada sesudahnya
        assert wait_for(lambda: "BEDROCK_GUEST_DONE" in read(vm.log_path("h")), 60)
        assert "h" in vm._procs()
    finally:
        for r in list(vm.list()):
            vm.destroy(r)


def test_log_flood_stops_the_run(tmp_path):
    vm = QemuVM(KERNEL, INITRD, workdir=str(tmp_path),
                extra_cmdline="bedrock.scn=logflood", log_limit=LOG_LIMIT)
    m = Monitor(vm)
    m.issue("a", "VALID")
    try:
        reason = run_supervised(m, "a", Broker(["ping"]), vm.sock_path("a"), 30)
        size = os.path.getsize(vm.log_path("a"))
        assert reason == "DESTROY"
        assert LOG_LIMIT < size < 64 * 1024 * 1024, size   # melewati batas, tapi dihentikan
        assert vm._procs() == {}
        assert vm.list() == set()
    finally:
        for r in list(vm.list()):
            vm.destroy(r)
