import json
import os
import secrets
import subprocess
import threading
import time

import pytest

from bedrock.broker import Broker
from bedrock.channel import serve
from bedrock.drivers import SystemdQemuVM
from bedrock.service import build_monitor, subkey

KERNEL = os.environ.get("BEDROCK_KERNEL")
INITRD = os.environ.get("BEDROCK_INITRD")
REQUIRE = os.environ.get("BEDROCK_REQUIRE_VM") == "1"
LAUNCHER = "/usr/local/sbin/bedrock-launch"
AVAILABLE = bool(KERNEL and INITRD and os.path.exists("/dev/kvm") and os.path.exists(LAUNCHER))
pytestmark = pytest.mark.skipif(
    not AVAILABLE and not REQUIRE, reason="butuh KVM + kernel + initrd + peluncur terpasang")


def wait_for(cond, timeout=60):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if cond():
                return True
        except OSError:
            pass
        time.sleep(0.2)
    return False


def rb(path):
    with open(path, "rb") as f:
        return f.read()


class RecordingBroker(Broker):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.replies = []

    def handle(self, raw):
        r = super().handle(raw)
        self.replies.append(json.dumps(r))
        return r


def test_monitor_secrets_never_reach_guest_surfaces(tmp_path, monkeypatch):
    canary = secrets.token_hex(16)
    monkeypatch.setenv("BEDROCK_CANARY", canary)
    key = bytes.fromhex(canary) * 2
    state = tmp_path / "state"
    state.mkdir()
    os.chmod(state, 0o700)
    keyf = tmp_path / "key"
    keyf.write_bytes(key)
    os.chmod(keyf, 0o600)
    needles = [canary.encode(), bytes.fromhex(canary), key]
    for label in (b"anchor", b"cert"):
        sk = subkey(key, label)
        needles += [sk, sk.hex().encode()]

    vm = SystemdQemuVM(KERNEL, INITRD)
    vm2 = SystemdQemuVM(KERNEL, INITRD, extra_cmdline=f"bedrock.canary={canary}")
    m, v = build_monitor(str(state), str(keyf), vm, "d")
    broker = RecordingBroker(["ping"])
    out = []
    try:
        m.admit_certified("s1", v.issue("s1", ["ping"], "d", m.epoch))
        m.start("s1")
        t = threading.Thread(target=lambda: out.append(serve(vm.sock_path("s1"), broker, timeout=80)))
        t.start()
        assert wait_for(lambda: b"BROKER_DONE" in rb(vm.log_path("s1")), 90)
        pid = vm._procs()["s1"][0]
        cmdline = rb(f"/proc/{pid}/cmdline")
        environ = subprocess.run(["sudo", "-n", "cat", f"/proc/{pid}/environ"],
                                 capture_output=True).stdout
        log = rb(vm.log_path("s1"))
        m.finish("s1")
        t.join(10)
        replies = "\n".join(broker.replies).encode()
        assert b"BROKER1:" in log and replies, "sesi Broker harus benar-benar terjadi"
        for name, blob in (("serial", log), ("cmdline", cmdline), ("environ", environ), ("replies", replies)):
            for n in needles:
                assert n not in blob, (name, n[:4])

        # kontrol positif: kalau rahasia SENGAJA dibocorkan, pemindai harus menemukannya
        vm2.create("s2")
        vm2.start("s2")
        assert wait_for(lambda: "s2" in vm2._procs(), 20)
        pid2 = vm2._procs()["s2"][0]
        assert canary.encode() in rb(f"/proc/{pid2}/cmdline")
        assert wait_for(lambda: canary.encode() in rb(vm2.log_path("s2")), 60)
    finally:
        for d in (vm, vm2):
            for r in list(d.list()):
                d.destroy(r)
        m.ledger.close()
