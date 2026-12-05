import os
import secrets
import subprocess
import threading
import time

import pytest

from bedrock.broker import Broker
from bedrock.channel import serve
from bedrock.drivers import SystemdQemuVM
from bedrock.monitor import Monitor
from bedrock.service import build_monitor, subkey

KERNEL = os.environ.get("BEDROCK_KERNEL")
INITRD = os.environ.get("BEDROCK_INITRD")
REQUIRE = os.environ.get("BEDROCK_REQUIRE_VM") == "1"
LAUNCHER = "/usr/local/sbin/bedrock-launch"
AVAILABLE = bool(KERNEL and INITRD and os.path.exists("/dev/kvm") and os.path.exists(LAUNCHER))
pytestmark = pytest.mark.skipif(
    not AVAILABLE and not REQUIRE, reason="butuh KVM + kernel + initrd + peluncur terpasang")

EXPECTED_INITRD = {".", "bin", "bin/busybox", "dev", "dev/console", "dev/null",
                   "dev/urandom", "dev/ttyS1", "proc", "sys", "init"}

SCAN = r'''
import sys
pid = int(sys.argv[1])
needles = [bytes.fromhex(h) for h in sys.argv[2:]]
keep = max(len(n) for n in needles) - 1
scanned = found = 0
with open("/proc/%d/maps" % pid) as maps, open("/proc/%d/mem" % pid, "rb", 0) as mem:
    for line in maps:
        parts = line.split()
        if not parts[1].startswith("r"):
            continue
        path = parts[5] if len(parts) > 5 else ""
        if path.startswith("/dev/") or path in ("[vvar]", "[vvar_vclock]", "[vdso]", "[vsyscall]"):
            continue
        lo, hi = (int(x, 16) for x in parts[0].split("-"))
        pos, carry = lo, b""
        while pos < hi:
            n = min(hi - pos, 1 << 22)
            try:
                mem.seek(pos)
                chunk = mem.read(n)
            except (OSError, ValueError, OverflowError):
                break
            if not chunk:
                break
            scanned += len(chunk)
            data = carry + chunk
            for nd in needles:
                if nd in data:
                    found += 1
            carry = data[-keep:] if keep > 0 else b""
            pos += n
print("scanned", scanned)
print("found", found)
'''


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


def load_initrd(path):
    raw = subprocess.run(["gzip", "-dc", path], capture_output=True, check=True).stdout
    r = subprocess.run(["cpio", "-t", "--quiet"], input=raw, capture_output=True, check=True)
    names = {n[2:] if n.startswith("./") else n for n in r.stdout.decode().split("\n") if n}
    return raw, names


def scan(pid, needles):
    r = subprocess.run(["sudo", "-n", "/usr/bin/python3", "-c", SCAN, str(pid), *[n.hex() for n in needles]],
                       capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stderr
    res = dict(line.split() for line in r.stdout.splitlines() if line.split()[0] in ("scanned", "found"))
    return int(res["scanned"]), int(res["found"])


def test_initrd_contains_exactly_the_expected_files():
    _, names = load_initrd(INITRD)
    assert names == EXPECTED_INITRD, (names - EXPECTED_INITRD, EXPECTED_INITRD - names)


MARKERS = [b"BEGIN PRIVATE KEY", b"BEGIN RSA PRIVATE KEY", b"BEGIN OPENSSH PRIVATE KEY",
           b"BEDROCK_KEY", b"BEDROCK_CANARY", b"/var/lib/bedrock", b"ledger.jsonl", b"anchor.json"]


def test_initrd_has_no_secret_markers():
    raw, _ = load_initrd(INITRD)
    for mk in MARKERS:
        assert mk not in raw, mk


def test_initrd_marker_scan_detects_planted_secret(tmp_path):
    p = tmp_path / "p"
    p.mkdir()
    (p / "f").write_bytes(b"BEGIN PRIVATE KEY BEDROCK_KEY")
    gz = tmp_path / "p.gz"
    subprocess.run(f"cd {p} && find . | cpio -o -H newc --quiet | gzip > {gz}", shell=True, check=True)
    raw, names = load_initrd(str(gz))
    assert "f" in names
    assert b"BEGIN PRIVATE KEY" in raw and b"BEDROCK_KEY" in raw


def test_guest_memory_has_no_monitor_secrets(tmp_path, monkeypatch):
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
    m, v = build_monitor(str(state), str(keyf), vm, "d")
    out = []
    try:
        m.admit_certified("m1", v.issue("m1", ["ping"], "d", m.epoch))
        m.start("m1")
        t = threading.Thread(target=lambda: out.append(serve(vm.sock_path("m1"), Broker(["ping"]), timeout=80)))
        t.start()
        assert wait_for(lambda: b"BROKER_DONE" in rb(vm.log_path("m1")), 90)
        pid = vm._procs()["m1"][0]
        scanned, found = scan(pid, needles)
        m.finish("m1")
        t.join(10)
        assert scanned > 100 * 1024 * 1024, scanned
        assert found == 0, found
    finally:
        for r in list(vm.list()):
            vm.destroy(r)
        m.ledger.close()


def test_memory_scanner_sees_data_that_reaches_guest():
    ctl = secrets.token_hex(16)
    vm = SystemdQemuVM(KERNEL, INITRD)
    m = Monitor(vm)
    out = []
    try:
        m.issue("m2", "VALID")
        m.admit("m2")
        m.start("m2")
        broker = Broker(["ping"], handlers={"ping": lambda a: ctl})
        t = threading.Thread(target=lambda: out.append(serve(vm.sock_path("m2"), broker, timeout=80)))
        t.start()
        assert wait_for(lambda: b"BROKER_DONE" in rb(vm.log_path("m2")), 90)
        assert ctl.encode() in rb(vm.log_path("m2")), "kanal harus benar-benar mengirim data ke tamu"
        pid = vm._procs()["m2"][0]
        scanned, found = scan(pid, [ctl.encode()])
        m.finish("m2")
        t.join(10)
        assert scanned > 100 * 1024 * 1024, scanned
        assert found >= 1, "pemindai harus menemukan data yang sah sampai ke memori tamu"
    finally:
        for r in list(vm.list()):
            vm.destroy(r)
