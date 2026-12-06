import os
import subprocess
import pwd
import re
import time

import pytest

from bedrock.broker import Broker
from bedrock.drivers import SystemdQemuVM
from bedrock.monitor import Monitor
from bedrock.supervisor import run_supervised

KERNEL = os.environ.get("BEDROCK_KERNEL")
INITRD = os.environ.get("BEDROCK_INITRD")
REQUIRE = os.environ.get("BEDROCK_REQUIRE_VM") == "1"
LAUNCHER = "/usr/local/sbin/bedrock-launch"
AVAILABLE = bool(KERNEL and INITRD and os.path.exists("/dev/kvm") and os.path.exists(LAUNCHER))
LOG_LIMIT = 262144

pytestmark = pytest.mark.skipif(
    not AVAILABLE and not REQUIRE, reason="butuh KVM + kernel + initrd + peluncur terpasang")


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


def cleanup(vm):
    for r in list(vm.list()):
        vm.destroy(r)


def test_qemu_runs_as_isolated_hardened_user():
    vm = SystemdQemuVM(KERNEL, INITRD)
    try:
        vm.create("i1")
        vm.start("i1")
        assert wait_for(lambda: "i1" in vm._procs())
        pid = vm._procs()["i1"][0]
        vm_uid = int(read("/var/lib/bedrock/run/i1/uid"))
        assert vm_uid != os.getuid()
        status = read(f"/proc/{pid}/status")
        assert re.search(rf"^Uid:\s+{vm_uid}\s+{vm_uid}\s+{vm_uid}\s+{vm_uid}$", status, re.M), status
        assert re.search(rf"^Gid:\s+{vm_uid}\s+{vm_uid}\s+{vm_uid}\s+{vm_uid}$", status, re.M), status
        assert re.search(r"^NoNewPrivs:\s+1$", status, re.M), status
        assert re.search(r"^CapBnd:\s+0+$", status, re.M), status
        assert wait_for(lambda: re.search(r"^Seccomp:\s+2$", read(f"/proc/{pid}/status"), re.M)), status
        limits = read(f"/proc/{pid}/limits")
        assert re.search(r"^Max file size\s+1073741824\s+1073741824", limits, re.M), limits
        assert re.search(r"^Max core file size\s+0\s+0", limits, re.M), limits
        assert re.search(r"^Max open files\s+512\s+512", limits, re.M), limits
        assert wait_for(lambda: "BEDROCK_GUEST_DONE" in read(vm.log_path("i1")), 60)
        assert "i1" in vm._procs()
    finally:
        cleanup(vm)


def test_destroy_kills_unit_and_is_idempotent():
    vm = SystemdQemuVM(KERNEL, INITRD)
    try:
        vm.create("i2")
        vm.start("i2")
        assert wait_for(lambda: "i2" in vm._procs())
        pid = vm._procs()["i2"][0]
        vm.destroy("i2")
        assert vm._procs() == {}
        assert not os.path.exists(f"/proc/{pid}")
        vm.destroy("i2")
        assert vm.list() == set()
    finally:
        cleanup(vm)


def test_create_twice_is_rejected():
    vm = SystemdQemuVM(KERNEL, INITRD)
    try:
        vm.create("i3")
        with pytest.raises(FileExistsError):
            vm.create("i3")
    finally:
        cleanup(vm)


def test_log_flood_stops_the_isolated_run():
    vm = SystemdQemuVM(KERNEL, INITRD, extra_cmdline="bedrock.scn=logflood", log_limit=LOG_LIMIT)
    m = Monitor(vm)
    m.issue("a", "VALID")
    try:
        reason = run_supervised(m, "a", Broker(["ping"]), vm.sock_path("a"), 30)
        size = os.path.getsize(vm.log_path("a"))
        assert reason == "DESTROY"
        assert LOG_LIMIT < size < 64 * 1024 * 1024, size
        assert vm._procs() == {}
        assert vm.list() == set()
    finally:
        cleanup(vm)


def _cg(run, name):
    return read(f"/sys/fs/cgroup/system.slice/bedrock-run-{run}.service/{name}").strip()


def _start(vm, run):
    vm.create(run)
    vm.start(run)
    assert wait_for(lambda: run in vm._procs())
    return vm._procs()[run][0]


def test_kernel_enforces_limits_on_running_unit():
    vm = SystemdQemuVM(KERNEL, INITRD, mem="128")
    try:
        _start(vm, "i5")
        assert wait_for(lambda: _cg("i5", "memory.max") == str(512 * 1024 * 1024))
        assert _cg("i5", "pids.max") == "32"
        assert _cg("i5", "cpu.max").startswith("100000 ")
    finally:
        cleanup(vm)


def test_qemu_has_private_network_namespace():
    vm = SystemdQemuVM(KERNEL, INITRD)
    try:
        pid = _start(vm, "i6")
        r = subprocess.run(["sudo", "-n", "readlink", f"/proc/{pid}/ns/net", "/proc/1/ns/net"],
                           capture_output=True, text=True)
        mine, host = r.stdout.split()
        assert mine != host, r.stdout
    finally:
        cleanup(vm)


def test_running_qemu_was_started_with_its_own_seccomp_sandbox():
    vm = SystemdQemuVM(KERNEL, INITRD)
    try:
        pid = _start(vm, "i7")
        args = read(f"/proc/{pid}/cmdline").split("\0")
        assert "-sandbox" in args, args
        opts = args[args.index("-sandbox") + 1].split(",")
        assert opts[0] == "on"
        for part in ("obsolete=deny", "elevateprivileges=deny", "spawn=deny", "resourcecontrol=deny"):
            assert part in opts
        assert "-nodefaults" in args and "-no-user-config" in args
    finally:
        cleanup(vm)


def test_launcher_rejects_bad_requests_at_runtime():
    for args in (["prep", "../x"], ["prep", "a b"], ["destroy", "a;b"],
                 ["start", "a", "128", "/tmp/k", "/tmp/i", ""], ["bogus"]):
        r = subprocess.run(["sudo", "-n", LAUNCHER, *args], capture_output=True, text=True)
        assert r.returncode == 2, (args, r.returncode, r.stderr)



def test_vm_user_cannot_touch_launcher_lock():
    vm = SystemdQemuVM(KERNEL, INITRD)
    try:
        vm.create("i8")   # memastikan .lock sudah ada
        code = ("import fcntl; f = open('/var/lib/bedrock/run/.lock', 'rb'); "
                "fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)")
        r = subprocess.run(["sudo", "-n", "setpriv", "--reuid=bedrock-vm", "--regid=bedrock",
                            "--groups=bedrock", "python3", "-c", code],
                           capture_output=True, text=True)
        assert r.returncode != 0, r.stdout
        assert "Permission" in r.stderr, r.stderr
    finally:
        cleanup(vm)


def test_unit_has_wall_clock_limit():
    vm = SystemdQemuVM(KERNEL, INITRD)
    try:
        _start(vm, "i9")
        r = subprocess.run(["systemctl", "show", "bedrock-run-i9.service", "-p", "RuntimeMaxUSec"],
                           capture_output=True, text=True)
        assert r.stdout.strip() == "RuntimeMaxUSec=15min", r.stdout
    finally:
        cleanup(vm)


def test_lock_permissions_are_repaired_on_upgrade():
    vm = SystemdQemuVM(KERNEL, INITRD)
    lock = "/var/lib/bedrock/run/.lock"
    try:
        subprocess.run(["sudo", "-n", "install", "-m", "0666", "-o", "root", "/dev/null", lock], check=True)
        vm.create("i10")   # prep memanggil lock() yang harus memperbaiki file lama
        st = subprocess.run(["stat", "-c", "%a %U", lock], capture_output=True, text=True).stdout.strip()
        assert st == "600 root", st
        code = ("import fcntl; f = open('/var/lib/bedrock/run/.lock', 'rb'); "
                "fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)")
        r = subprocess.run(["sudo", "-n", "setpriv", "--reuid=bedrock-vm", "--regid=bedrock",
                            "--groups=bedrock", "python3", "-c", code],
                           capture_output=True, text=True)
        assert r.returncode != 0 and "Permission" in r.stderr, (r.returncode, r.stderr)
    finally:
        cleanup(vm)



ISOPROBE = r'''
import errno, os, socket
print("runs", ",".join(sorted(os.listdir("/var/lib/bedrock/run"))))
s = socket.socket(socket.AF_UNIX)
s.settimeout(2)
try:
    s.connect("/var/lib/bedrock/run/c2/sock/b.sock")
    print("connect OK")
except OSError as e:
    print("connect", errno.errorcode.get(e.errno, e.errno))
print("procs", len([x for x in os.listdir("/proc") if x.isdigit()]))
print("shm", ",".join(sorted(os.listdir("/dev/shm"))) or "-")
print("sysv", len(open("/proc/sysvipc/shm").read().splitlines()) - 1)
'''


def _launcher_module():
    import importlib.machinery
    import importlib.util
    path = os.path.join(os.path.dirname(__file__), "..", "..", "deploy", "bedrock-launch")
    loader = importlib.machinery.SourceFileLoader("bedrock_launch_rt", path)
    spec = importlib.util.spec_from_loader("bedrock_launch_rt", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_concurrent_runs_cannot_see_each_other():
    L = _launcher_module()
    vm = SystemdQemuVM(KERNEL, INITRD)
    shm_secret = "/dev/shm/bedrock_iso_secret"
    seg = None
    try:
        vm.create("c1")
        _start(vm, "c2")   # korban: QEMU nyata dengan soket hidup
        assert wait_for(lambda: os.path.exists(vm.sock_path("c2")))
        subprocess.run(["sudo", "-n", "sh", "-c", f"echo x > {shm_secret}"], check=True)
        out = subprocess.run(["ipcmk", "-M", "4096"], capture_output=True, text=True, check=True).stdout
        seg = out.split()[-1]
        args = L.unit_args("c1", "128", L.IMG + "/vmlinuz", L.IMG + "/initramfs.gz", "", uid=_run_uid("c1"))
        head = args[:args.index("--")]
        head = [a for a in head if not a.startswith("--unit=")] + ["--unit=bedrock-iso-probe", "--pipe", "--wait"]
        r = subprocess.run(["sudo", "-n", *head, "--", "/usr/bin/python3", "-c", ISOPROBE],
                           capture_output=True, text=True)
        res = {}
        for line in r.stdout.splitlines():
            k, _, v = line.partition(" ")
            if k in ("runs", "connect", "procs", "shm", "sysv"):
                res[k] = v
        assert res.get("runs") == "c1", (res, r.stderr)
        assert res.get("connect") == "ENOENT", res
        assert res.get("procs") == "1", res
        assert res.get("shm") == "-", res
        assert res.get("sysv") == "0", res
    finally:
        subprocess.run(["sudo", "-n", "rm", "-f", shm_secret])
        if seg:
            subprocess.run(["ipcrm", "-m", seg])
        cleanup(vm)


NETPROBE = r'''
import socket
for name, fam in (("AF_INET", socket.AF_INET), ("AF_INET6", socket.AF_INET6),
                  ("AF_NETLINK", socket.AF_NETLINK)):
    try:
        socket.socket(fam, socket.SOCK_DGRAM).close()
        print(name, "ALLOWED")
    except OSError:
        print(name, "DENIED")
try:
    socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).close()
    print("AF_UNIX", "ALLOWED")
except OSError:
    print("AF_UNIX", "DENIED")
names = [l.split(":")[0].strip() for l in open("/proc/net/dev").read().splitlines()[2:]]
print("ifaces", ",".join(names))
'''


def test_qemu_unit_cannot_create_network_sockets():
    L = _launcher_module()
    vm = SystemdQemuVM(KERNEL, INITRD)
    try:
        vm.create("n1")
        args = L.unit_args("n1", "128", L.IMG + "/vmlinuz", L.IMG + "/initramfs.gz", "", uid=_run_uid("n1"))
        head = args[:args.index("--")]
        head = [a for a in head if not a.startswith("--unit=")] + ["--unit=bedrock-net-probe", "--pipe", "--wait"]
        r = subprocess.run(["sudo", "-n", *head, "--", "/usr/bin/python3", "-c", NETPROBE],
                           capture_output=True, text=True)
        res = dict(line.split(" ", 1) for line in r.stdout.splitlines()
                   if line.startswith(("AF_", "ifaces")))
        assert res.get("AF_INET") == "DENIED", (res, r.stderr)
        assert res.get("AF_INET6") == "DENIED", res
        assert res.get("AF_NETLINK") == "DENIED", res
        assert res.get("AF_UNIX") == "ALLOWED", res
        assert res.get("ifaces") == "lo", res
    finally:
        cleanup(vm)


def test_running_qemu_netns_has_only_loopback():
    vm = SystemdQemuVM(KERNEL, INITRD)
    try:
        pid = _start(vm, "n2")
        r = subprocess.run(["sudo", "-n", "nsenter", f"--net=/proc/{pid}/ns/net", "cat", "/proc/net/dev"],
                           capture_output=True, text=True)
        names = [l.split(":")[0].strip() for l in r.stdout.splitlines()[2:]]
        assert names == ["lo"], (names, r.stderr)
    finally:
        cleanup(vm)

UIDATTACK = r'''
import errno, os, socket, sys
run, pid = sys.argv[1], int(sys.argv[2])
B = "/var/lib/bedrock/run/" + run
def t(name, fn):
    try:
        fn()
        print(name, "ALLOWED")
    except OSError as e:
        print(name, "DENIED" if e.errno in (errno.EACCES, errno.EPERM) else "ERR%d" % e.errno)
def conn():
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(2)
    try:
        s.connect(B + "/sock/b.sock")
    finally:
        s.close()
t("list_run_dir", lambda: os.listdir(B))
t("read_uid", lambda: open(B + "/uid", "rb").read(1))
t("read_log", lambda: open(B + "/serial.log", "rb").read(1))
t("list_sock_dir", lambda: os.listdir(B + "/sock"))
t("connect_sock", conn)
t("kill", lambda: os.kill(pid, 0))
t("read_environ", lambda: open("/proc/%d/environ" % pid, "rb").read(1))
'''

UIDKEYS = ("list_run_dir", "read_uid", "read_log", "list_sock_dir", "connect_sock", "kill", "read_environ")


def _run_uid(run):
    with open(f"/var/lib/bedrock/run/{run}/uid") as f:
        return int(f.read().strip())


def _uid_probe(uid, binds, target, pid):
    props = [f"User={uid}", f"Group={uid}", "NoNewPrivileges=yes", "CapabilityBoundingSet=",
             "PrivateTmp=yes", "TemporaryFileSystem=/var/lib/bedrock/run:ro",
             "BindPaths=" + " ".join(f"/var/lib/bedrock/run/{b}" for b in binds)]
    cmd = ["sudo", "-n", "systemd-run", "--pipe", "--wait", "--collect", "--quiet",
           f"--unit=bedrock-uid-probe-{uid}-{target}"]
    for p in props:
        cmd += ["-p", p]
    cmd += ["/usr/bin/python3", "-c", UIDATTACK, target, str(pid)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    res = {}
    for line in r.stdout.splitlines():
        name, _, verdict = line.partition(" ")
        if name in UIDKEYS:
            res[name] = verdict
    return res


def test_each_run_gets_its_own_uid_and_uid_alone_blocks_cross_access():
    vm = SystemdQemuVM(KERNEL, INITRD)
    try:
        pa = _start(vm, "u1")
        pb = _start(vm, "u2")
        ua, ub = _run_uid("u1"), _run_uid("u2")
        assert ua != ub and 61000 <= ua < 61128 and 61000 <= ub < 61128, (ua, ub)
        assert os.getuid() not in (ua, ub)
        for pid, uid in ((pa, ua), (pb, ub)):
            st = read(f"/proc/{pid}/status")
            assert re.search(rf"^Uid:\s+{uid}\s+{uid}\s+{uid}\s+{uid}$", st, re.M), st
            assert re.search(rf"^Gid:\s+{uid}\s+{uid}\s+{uid}\s+{uid}$", st, re.M), st
        own = _uid_probe(ub, ["u2"], "u2", pb)   # kontrol positif: pemilik sendiri
        assert own.get("read_log") == "ALLOWED", own
        assert own.get("list_sock_dir") == "ALLOWED", own
        assert own.get("connect_sock") == "ALLOWED", own
        cross = _uid_probe(ua, ["u1", "u2"], "u2", pb)   # uid run A menyerang run B (namespace sengaja dilonggarkan)
        assert len(cross) == len(UIDKEYS), cross
        assert {k: v for k, v in cross.items() if v != "DENIED"} == {}, cross
    finally:
        cleanup(vm)

def test_serve_refuses_socket_not_owned_by_the_run_uid():
    from bedrock.broker import Broker
    from bedrock.channel import serve
    vm = SystemdQemuVM(KERNEL, INITRD, extra_cmdline="bedrock.scn=silent")
    try:
        _start(vm, "p1")
        assert wait_for(lambda: os.path.exists(vm.sock_path("p1")))
        uid = vm.run_uid("p1")
        t0 = time.monotonic()
        assert serve(vm.sock_path("p1"), Broker(["ping"]), 10, None, uid + 1) == "DESTROY"
        assert time.monotonic() - t0 < 5
        assert serve(vm.sock_path("p1"), Broker(["ping"]), 4, None, uid) == "TIMEOUT"
    finally:
        cleanup(vm)
