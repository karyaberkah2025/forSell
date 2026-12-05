import os
import shutil
import subprocess
import tempfile

import pytest

from bedrock.anchor import FileAnchor
from bedrock.file_ledger import FileLedger

LAUNCHER = "/usr/local/sbin/bedrock-launch"
REQUIRE = os.environ.get("BEDROCK_REQUIRE_VM") == "1"
pytestmark = pytest.mark.skipif(
    not os.path.exists(LAUNCHER) and not REQUIRE,
    reason="butuh peluncur terpasang (uid bedrock-vm)")

PROBE = r'''
import ctypes, errno, os, sys
state, pid, use_ptrace = sys.argv[1], int(sys.argv[2]), sys.argv[3] == "1"
def attempt(name, fn):
    try:
        fn()
        print("ALLOWED", name)
    except OSError as e:
        print("DENIED" if e.errno in (errno.EACCES, errno.EPERM) else "ERROR%d" % e.errno, name)
def rd(p):
    with open(p, "rb") as f:
        f.read(1)
def ap(p):
    with open(p, "ab") as f:
        f.write(b"")
def touch(p):
    with open(p, "wb"):
        pass
def op(p):
    with open(p, "rb"):
        pass
attempt("read_ledger", lambda: rd(os.path.join(state, "ledger.jsonl")))
attempt("append_ledger", lambda: ap(os.path.join(state, "ledger.jsonl")))
attempt("read_anchor", lambda: rd(os.path.join(state, "anchor.json")))
attempt("read_key", lambda: rd(os.path.join(state, "key")))
attempt("create_in_state", lambda: touch(os.path.join(state, "evil%d" % os.getpid())))
attempt("read_environ", lambda: rd("/proc/%d/environ" % pid))
attempt("open_mem", lambda: op("/proc/%d/mem" % pid))
attempt("list_fd", lambda: os.listdir("/proc/%d/fd" % pid))
attempt("kill", lambda: os.kill(pid, 0))
if use_ptrace:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.ptrace.argtypes = [ctypes.c_long] * 4
    libc.ptrace.restype = ctypes.c_long
    r = libc.ptrace(16, pid, 0, 0)
    e = ctypes.get_errno()
    print("DENIED" if r == -1 and e in (errno.EACCES, errno.EPERM) else "ALLOWED", "ptrace_attach")
'''

# Catatan: open_mem dan ptrace_attach juga ditolak Yama (ptrace_scope=1) untuk uid yang sama,
# jadi keduanya tidak masuk kontrol positif; yang membuktikan pemisahan uid adalah delapan lainnya.
CONTROL_KEYS = {"read_ledger", "append_ledger", "read_anchor", "read_key",
                "create_in_state", "read_environ", "list_fd", "kill"}


def run_probe(state, pid, as_vm):
    cmd = ["/usr/bin/python3", "-c", PROBE, state, str(pid), "1" if as_vm else "0"]
    if as_vm:
        cmd = ["sudo", "-n", "setpriv", "--reuid=bedrock-vm", "--regid=bedrock",
               "--groups=bedrock,kvm"] + cmd
    r = subprocess.run(cmd, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return dict(line.split()[::-1] for line in r.stdout.splitlines())


@pytest.fixture(params=[0o700, 0o755], ids=["dir700", "dir755"])
def env(request):
    state = tempfile.mkdtemp(dir="/var/tmp")
    os.chmod(state, request.param)
    key = os.urandom(32)
    fd = os.open(os.path.join(state, "key"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, key)
    os.close(fd)
    anchor = FileAnchor(os.path.join(state, "anchor.json"), key)
    ledger = FileLedger(os.path.join(state, "ledger.jsonl"), anchor=anchor)
    ledger.append("r1", "ADMIT")
    ledger.close()
    holder = subprocess.Popen(["/usr/bin/python3", "-c", "import time; time.sleep(120)"],
                              env={"PATH": "/usr/bin:/bin", "BEDROCK_KEY": key.hex()})
    yield state, holder.pid
    holder.kill()
    holder.wait()
    shutil.rmtree(state, ignore_errors=True)


def test_probe_has_positive_control(env):
    state, pid = env
    res = run_probe(state, pid, as_vm=False)
    assert {k: v for k, v in res.items() if k in CONTROL_KEYS} == {k: "ALLOWED" for k in CONTROL_KEYS}, res


def test_vm_user_cannot_reach_monitor_state_or_process(env):
    state, pid = env
    res = run_probe(state, pid, as_vm=True)
    assert len(res) >= 10, res
    assert {k: v for k, v in res.items() if v != "DENIED"} == {}, res


def test_vm_user_has_no_extra_groups():
    r = subprocess.run(["id", "-nG", "bedrock-vm"], capture_output=True, text=True)
    assert r.stdout.split() == ["bedrock"], r.stdout
