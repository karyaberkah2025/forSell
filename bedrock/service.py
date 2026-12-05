import hashlib
import hmac
import os
import pwd
import stat

from .anchor import FileAnchor
from .cert import Verifier
from .file_ledger import FileLedger
from .monitor import Monitor


VM_UID_MIN, VM_UID_MAX = 61000, 61128


class Insecure(Exception):
    """Konfigurasi Monitor tidak aman: tolak start (fail closed)."""


def _private(path, want_dir, what):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise Insecure(f"{what}: tidak ada") from None
    if stat.S_ISLNK(st.st_mode):
        raise Insecure(f"{what}: symlink ditolak")
    if want_dir and not stat.S_ISDIR(st.st_mode):
        raise Insecure(f"{what}: bukan direktori")
    if not want_dir and not stat.S_ISREG(st.st_mode):
        raise Insecure(f"{what}: bukan file biasa")
    if st.st_uid != os.geteuid():
        raise Insecure(f"{what}: bukan milik uid Monitor")
    if st.st_mode & 0o077:
        raise Insecure(f"{what}: izin terlalu longgar ({oct(st.st_mode & 0o777)})")


def subkey(master, label):
    return hmac.new(master, b"bedrock-subkey-v1\x00" + label, hashlib.sha256).digest()


def load_master_key(path):
    _private(path, False, "kunci")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        key = os.read(fd, 4096)
    finally:
        os.close(fd)
    if len(key) < 32:
        raise Insecure("kunci: kurang dari 32 byte")
    return key


def _check_identity(vm_user):
    euid = os.geteuid()
    if euid == 0:
        raise Insecure("Monitor tidak boleh berjalan sebagai root")
    if VM_UID_MIN <= euid < VM_UID_MAX:
        raise Insecure("Monitor tidak boleh berjalan sebagai uid VM (rentang uid per-run)")
    try:
        vm_uid = pwd.getpwnam(vm_user).pw_uid
    except KeyError:
        return
    if vm_uid == euid:
        raise Insecure("Monitor tidak boleh berjalan sebagai uid VM")


def build_monitor(state_dir, key_path, driver, policy_digest, vm_user="bedrock-vm"):
    """Satu-satunya jalur produksi merakit Monitor. Mengembalikan (monitor, verifier)."""
    _check_identity(vm_user)
    _private(state_dir, True, "state")
    master = load_master_key(key_path)
    anchor = FileAnchor(os.path.join(state_dir, "anchor.json"), subkey(master, b"anchor"))
    ledger = FileLedger(os.path.join(state_dir, "ledger.jsonl"), anchor=anchor)
    verifier = Verifier(subkey(master, b"cert"))
    try:
        monitor = Monitor.boot(driver, ledger, verifier=verifier, policy_digest=policy_digest)
    except BaseException:
        ledger.close()
        raise
    return monitor, verifier
