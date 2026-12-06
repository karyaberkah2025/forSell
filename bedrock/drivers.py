import os
import re
import signal
import subprocess
import time


class FakeVM:
    """VM palsu untuk tes. destroy() harus idempotent."""

    def __init__(self):
        self.vms = {}

    def create(self, run):
        assert run not in self.vms, "VM sudah ada untuk run ini (melanggar I4)"
        self.vms[run] = "created"

    def start(self, run):
        self.vms[run] = "running"

    def destroy(self, run):
        self.vms.pop(run, None)

    def list(self):
        return set(self.vms)


class QemuVM:
    """[HANYA DEV/TES: tanpa isolasi uid; payload tak tepercaya wajib lewat SystemdQemuVM] Satu run = satu proses QEMU/KVM, tanpa jaringan, dibuang setelah selesai.
    Identitas VM = argumen proses '-name bedrock-<run>' (bukan PID tersimpan).
    Proses dikunci: no_new_privs, batas ukuran file, tanpa core dump."""

    def __init__(self, kernel, initrd, workdir="/tmp/bedrock", mem="128",
                 extra_cmdline="", log_limit=1048576, file_limit=1073741824):
        self.kernel, self.initrd, self.mem = kernel, initrd, mem
        self.extra_cmdline = extra_cmdline
        self.file_limit = file_limit
        self.log_limit = log_limit
        self.workdir = workdir
        os.makedirs(workdir, exist_ok=True)
        self._popen = {}

    def log_path(self, run):
        return os.path.join(self.workdir, f"{run}.log")

    def log_exceeded(self, run):
        try:
            return os.path.getsize(self.log_path(run)) > self.log_limit
        except FileNotFoundError:
            return False

    def sock_path(self, run):
        return os.path.join(self.workdir, f"{run}.brk.sock")

    def _marker(self, run):
        return os.path.join(self.workdir, f"{run}.created")

    def _procs(self):
        out = {}
        for d in os.listdir("/proc"):
            if not d.isdigit():
                continue
            try:
                with open(f"/proc/{d}/cmdline", "rb") as f:
                    args = f.read().split(b"\0")
            except OSError:
                continue
            if b"-name" in args:
                i = args.index(b"-name")
                if i + 1 < len(args) and args[i + 1].startswith(b"bedrock-"):
                    out.setdefault(args[i + 1][8:].decode(), []).append(int(d))
        return out

    def create(self, run):
        open(self._marker(run), "x").close()   # I4: gagal jika sudah ada

    def _command(self, run):
        return [
            "prlimit", f"--fsize={self.file_limit}", "--core=0", "--nofile=512", "--",
            "setpriv", "--no-new-privs", "--",
            "qemu-system-x86_64", "-name", f"bedrock-{run}",
            "-enable-kvm", "-cpu", "host", "-m", self.mem,
            "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
            "-nodefaults", "-no-user-config",
            "-display", "none", "-monitor", "none",
            "-serial", f"file:{self.log_path(run)}",
            "-chardev", f"socket,id=brk,path={self.sock_path(run)},server=on,wait=off",
            "-serial", "chardev:brk",
            "-nic", "none", "-no-reboot",
            "-kernel", self.kernel, "-initrd", self.initrd,
            "-append", ("console=ttyS0 panic=-1 " + self.extra_cmdline).strip(),
        ]

    def start(self, run):
        self._popen[run] = subprocess.Popen(
            self._command(run), stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def destroy(self, run):   # idempotent
        p = self._popen.pop(run, None)
        if p is not None:
            p.kill()   # kita pemilik proses ini: PID dari Popen pasti benar,
            try:       # tidak bergantung pada /proc yang kosong sesaat saat exec
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
        # sapu proses yatim (mis. milik instance lain); butuh 3 pemindaian bersih berturut-turut
        deadline = time.monotonic() + 10
        quiet = 0
        while quiet < 3:
            pids = self._procs().get(run, [])
            if pids:
                quiet = 0
                if time.monotonic() > deadline:
                    raise RuntimeError(f"VM {run} tidak mati")
                for pid in pids:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            else:
                quiet += 1
            time.sleep(0.05)
        for path in (self._marker(run), self.sock_path(run)):
            try:
                os.remove(path)
            except FileNotFoundError:
                pass

    def list(self):
        marked = {f[:-8] for f in os.listdir(self.workdir) if f.endswith(".created")}
        return marked | set(self._procs())


_RUN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}")


class SystemdQemuVM:
    """Satu run = satu unit systemd transien dengan uid terpisah (Fase 4c).
    Monitor tidak pernah menjalankan atau membunuh QEMU langsung: semuanya lewat
    peluncur berhak yang tetap. Identitas VM = nama unit bedrock-run-<run>."""

    PREFIX = "bedrock-run-"

    def __init__(self, kernel, initrd, mem="128", extra_cmdline="", log_limit=1048576,
                 base="/var/lib/bedrock/run", launcher="/usr/local/sbin/bedrock-launch"):
        self.kernel, self.initrd, self.mem = kernel, initrd, str(mem)
        self.extra_cmdline, self.log_limit = extra_cmdline, log_limit
        self.base, self.launcher = base, launcher

    @staticmethod
    def _check(run):
        if not isinstance(run, str) or not _RUN_RE.fullmatch(run):
            raise ValueError(f"nama run tidak valid untuk driver: {run!r}")

    def _run(self, *args):
        return subprocess.run(["sudo", "-n", self.launcher, *args],
                              capture_output=True, text=True, timeout=60)

    def log_path(self, run):
        return os.path.join(self.base, run, "serial.log")

    def sock_path(self, run):
        return os.path.join(self.base, run, "sock", "b.sock")

    def run_uid(self, run):
        self._check(run)
        with open(os.path.join(self.base, run, "uid")) as f:
            return int(f.read().strip())

    def log_exceeded(self, run):
        try:
            return os.path.getsize(self.log_path(run)) > self.log_limit
        except FileNotFoundError:
            return False

    def create(self, run):   # I4: gagal jika sudah ada
        self._check(run)
        r = self._run("prep", run)
        if r.returncode == 3:
            raise FileExistsError(run)
        if r.returncode != 0:
            raise RuntimeError(f"prep gagal: {r.stderr.strip()}")

    def start(self, run):
        self._check(run)
        r = self._run("start", run, self.mem, self.kernel, self.initrd, self.extra_cmdline)
        if r.returncode != 0:
            raise RuntimeError(f"start gagal: {r.stderr.strip()}")

    def destroy(self, run):   # idempotent
        self._check(run)
        r = self._run("destroy", run)
        if r.returncode != 0:
            raise RuntimeError(f"VM {run} tidak mati: {r.stderr.strip()}")

    def _units(self):
        r = subprocess.run(
            ["systemctl", "list-units", "--plain", "--no-legend",
             "--state=active,activating,deactivating", f"{self.PREFIX}*.service"],
            capture_output=True, text=True, timeout=30)
        runs = set()
        for line in r.stdout.splitlines():
            parts = line.split()
            if parts and parts[0].startswith(self.PREFIX) and parts[0].endswith(".service"):
                runs.add(parts[0][len(self.PREFIX):-len(".service")])
        return runs

    def _procs(self):
        out = {}
        for run in self._units():
            r = subprocess.run(
                ["systemctl", "show", "-p", "MainPID", "--value", f"{self.PREFIX}{run}.service"],
                capture_output=True, text=True, timeout=30)
            pid = int(r.stdout.strip() or 0)
            if pid > 0:
                out[run] = [pid]
        return out

    def list(self):
        marked = set()
        try:
            for d in os.listdir(self.base):
                if os.path.exists(os.path.join(self.base, d, "created")):
                    marked.add(d)
        except FileNotFoundError:
            pass
        return marked | self._units()
