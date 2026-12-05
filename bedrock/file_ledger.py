import fcntl
import json
import os

from .ledger import GENESIS, _h


class LedgerCorrupt(Exception):
    pass


class LedgerLocked(Exception):
    pass


class LedgerBroken(Exception):
    pass


class LedgerRolledBack(Exception):
    pass


def _read_all(fd):
    out, off = [], 0
    while True:
        chunk = os.pread(fd, 1 << 20, off)
        if not chunk:
            return b"".join(out)
        out.append(chunk)
        off += len(chunk)


class FileLedger:
    """Ledger berantai hash di file. Setiap append di-fsync sebelum dianggap ada.
    Ekor yang robek (crash saat menulis) dibuang; kerusakan di tengah = fatal.
    Gagal tulis/fsync = ledger diracuni (tidak ada append lagi).
    Dengan anchor: pemotongan, penghapusan, atau penggantian ledger terdeteksi."""

    def __init__(self, path, anchor=None, adopt_existing=False):
        self.path = path
        self._anchor = anchor
        self._entries = []
        self._broken = False
        self.torn_tail_dropped = False
        existed = os.path.exists(path)
        self._fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
        os.fchmod(self._fd, 0o600)
        try:
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(self._fd)
            raise LedgerLocked(path)
        try:
            if not existed:
                self._fsync_dir()
            self._load()
            if anchor is not None:
                self._check_anchor(adopt_existing)
        except Exception:
            os.close(self._fd)
            self._fd = None
            raise

    def _fsync_dir(self):
        d = os.open(os.path.dirname(os.path.abspath(self.path)), os.O_RDONLY)
        try:
            os.fsync(d)
        finally:
            os.close(d)

    def _load(self):
        data = _read_all(self._fd)
        *lines, tail = data.split(b"\n")
        prev = GENESIS
        for raw in lines:
            try:
                e = json.loads(raw.decode("utf-8"))
                body = {"run": e["run"], "event": e["event"], "prev": e["prev"]}
                ok = (set(e) == {"run", "event", "prev", "hash"}
                      and isinstance(e["run"], str) and isinstance(e["event"], str)
                      and e["prev"] == prev and _h(body) == e["hash"])
            except (UnicodeDecodeError, ValueError, KeyError, TypeError):
                ok = False
            if not ok:
                raise LedgerCorrupt(f"entri ke-{len(self._entries)} rusak")
            self._entries.append(e)
            prev = e["hash"]
        if tail:   # ekor tanpa newline = tulisan yang terputus oleh crash
            os.ftruncate(self._fd, len(data) - len(tail))
            os.fsync(self._fd)
            self.torn_tail_dropped = True

    def _head(self, n):
        return GENESIS if n == 0 else self._entries[n - 1]["hash"]

    def _check_anchor(self, adopt):
        n = len(self._entries)
        a = self._anchor.load()
        if a is None:
            if n > 0 and not adopt:
                raise LedgerRolledBack("anchor hilang padahal ledger berisi")
            self._anchor.store(n, self._head(n))
            return
        c, h = a
        if n < c:
            raise LedgerRolledBack(f"ledger ({n}) lebih pendek dari anchor ({c})")
        if self._head(c) != h:
            raise LedgerRolledBack("hash ledger tidak cocok dengan anchor")
        if n > c + 1:
            raise LedgerRolledBack(f"ledger ({n}) lebih maju dari anchor ({c}) lebih dari 1")
        if n == c + 1:   # jendela crash: ledger sudah ditulis, anchor belum
            self._anchor.store(n, self._head(n))

    def append(self, run, event):
        if self._fd is None or self._broken:
            raise LedgerBroken("ledger ditutup atau rusak")
        prev = self._entries[-1]["hash"] if self._entries else GENESIS
        body = {"run": run, "event": event, "prev": prev}
        entry = {**body, "hash": _h(body)}
        line = (json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n").encode()
        try:
            size = os.fstat(self._fd).st_size
            n = os.write(self._fd, line)
            if n != len(line):
                os.ftruncate(self._fd, size)
                raise OSError("short write")
            os.fsync(self._fd)
        except BaseException:
            self._broken = True   # jangan coba lagi setelah gagal fsync
            raise
        self._entries.append(entry)
        if self._anchor is not None:
            try:
                self._anchor.store(len(self._entries), entry["hash"])
            except BaseException:
                self._broken = True
                raise

    def events(self, run):
        return [e["event"] for e in self._entries if e["run"] == run]

    def entries(self):
        return [(e["run"], e["event"]) for e in self._entries]

    def verify(self):
        prev = GENESIS
        for e in self._entries:
            body = {"run": e["run"], "event": e["event"], "prev": e["prev"]}
            if e["prev"] != prev or _h(body) != e["hash"]:
                return False
            prev = e["hash"]
        return True

    def close(self):
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
