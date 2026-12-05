import hashlib
import hmac
import json
import os

_DOMAIN = b"bedrock-anchor-v1\x00"


class AnchorCorrupt(Exception):
    pass


class AnchorRegression(Exception):
    pass


class FileAnchor:
    """Catatan (count, head) bertanda HMAC. Antarmuka: load() dan store().
    Objek lain (anchor jarak jauh, TPM) bisa menggantikannya selama punya dua method ini."""

    def __init__(self, path, key):
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("kunci harus bytes, minimal 32 byte")
        self.path = path
        self._key = key

    def _mac(self, count, head):
        body = _DOMAIN + json.dumps({"count": count, "head": head},
                                    sort_keys=True, separators=(",", ":")).encode()
        return hmac.new(self._key, body, hashlib.sha256).hexdigest()

    def load(self):
        try:
            with open(self.path, "rb") as f:
                raw = f.read()
        except FileNotFoundError:
            return None
        try:
            d = json.loads(raw.decode("utf-8"))
            ok = (set(d) == {"count", "head", "mac"}
                  and type(d["count"]) is int and d["count"] >= 0
                  and type(d["head"]) is str and type(d["mac"]) is str
                  and hmac.compare_digest(self._mac(d["count"], d["head"]), d["mac"]))
        except (UnicodeDecodeError, ValueError, KeyError, TypeError):
            ok = False
        if not ok:
            raise AnchorCorrupt(self.path)
        return d["count"], d["head"]

    def store(self, count, head):
        cur = self.load()
        if cur is not None and (count < cur[0] or (count == cur[0] and head != cur[1])):
            raise AnchorRegression(f"{count} < {cur[0]} atau hash berbeda")
        data = json.dumps({"count": count, "head": head, "mac": self._mac(count, head)},
                          sort_keys=True, separators=(",", ":")).encode()
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)
        dfd = os.open(os.path.dirname(os.path.abspath(self.path)), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
