import hashlib
import json

GENESIS = "0" * 64


def _h(body):
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


class Ledger:
    """Append-only, berantai hash. Tidak ada API untuk mengubah atau menghapus."""

    def __init__(self):
        self._entries = []

    def append(self, run, event):
        prev = self._entries[-1]["hash"] if self._entries else GENESIS
        body = {"run": run, "event": event, "prev": prev}
        self._entries.append({**body, "hash": _h(body)})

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
