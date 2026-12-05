import json

MAX_LINE = 1024
DEFAULT_HANDLERS = {"ping": lambda args: "pong"}


class Broker:
    """Satu Broker per run. Default tolak (I2). Tidak pernah melempar exception."""

    def __init__(self, caps, handlers=None, max_requests=100, max_violations=3):
        self.handlers = dict(DEFAULT_HANDLERS if handlers is None else handlers)
        self.caps = frozenset(caps)
        if not set(self.caps) <= set(self.handlers):
            raise ValueError("capability tanpa handler")
        self.max_requests = max_requests
        self.max_violations = max_violations
        self.count = 0
        self.violations = 0

    @property
    def should_destroy(self):
        return self.violations >= self.max_violations

    def _deny(self, code, rid=None):
        self.violations += 1
        return {"id": rid, "ok": False, "error": code}

    def handle(self, raw):
        try:
            return self._handle(raw)
        except Exception:
            return self._deny("INTERNAL")

    def _handle(self, raw):
        self.count += 1
        if self.count > self.max_requests:
            return self._deny("QUOTA")
        if not isinstance(raw, (bytes, bytearray)):
            return self._deny("MALFORMED")
        if len(raw) > MAX_LINE:
            return self._deny("TOO_LARGE")
        try:
            req = json.loads(bytes(raw).decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            return self._deny("MALFORMED")
        if (not isinstance(req, dict)
                or not {"id", "op"} <= set(req)
                or set(req) - {"id", "op", "args"}):
            return self._deny("MALFORMED")
        rid, op, args = req["id"], req["op"], req.get("args", {})
        if type(rid) is not int or not isinstance(op, str) or not isinstance(args, dict):
            return self._deny("MALFORMED")
        if op not in self.caps:
            return self._deny("DENIED", rid)
        try:
            result = self.handlers[op](args)
        except Exception:
            return self._deny("INTERNAL", rid)
        return {"id": rid, "ok": True, "result": result}
