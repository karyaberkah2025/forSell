"""Client for the root-owned FRONTIER monotonic WAL anchor broker."""
from __future__ import annotations

import json
import math
import re
import socket

from sandbox.tcb_state_wal import JournalHead, JournalIntegrityError

_RUN_ID_RE = re.compile(r"run-[0-9a-f]{24}\Z", re.ASCII)


class SocketMonotonicAnchor:
    """Narrow AF_UNIX/SOCK_SEQPACKET client; no filesystem anchor fallback."""

    def __init__(self, socket_path: str, *, timeout_seconds: float = 2.0) -> None:
        if type(socket_path) is not str or not socket_path.startswith("/"):
            raise ValueError("anchor socket path must be absolute")
        if type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError("anchor timeout must be finite and positive")
        self.socket_path = socket_path
        self.timeout_seconds = float(timeout_seconds)

    def _request(self, payload: dict[str, object]) -> dict[str, object]:
        packet = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8", "strict")
        if not packet or len(packet) > 4096:
            raise JournalIntegrityError("anchor request exceeds its fixed protocol bound")
        flags = socket.SOCK_SEQPACKET | getattr(socket, "SOCK_CLOEXEC", 0)
        sock = socket.socket(socket.AF_UNIX, flags)
        try:
            sock.settimeout(self.timeout_seconds)
            sock.connect(self.socket_path)
            sent = sock.send(packet)
            if sent != len(packet):
                raise JournalIntegrityError("anchor broker accepted a partial request packet")
            response = sock.recv(4096)
            if not response:
                raise JournalIntegrityError("anchor broker closed without a response")
            if len(response) >= 4096:
                raise JournalIntegrityError("anchor response reached the protocol size limit")
        except (OSError, TimeoutError) as exc:
            raise JournalIntegrityError("external monotonic anchor is unavailable") from exc
        finally:
            sock.close()
        try:
            result = json.loads(response.decode("utf-8", "strict"))
        except (UnicodeError, ValueError) as exc:
            raise JournalIntegrityError("anchor broker response is malformed") from exc
        if type(result) is not dict or result.get("ok") is not True:
            raise JournalIntegrityError("anchor broker rejected the request")
        return result

    def read_head(self, run_id: str) -> JournalHead:
        if type(run_id) is not str or _RUN_ID_RE.fullmatch(run_id) is None:
            raise ValueError("run_id is malformed")
        result = self._request({"op": "read", "run_id": run_id})
        if set(result) != {"ok", "sequence", "digest"}:
            raise JournalIntegrityError("anchor read response has unexpected fields")
        head = JournalHead(result["sequence"], result["digest"])
        head.validate()
        return head

    def compare_and_swap(
        self, run_id: str, expected: JournalHead, replacement: JournalHead
    ) -> bool:
        if type(run_id) is not str or _RUN_ID_RE.fullmatch(run_id) is None:
            raise ValueError("run_id is malformed")
        expected.validate()
        replacement.validate()
        if replacement.sequence != expected.sequence + 1:
            raise ValueError("anchor replacement must advance exactly one sequence")
        result = self._request({
            "op": "cas",
            "run_id": run_id,
            "expected": {"sequence": expected.sequence, "digest": expected.digest},
            "replacement": {"sequence": replacement.sequence, "digest": replacement.digest},
        })
        if set(result) == {"ok", "advanced"} and type(result["advanced"]) is bool:
            return result["advanced"]
        raise JournalIntegrityError("anchor CAS response is malformed")
