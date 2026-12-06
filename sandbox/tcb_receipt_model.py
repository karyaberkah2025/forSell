"""Reference model for V-26 TCB receipt recovery.

This module is deliberately NOT wired into the production daemon. It is an
executable protocol model used to falsify crash/replay invariants before the
live mutation path is changed. Its journal is an in-memory durability simulator;
production still requires fsync-backed WAL and systemd/cgroup reconciliation.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import asdict, dataclass
from typing import Callable, Mapping


_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_RUN_ID = re.compile(r"run-[0-9a-f]{24}", re.ASCII)
_INVOCATION_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)


class ReceiptError(RuntimeError):
    pass


class RequestConflict(ReceiptError):
    pass


class ReceiptBlocked(ReceiptError):
    pass


class InjectedCrash(ReceiptError):
    pass


@dataclass(frozen=True)
class CgroupEvidence:
    """Re-openable cgroup identity; never persist or replay a raw FD number."""

    boot_id: str
    unit_name: str
    invocation_id: str
    cgroup_device: int
    cgroup_inode: int
    cgroup_id: int
    filesystem_magic: int

    def validate(self) -> None:
        if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", self.boot_id, re.ASCII):
            raise ValueError("invalid Linux boot_id")
        if not re.fullmatch(r"frontier-run@run-[0-9a-f]{24}\.service", self.unit_name, re.ASCII):
            raise ValueError("invalid FRONTIER systemd unit name")
        if not _INVOCATION_ID.fullmatch(self.invocation_id):
            raise ValueError("invalid systemd InvocationID")
        for name in ("cgroup_device", "cgroup_inode", "cgroup_id"):
            value = getattr(self, name)
            if type(value) is not int or value <= 0:
                raise ValueError(f"{name} must be a positive exact integer")
        if type(self.filesystem_magic) is not int or self.filesystem_magic != 0x63677270:
            raise ValueError("filesystem_magic must identify cgroup v2")

    def canonical(self) -> dict:
        self.validate()
        return asdict(self)


@dataclass(frozen=True)
class Receipt:
    request_id: str
    request_digest: str
    operation: str
    peer: tuple[int, int, int]
    outcome: str
    sequence: int
    evidence: Mapping[str, object]
    mac: str


def canonical_request_digest(request: Mapping[str, object]) -> str:
    if not isinstance(request, Mapping):
        raise TypeError("request must be a mapping")
    encoded = json.dumps(
        request, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


class ReceiptLedgerModel:
    """Deterministic crash/replay model with an external idempotent effect store."""

    def __init__(
        self,
        *,
        mac_key: bytes,
        expected_boot_id: str,
        fsync: Callable[[str], None] | None = None,
    ) -> None:
        if type(mac_key) is not bytes or len(mac_key) < 32:
            raise ValueError("receipt MAC key must contain at least 256 bits")
        if not expected_boot_id:
            raise ValueError("expected boot ID is required")
        self._key = mac_key
        self.expected_boot_id = expected_boot_id
        self._fsync = fsync or (lambda _label: None)
        self.journal: list[dict] = []
        # This dictionary represents the external systemd/cgroup side effect.
        # It deliberately survives a daemon-object restart in the test model.
        self.effects: dict[str, CgroupEvidence] = {}
        self.poisoned = False

    def _append_durable(self, event: dict, label: str) -> int:
        if self.poisoned:
            raise ReceiptBlocked("receipt journal is poisoned")
        try:
            self._fsync(label)
        except BaseException:
            self.poisoned = True
            raise
        self.journal.append(dict(event))
        return len(self.journal)

    def _events(self, request_id: str) -> list[dict]:
        return [item for item in self.journal if item.get("request_id") == request_id]

    @staticmethod
    def _inject(fault_at: str | None, point: str) -> None:
        if fault_at == point:
            raise InjectedCrash(point)

    def _make_receipt(
        self, *, request_id: str, digest: str, operation: str,
        outcome: str, evidence: CgroupEvidence, sequence: int,
        peer: tuple[int, int, int],
    ) -> Receipt:
        evidence_value = evidence.canonical()
        body = {
            "request_id": request_id,
            "request_digest": digest,
            "operation": operation,
            "peer": list(peer),
            "outcome": outcome,
            "sequence": sequence,
            "evidence": evidence_value,
        }
        raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("ascii")
        mac = hmac.new(self._key, raw, hashlib.sha256).hexdigest()
        return Receipt(
            request_id=request_id, request_digest=digest, operation=operation,
            peer=tuple(peer), outcome=outcome, sequence=sequence,
            evidence=evidence_value, mac=mac,
        )

    def verify_receipt(self, receipt: Receipt) -> bool:
        expected = self._make_receipt(
            request_id=receipt.request_id,
            digest=receipt.request_digest,
            operation=receipt.operation,
            outcome=receipt.outcome,
            evidence=CgroupEvidence(**dict(receipt.evidence)),
            sequence=receipt.sequence,
            peer=receipt.peer,
        )
        return hmac.compare_digest(expected.mac, receipt.mac)

    def _stored_receipt(self, event: dict) -> Receipt:
        evidence = CgroupEvidence(**event["evidence"])
        receipt = self._make_receipt(
            request_id=event["request_id"],
            digest=event["request_digest"],
            operation=event["operation"],
            outcome=event["outcome"],
            evidence=evidence,
            sequence=event["sequence"],
            peer=tuple(event["peer"]),
        )
        if not hmac.compare_digest(receipt.mac, event["mac"]):
            raise ReceiptBlocked("stored receipt MAC mismatch")
        return receipt

    def execute(
        self,
        *,
        request_id: str,
        operation: str,
        request: Mapping[str, object],
        peer: tuple[int, int, int],
        apply_effect: Callable[[str, str], CgroupEvidence],
        reconcile: Callable[[str, str], tuple[str, CgroupEvidence | None]],
        fault_at: str | None = None,
    ) -> Receipt:
        if not re.fullmatch(r"[0-9a-f]{32}", request_id, re.ASCII):
            raise ValueError("request_id must be 128-bit lowercase hex")
        if operation not in {"enroll", "finalize", "abort"}:
            raise ValueError("unsupported TCB operation")
        if not isinstance(request, Mapping) or request.get("op") != operation:
            raise ValueError("canonical request operation does not match TCB operation")
        if (
            type(peer) is not tuple or len(peer) != 3
            or any(type(part) is not int or part < 0 for part in peer)
            or peer[0] <= 0
        ):
            raise ValueError("peer identity must be exact (pid, uid, gid)")
        run_id = request.get("run_id")
        if type(run_id) is not str or not _RUN_ID.fullmatch(run_id):
            raise ValueError("request must contain a canonical FRONTIER run_id")
        digest = canonical_request_digest(request)
        events = self._events(request_id)
        if events:
            intent = next((e for e in events if e["kind"] == "INTENT"), None)
            if intent is None:
                raise ReceiptBlocked("journal has no matching durable intent")
            if (
                intent["request_digest"] != digest
                or intent["operation"] != operation
                or tuple(intent["peer"]) != peer
            ):
                raise RequestConflict("request_id reused with different request or peer")
            result = next((e for e in events if e["kind"] == "RESULT"), None)
            if result is not None:
                if (
                    result.get("request_id") != request_id
                    or result.get("request_digest") != digest
                    or result.get("operation") != operation
                    or tuple(result.get("peer", ())) != peer
                ):
                    raise ReceiptBlocked("durable RESULT does not match its INTENT")
                return self._stored_receipt(result)
            if any(e["kind"] == "BLOCKED" for e in events):
                raise ReceiptBlocked("request is durably blocked")
            recovery = True
        else:
            self._append_durable({
                "kind": "INTENT", "request_id": request_id,
                "request_digest": digest, "operation": operation,
                "peer": list(peer),
            }, "intent")
            self._inject(fault_at, "after_intent_fsync")
            recovery = False

        state, observed = reconcile(request_id, digest)
        if state == "AMBIGUOUS":
            self._append_durable({
                "kind": "BLOCKED", "request_id": request_id,
                "request_digest": digest, "reason": "AMBIGUOUS_EFFECT",
            }, "blocked")
            raise ReceiptBlocked("side effect cannot be reconciled safely")
        if state == "APPLIED":
            if observed is None:
                raise ReceiptBlocked("reconciliation omitted applied-effect evidence")
            evidence = observed
            outcome = "RECOVERED" if recovery else "VERIFIED"
        elif state == "NOT_APPLIED":
            evidence = apply_effect(request_id, digest)
            outcome = "VERIFIED"
        else:
            raise ReceiptBlocked("reconciliation returned an unknown state")

        evidence.validate()
        if evidence.unit_name != f"frontier-run@{run_id}.service":
            self._append_durable({
                "kind": "BLOCKED", "request_id": request_id,
                "request_digest": digest, "reason": "UNIT_IDENTITY_MISMATCH",
            }, "blocked")
            raise ReceiptBlocked("cgroup evidence belongs to another run unit")
        if evidence.boot_id != self.expected_boot_id:
            self._append_durable({
                "kind": "BLOCKED", "request_id": request_id,
                "request_digest": digest, "reason": "BOOT_ID_MISMATCH",
            }, "blocked")
            raise ReceiptBlocked("effect evidence belongs to another boot")
        self._inject(fault_at, "after_effect")
        sequence = len(self.journal) + 1
        receipt = self._make_receipt(
            request_id=request_id, digest=digest, operation=operation,
            outcome=outcome, evidence=evidence, sequence=sequence, peer=peer,
        )
        self._append_durable({
            "kind": "RESULT", "request_id": request_id,
            "request_digest": digest, "operation": operation,
            "outcome": outcome, "sequence": sequence, "peer": list(peer),
            "evidence": evidence.canonical(), "mac": receipt.mac,
        }, "result")
        self._inject(fault_at, "after_result_fsync")
        self._inject(fault_at, "before_response")
        return receipt
