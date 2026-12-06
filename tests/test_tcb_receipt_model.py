from __future__ import annotations

import copy
import pytest

from sandbox.tcb_receipt_model import (
    CgroupEvidence,
    InjectedCrash,
    ReceiptBlocked,
    ReceiptLedgerModel,
    RequestConflict,
)


BOOT = "01234567-89ab-cdef-0123-456789abcdef"
PEER = (4242, 1001, 1001)
REQUEST_ID = "a" * 32
REQUEST = {"op": "enroll", "run_id": "run-" + "b" * 24, "policy_digest": "c" * 64}


def evidence(**overrides):
    values = dict(
        boot_id=BOOT,
        unit_name="frontier-run@" + "run-" + "b" * 24 + ".service",
        invocation_id="d" * 32,
        cgroup_device=42,
        cgroup_inode=9001,
        cgroup_id=9001,
        filesystem_magic=0x63677270,
    )
    values.update(overrides)
    return CgroupEvidence(**values)


class Harness:
    def __init__(self, *, fsync=None):
        self.ledger = ReceiptLedgerModel(
            mac_key=b"k" * 32, expected_boot_id=BOOT, fsync=fsync
        )
        self.apply_count = 0

    def apply(self, request_id, digest):
        self.apply_count += 1
        if request_id not in self.ledger.effects:
            self.ledger.effects[request_id] = evidence()
        return self.ledger.effects[request_id]

    def reconcile(self, request_id, digest):
        found = self.ledger.effects.get(request_id)
        return ("APPLIED", found) if found else ("NOT_APPLIED", None)

    def execute(self, *, fault_at=None, request=REQUEST, request_id=REQUEST_ID):
        return self.ledger.execute(
            request_id=request_id,
            operation="enroll",
            request=request,
            peer=PEER,
            apply_effect=self.apply,
            reconcile=self.reconcile,
            fault_at=fault_at,
        )


@pytest.mark.parametrize(
    "fault_point",
    ["after_intent_fsync", "after_effect", "after_result_fsync", "before_response"],
)
def test_crash_at_each_durable_boundary_recovers_without_duplicate_effect(fault_point):
    h = Harness()
    with pytest.raises(InjectedCrash):
        h.execute(fault_at=fault_point)

    # Simulate daemon restart: a new ledger object replays durable journal and
    # sees the same external systemd/cgroup effect store.
    recovered = ReceiptLedgerModel(mac_key=b"k" * 32, expected_boot_id=BOOT)
    recovered.journal = copy.deepcopy(h.ledger.journal)
    recovered.effects = h.ledger.effects
    h.ledger = recovered

    receipt = h.execute()
    assert receipt.outcome in {"VERIFIED", "RECOVERED"}
    assert h.apply_count <= 1
    assert len([e for e in h.ledger.journal if e["kind"] == "RESULT"]) == 1
    assert h.ledger.verify_receipt(receipt)


def test_reply_loss_replays_exact_same_receipt_without_mutation():
    h = Harness()
    with pytest.raises(InjectedCrash):
        h.execute(fault_at="before_response")
    replay = h.execute()
    assert replay.outcome == "VERIFIED"
    assert h.apply_count == 1


def test_request_id_with_different_digest_is_rejected():
    h = Harness()
    h.execute()
    changed = dict(REQUEST, policy_digest="e" * 64)
    with pytest.raises(RequestConflict):
        h.execute(request=changed)
    assert h.apply_count == 1


def test_request_operation_must_match_canonical_body():
    h = Harness()
    with pytest.raises(ValueError):
        h.ledger.execute(
            request_id=REQUEST_ID, operation="finalize",
            request=REQUEST, peer=PEER, apply_effect=h.apply,
            reconcile=h.reconcile,
        )
    assert h.apply_count == 0


def test_mutant_false_not_applied_reconciliation_is_detected_by_effect_counter():
    h = Harness()
    with pytest.raises(InjectedCrash):
        h.execute(fault_at="after_effect")
    # Mutation: lie that an already-created external effect does not exist.
    h.reconcile = lambda _request_id, _digest: ("NOT_APPLIED", None)
    h.execute()
    assert h.apply_count == 2  # the negative control exposes duplicate apply attempts


def test_request_id_is_bound_to_peer_identity():
    h = Harness()
    h.execute()
    with pytest.raises(RequestConflict):
        h.ledger.execute(
            request_id=REQUEST_ID, operation="enroll", request=REQUEST,
            peer=(4243, 1001, 1001), apply_effect=h.apply,
            reconcile=h.reconcile,
        )


def test_ambiguous_effect_is_durably_blocked_not_reexecuted():
    h = Harness()
    def ambiguous(_request_id, _digest):
        return ("AMBIGUOUS", None)
    with pytest.raises(ReceiptBlocked):
        h.ledger.execute(
            request_id=REQUEST_ID, operation="enroll", request=REQUEST,
            peer=PEER, apply_effect=h.apply, reconcile=ambiguous,
        )
    assert h.apply_count == 0
    with pytest.raises(ReceiptBlocked):
        h.execute()
    assert h.apply_count == 0


def test_wrong_boot_evidence_blocks_receipt():
    h = Harness()
    h.ledger.expected_boot_id = BOOT
    def wrong_boot(_request_id, _digest):
        return evidence(boot_id="fedcba98-7654-3210-fedc-ba9876543210")
    with pytest.raises(ReceiptBlocked):
        h.ledger.execute(
            request_id=REQUEST_ID, operation="enroll", request=REQUEST,
            peer=PEER, apply_effect=wrong_boot,
            reconcile=lambda _rid, _digest: ("NOT_APPLIED", None),
        )
    assert not any(e["kind"] == "RESULT" for e in h.ledger.journal)


def test_fsync_failure_poisoned_ledger_fails_closed():
    def fail(label):
        if label == "intent":
            raise OSError("simulated fsync failure")
    h = Harness(fsync=fail)
    with pytest.raises(OSError):
        h.execute()
    assert h.ledger.poisoned
    with pytest.raises(ReceiptBlocked):
        h.execute()
    assert h.apply_count == 0


def test_receipt_mac_detects_evidence_tampering():
    h = Harness()
    receipt = h.execute()
    tampered = copy.deepcopy(receipt)
    object.__setattr__(tampered, "evidence", dict(receipt.evidence, cgroup_inode=123456))
    assert not h.ledger.verify_receipt(tampered)


def test_receipt_mac_detects_peer_identity_tampering():
    h = Harness()
    receipt = h.execute()
    tampered = copy.deepcopy(receipt)
    object.__setattr__(tampered, "peer", (4243, 1001, 1001))
    assert not h.ledger.verify_receipt(tampered)


def test_result_fsync_failure_recovers_observed_effect_without_duplicate():
    def fail(label):
        if label == "result":
            raise OSError("simulated result fsync failure")
    h = Harness(fsync=fail)
    with pytest.raises(OSError):
        h.execute()
    assert h.ledger.poisoned
    assert h.apply_count == 1

    recovered = ReceiptLedgerModel(mac_key=b"k" * 32, expected_boot_id=BOOT)
    recovered.journal = copy.deepcopy(h.ledger.journal)
    recovered.effects = h.ledger.effects
    h.ledger = recovered
    receipt = h.execute()
    assert receipt.outcome == "RECOVERED"
    assert h.apply_count == 1
    assert h.ledger.verify_receipt(receipt)


@pytest.mark.parametrize(
    "changes",
    [
        {"cgroup_inode": 0},
        {"cgroup_id": -1},
        {"filesystem_magic": 0},
        {"invocation_id": "not-an-invocation-id"},
        {"unit_name": "attacker.service"},
    ],
)
def test_cgroup_evidence_rejects_invalid_identity(changes):
    with pytest.raises(ValueError):
        evidence(**changes).validate()


def test_cgroup_evidence_does_not_serialize_raw_fd_number():
    value = evidence().canonical()
    assert "fd" not in value
    assert "leaf_fd" not in value
