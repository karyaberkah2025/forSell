"""Public-key-only verifier for FRONTIER TCB Ed25519 attestations.

This module intentionally has no signing or private-key loading API. It can be
packaged into a separate verifier process with only the public trust store.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import asdict
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


_DOMAINS = {
    "enrollment": b"FRONTIER-TCB-ED25519-ENROLLMENT-v1\0",
    "observation": b"FRONTIER-TCB-ED25519-OBSERVATION-v1\0",
}
_KEY_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z", re.ASCII)


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8", "strict")


def _identity(identity: Any) -> dict[str, Any]:
    identity.validate()
    return {
        "run_id": identity.run_id,
        "unit_name": identity.unit_name,
        "invocation_id": identity.invocation_id,
        "control_group": identity.control_group,
        "cgroup_dev": identity.cgroup_dev,
        "cgroup_ino": identity.cgroup_ino,
        "delegated_parent": identity.delegated_parent,
        "parent_dev": identity.parent_dev,
        "parent_ino": identity.parent_ino,
        "cgroup_type": identity.cgroup_type,
        "policy_digest": identity.policy_digest,
        "payload_digest": identity.payload_digest,
        "backend_pid": identity.backend_pid,
        "backend_uid": identity.backend_uid,
        "backend_gid": identity.backend_gid,
        "backend_start_time": identity.backend_start_time,
        "backend_boot_id": identity.backend_boot_id,
        "enrollment_record_digest": identity.enrollment_record_digest,
    }


def verify_tcb_attestation(
    *,
    purpose: str,
    identity: Any,
    attestation: Any,
    public_key_raw: bytes,
    expected_key_id: str,
    observation: Any | None = None,
) -> bool:
    """Verify a complete enrollment or observation signature with public key only."""
    if purpose not in _DOMAINS:
        return False
    if type(expected_key_id) is not str or _KEY_ID_RE.fullmatch(expected_key_id) is None:
        return False
    if type(public_key_raw) is not bytes or len(public_key_raw) != 32:
        return False
    try:
        public_key = Ed25519PublicKey.from_public_bytes(public_key_raw)
        if purpose == "enrollment":
            payload = {"identity": _identity(identity)}
        else:
            if observation is None:
                return False
            payload = {
                "identity": _identity(identity),
                "observation": asdict(observation),
            }
        algorithm = attestation.algorithm
        key_id = attestation.key_id
        signature_text = attestation.signature_b64
        if algorithm != "Ed25519" or key_id != expected_key_id:
            return False
        if type(signature_text) is not str:
            return False
        signature = base64.b64decode(signature_text, validate=True)
        if len(signature) != 64:
            return False
        signed = {
            "algorithm": "Ed25519",
            "key_id": expected_key_id,
            "payload": payload,
        }
        public_key.verify(signature, _DOMAINS[purpose] + _canonical(signed))
    except (InvalidSignature, ValueError, TypeError, AttributeError, KeyError, binascii.Error):
        return False
    return True
