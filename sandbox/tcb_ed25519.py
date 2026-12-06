"""Ed25519 TCB attestations for independent, public-key verification.

Private keys are supplied explicitly by the external TCB and never accepted
from worker input. The verifier needs only the public key and signed payload.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
from dataclasses import asdict, dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from sandbox.run_envelope import RunEnvelopeIdentity, RunEnvelopeObservation


_KEY_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z", re.ASCII)
_SIGNATURE_RE = re.compile(r"[A-Za-z0-9+/]{86}==\Z", re.ASCII)
_MAX_PRIVATE_KEY_BYTES = 4096
_ENROLLMENT_DOMAIN = b"FRONTIER-TCB-ED25519-ENROLLMENT-v1\0"
_OBSERVATION_DOMAIN = b"FRONTIER-TCB-ED25519-OBSERVATION-v1\0"


@dataclass(frozen=True)
class Ed25519Attestation:
    algorithm: str
    key_id: str
    signature_b64: str


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8", "strict")


def _require_key_id(key_id: str) -> None:
    if type(key_id) is not str or _KEY_ID_RE.fullmatch(key_id) is None:
        raise ValueError("TCB key_id is malformed")


def _identity_payload(identity: RunEnvelopeIdentity) -> dict[str, Any]:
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


def read_ed25519_private_key_fd(fd: int, *, expected_uid: int = 0) -> Ed25519PrivateKey:
    """Load a private key from a pinned owner-only regular file descriptor."""
    st = os.fstat(fd)
    mode = stat.S_IMODE(st.st_mode)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("TCB private key FD is not a regular file")
    if st.st_uid != expected_uid or st.st_nlink != 1:
        raise ValueError("TCB private key owner or link count is not trusted")
    if mode & 0o077 or mode & 0o222 or not mode & stat.S_IRUSR:
        raise ValueError("TCB private key must be owner-readable and deny group/other access and writes")
    if not 32 <= st.st_size <= _MAX_PRIVATE_KEY_BYTES:
        raise ValueError("TCB private key file size is invalid")
    raw = os.pread(fd, st.st_size, 0)
    if len(raw) != st.st_size:
        raise ValueError("short read from TCB private key FD")
    try:
        if len(raw) == 32:
            return Ed25519PrivateKey.from_private_bytes(raw)
        key = serialization.load_pem_private_key(raw, password=None)
    except (TypeError, ValueError) as exc:
        raise ValueError("TCB private key encoding is invalid or encrypted") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("TCB private key must use Ed25519")
    return key


def load_ed25519_public_key(raw: bytes) -> Ed25519PublicKey:
    if type(raw) is not bytes or not 32 <= len(raw) <= _MAX_PRIVATE_KEY_BYTES:
        raise ValueError("TCB public key bytes are invalid")
    try:
        if len(raw) == 32:
            return Ed25519PublicKey.from_public_bytes(raw)
        key = serialization.load_pem_public_key(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("TCB public key encoding is invalid") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("TCB public key must use Ed25519")
    return key


def export_ed25519_public_key(private_key: Ed25519PrivateKey) -> bytes:
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("private_key must be Ed25519")
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _sign(private_key: Ed25519PrivateKey, domain: bytes, payload: dict[str, Any], key_id: str) -> Ed25519Attestation:
    _require_key_id(key_id)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("private_key must be Ed25519")
    envelope = {"algorithm": "Ed25519", "key_id": key_id, "payload": payload}
    signature = private_key.sign(domain + _canonical(envelope))
    return Ed25519Attestation(
        algorithm="Ed25519",
        key_id=key_id,
        signature_b64=base64.b64encode(signature).decode("ascii"),
    )


def _verify(public_key: Ed25519PublicKey, attestation: Ed25519Attestation, domain: bytes, payload: dict[str, Any], expected_key_id: str) -> bool:
    _require_key_id(expected_key_id)
    if not isinstance(public_key, Ed25519PublicKey):
        raise TypeError("public_key must be Ed25519")
    if not isinstance(attestation, Ed25519Attestation):
        return False
    if attestation.algorithm != "Ed25519" or attestation.key_id != expected_key_id:
        return False
    if type(attestation.signature_b64) is not str or _SIGNATURE_RE.fullmatch(attestation.signature_b64) is None:
        return False
    try:
        signature = base64.b64decode(attestation.signature_b64, validate=True)
        public_key.verify(
            signature,
            domain + _canonical({
                "algorithm": "Ed25519",
                "key_id": expected_key_id,
                "payload": payload,
            }),
        )
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


def create_enrollment_signature(identity: RunEnvelopeIdentity, *, private_key: Ed25519PrivateKey, key_id: str) -> Ed25519Attestation:
    return _sign(
        private_key,
        _ENROLLMENT_DOMAIN,
        {"identity": _identity_payload(identity)},
        key_id,
    )


def verify_enrollment_signature(identity: RunEnvelopeIdentity, attestation: Ed25519Attestation, *, public_key: Ed25519PublicKey, expected_key_id: str) -> bool:
    try:
        payload = {"identity": _identity_payload(identity)}
    except (TypeError, ValueError, AttributeError):
        return False
    return _verify(public_key, attestation, _ENROLLMENT_DOMAIN, payload, expected_key_id)


def create_observation_signature(identity: RunEnvelopeIdentity, observation: RunEnvelopeObservation, *, private_key: Ed25519PrivateKey, key_id: str) -> Ed25519Attestation:
    payload = {
        "identity": _identity_payload(identity),
        "observation": asdict(observation),
    }
    return _sign(private_key, _OBSERVATION_DOMAIN, payload, key_id)


def verify_observation_signature(identity: RunEnvelopeIdentity, observation: RunEnvelopeObservation, attestation: Ed25519Attestation, *, public_key: Ed25519PublicKey, expected_key_id: str) -> bool:
    try:
        payload = {
            "identity": _identity_payload(identity),
            "observation": asdict(observation),
        }
    except (TypeError, ValueError, AttributeError):
        return False
    return _verify(public_key, attestation, _OBSERVATION_DOMAIN, payload, expected_key_id)


def public_key_fingerprint(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(b"FRONTIER-TCB-ED25519-PUBLIC-v1\0" + raw).hexdigest()
