"""TCB-owned enrollment persistence and HMAC attestation primitives.

HMAC is a symmetric message-authentication code, not a public-key signature.
The key must be provisioned and held by a control-plane TCB outside the run
unit. This module intentionally accepts key bytes/FDs explicitly; it never
reads a worker-controlled environment variable or workspace path.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
from dataclasses import asdict, dataclass
from typing import Any

from sandbox.run_envelope import RunEnvelopeIdentity, RunEnvelopeObservation


_KEY_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z", re.ASCII)
_MAC_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_MAX_RECORD_BYTES = 16 * 1024
_ENROLLMENT_DOMAIN = b"FRONTIER-TCB-ENROLLMENT-v1\0"
_OBSERVATION_DOMAIN = b"FRONTIER-TCB-OBSERVATION-v1\0"


@dataclass(frozen=True)
class TcbMac:
    key_id: str
    mac_sha256: str


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8", "strict")


def _require_key(key: bytes) -> None:
    if type(key) is not bytes or len(key) < 32:
        raise ValueError("TCB HMAC key must contain at least 32 bytes")


def _require_key_id(key_id: str) -> None:
    if type(key_id) is not str or _KEY_ID_RE.fullmatch(key_id) is None:
        raise ValueError("TCB key_id is malformed")


def read_tcb_key_fd(fd: int, *, expected_uid: int = 0) -> bytes:
    """Read a pinned, regular, single-link, owner-only read-only key file."""
    st = os.fstat(fd)
    mode = stat.S_IMODE(st.st_mode)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("TCB key FD is not a regular file")
    if st.st_uid != expected_uid:
        raise ValueError("TCB key file owner does not match trusted UID")
    if st.st_nlink != 1:
        raise ValueError("TCB key file must have exactly one hard link")
    if mode & 0o077 or mode & 0o222 or not mode & stat.S_IRUSR:
        raise ValueError("TCB key file must be owner-readable and have no group/other access or write bits")
    if not 32 <= st.st_size <= 64:
        raise ValueError("TCB key file size must be between 32 and 64 bytes")
    key = os.pread(fd, st.st_size, 0)
    if len(key) != st.st_size:
        raise ValueError("short read from TCB key file")
    _require_key(key)
    return key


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


def _mac(key: bytes, domain: bytes, payload: dict[str, Any]) -> str:
    _require_key(key)
    return hmac.new(key, domain + _canonical(payload), hashlib.sha256).hexdigest()


def create_enrollment_mac(
    identity: RunEnvelopeIdentity, *, key: bytes, key_id: str
) -> TcbMac:
    _require_key_id(key_id)
    payload = {"key_id": key_id, "identity": _identity_payload(identity)}
    return TcbMac(key_id=key_id, mac_sha256=_mac(key, _ENROLLMENT_DOMAIN, payload))


def verify_enrollment_mac(
    identity: RunEnvelopeIdentity,
    attestation: TcbMac,
    *,
    key: bytes,
    expected_key_id: str,
) -> bool:
    _require_key(key)
    _require_key_id(expected_key_id)
    if not isinstance(attestation, TcbMac) or attestation.key_id != expected_key_id:
        return False
    if type(attestation.mac_sha256) is not str or _MAC_RE.fullmatch(attestation.mac_sha256) is None:
        return False
    try:
        identity_payload = _identity_payload(identity)
    except (TypeError, ValueError, AttributeError):
        return False
    expected = _mac(
        key,
        _ENROLLMENT_DOMAIN,
        {"key_id": expected_key_id, "identity": identity_payload},
    )
    return hmac.compare_digest(expected, attestation.mac_sha256)


def create_observation_mac(
    identity: RunEnvelopeIdentity,
    observation: RunEnvelopeObservation,
    *,
    key: bytes,
    key_id: str,
) -> TcbMac:
    _require_key_id(key_id)
    payload = {
        "key_id": key_id,
        "identity": _identity_payload(identity),
        "observation": asdict(observation),
    }
    return TcbMac(key_id=key_id, mac_sha256=_mac(key, _OBSERVATION_DOMAIN, payload))


def verify_observation_mac(
    identity: RunEnvelopeIdentity,
    observation: RunEnvelopeObservation,
    attestation: TcbMac,
    *,
    key: bytes,
    expected_key_id: str,
) -> bool:
    _require_key(key)
    _require_key_id(expected_key_id)
    if not isinstance(attestation, TcbMac) or attestation.key_id != expected_key_id:
        return False
    if type(attestation.mac_sha256) is not str or _MAC_RE.fullmatch(attestation.mac_sha256) is None:
        return False
    try:
        expected = create_observation_mac(
            identity, observation, key=key, key_id=expected_key_id
        ).mac_sha256
    except (TypeError, ValueError, AttributeError):
        return False
    return hmac.compare_digest(expected, attestation.mac_sha256)


class TcbEnrollmentStore:
    """Append-only, owner-only enrollment records opened relative to a pinned dirfd."""

    def __init__(self, directory_fd: int, expected_uid: int) -> None:
        self.directory_fd = directory_fd
        self.expected_uid = expected_uid
        self._closed = False

    @classmethod
    def open(cls, path: str, *, expected_uid: int = 0) -> "TcbEnrollmentStore":
        # O_RDONLY (not O_PATH) is required because write() fsyncs the
        # directory after creating an immutable enrollment record.
        flags = (
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        fd = os.open(path, flags)
        try:
            st = os.fstat(fd)
            mode = stat.S_IMODE(st.st_mode)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != expected_uid:
                raise ValueError("TCB enrollment directory owner/type is not trusted")
            if mode & 0o077 or mode & 0o700 != 0o700:
                raise ValueError("TCB enrollment directory must be owner rwx and deny group/other access")
            return cls(fd, expected_uid)
        except Exception:
            os.close(fd)
            raise

    def _check_open(self) -> None:
        if self._closed:
            raise RuntimeError("TCB enrollment store is closed")

    def write(self, identity: RunEnvelopeIdentity, *, key: bytes, key_id: str) -> None:
        self._check_open()
        payload = _identity_payload(identity)
        mac = create_enrollment_mac(identity, key=key, key_id=key_id)
        record = _canonical({"identity": payload, "key_id": mac.key_id, "mac_sha256": mac.mac_sha256})
        if len(record) > _MAX_RECORD_BYTES:
            raise ValueError("TCB enrollment record exceeds size limit")
        filename = identity.run_id + ".json"
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        fd = os.open(filename, flags, 0o400, dir_fd=self.directory_fd)
        try:
            offset = 0
            while offset < len(record):
                written = os.write(fd, record[offset:])
                if written <= 0:
                    raise OSError("short write to TCB enrollment record")
                offset += written
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(self.directory_fd)

    def load(
        self,
        run_id: str,
        *,
        key: bytes,
        expected_key_id: str,
    ) -> RunEnvelopeIdentity:
        self._check_open()
        if type(run_id) is not str or re.fullmatch(r"run-[0-9a-f]{24}", run_id, re.ASCII) is None:
            raise ValueError("run_id is malformed")
        _require_key(key)
        _require_key_id(expected_key_id)
        filename = run_id + ".json"
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(filename, flags, dir_fd=self.directory_fd)
        try:
            st = os.fstat(fd)
            mode = stat.S_IMODE(st.st_mode)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != self.expected_uid:
                raise ValueError("TCB enrollment record owner/type is not trusted")
            if mode & 0o077 or mode & 0o222 or st.st_nlink != 1:
                raise ValueError("TCB enrollment record permissions/link count are unsafe")
            if st.st_size <= 0 or st.st_size > _MAX_RECORD_BYTES:
                raise ValueError("TCB enrollment record size is invalid")
            chunks = []
            remaining = st.st_size
            while remaining:
                chunk = os.read(fd, min(remaining, 4096))
                if not chunk:
                    raise ValueError("short read from TCB enrollment record")
                chunks.append(chunk)
                remaining -= len(chunk)
        finally:
            os.close(fd)
        try:
            record = json.loads(b"".join(chunks).decode("utf-8", "strict"))
            raw = record["identity"]
            identity = RunEnvelopeIdentity(**raw)
            mac = TcbMac(key_id=record["key_id"], mac_sha256=record["mac_sha256"])
        except (KeyError, TypeError, ValueError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("TCB enrollment record is malformed") from exc
        if identity.run_id != run_id or not verify_enrollment_mac(
            identity, mac, key=key, expected_key_id=expected_key_id
        ):
            raise ValueError("TCB enrollment record authentication failed")
        return identity

    def close(self) -> None:
        if not self._closed:
            os.close(self.directory_fd)
            self._closed = True

    def __enter__(self) -> "TcbEnrollmentStore":
        self._check_open()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()
