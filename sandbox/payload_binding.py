"""Sealed, TCB-verifiable source/input payload bundles."""
from __future__ import annotations

import fcntl
import hashlib
import os
import stat
import struct
from typing import Any, Mapping

_MAGIC = b"FRONTIER-PAYLOAD-BUNDLE-v1\0"
_HEADER_SIZE = len(_MAGIC) + 8
_MAX_PAYLOAD_BYTES = 64 * 1024 * 1024
_REQUIRED_SEALS = (
    getattr(fcntl, "F_SEAL_WRITE", 0x0008)
    | getattr(fcntl, "F_SEAL_SHRINK", 0x0002)
    | getattr(fcntl, "F_SEAL_GROW", 0x0004)
    | getattr(fcntl, "F_SEAL_SEAL", 0x0001)
)


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def create_sealed_payload_memfd(source: bytes, input_bytes: bytes) -> tuple[int, dict[str, Any]]:
    """Create one immutable memfd binding the exact source and input bytes."""
    if type(source) is not bytes or not source or len(source) > 1024 * 1024:
        raise ValueError("payload source must be non-empty bytes no larger than 1 MiB")
    if type(input_bytes) is not bytes:
        raise TypeError("payload input must be bytes")
    source.decode("utf-8", "strict")
    total_size = _HEADER_SIZE + len(source) + len(input_bytes)
    if total_size > _MAX_PAYLOAD_BYTES:
        raise ValueError("sealed payload bundle exceeds 64 MiB")
    if not hasattr(os, "memfd_create"):
        raise RuntimeError("Linux memfd_create is required for payload binding")

    raw = _MAGIC + struct.pack(">Q", len(source)) + source + input_bytes
    fd = os.memfd_create(
        "frontier-payload",
        getattr(os, "MFD_CLOEXEC", 0x0001) | getattr(os, "MFD_ALLOW_SEALING", 0x0002),
    )
    try:
        offset = 0
        while offset < len(raw):
            written = os.write(fd, raw[offset:])
            if written <= 0:
                raise OSError("short write creating sealed payload memfd")
            offset += written
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, _REQUIRED_SEALS)
        observed_seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
        if observed_seals & _REQUIRED_SEALS != _REQUIRED_SEALS:
            raise RuntimeError("payload memfd did not retain all required write/grow/shrink/seal protections")
        binding = {
            "schema": "frontier-payload-binding-v1",
            "source_sha256": _sha256(source),
            "source_size": len(source),
            "input_sha256": _sha256(input_bytes),
            "input_size": len(input_bytes),
            "payload_sha256": _sha256(raw),
            "payload_size": len(raw),
        }
        return fd, binding
    except Exception:
        os.close(fd)
        raise


def inspect_sealed_payload_fd(fd: int, binding: Mapping[str, Any]) -> dict[str, Any]:
    """Independently verify seals, the complete bundle digest, and both members."""
    if type(fd) is not int or fd < 0:
        raise ValueError("payload FD is invalid")
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size < _HEADER_SIZE or st.st_size > _MAX_PAYLOAD_BYTES:
        raise ValueError("payload FD is not a bounded regular memfd")
    try:
        seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
    except OSError as exc:
        raise ValueError("payload FD is not a sealable memfd") from exc
    if seals & _REQUIRED_SEALS != _REQUIRED_SEALS:
        raise ValueError("payload memfd lacks required immutable seals")
    raw = os.pread(fd, st.st_size, 0)
    if len(raw) != st.st_size:
        raise ValueError("short read from sealed payload memfd")
    if not raw.startswith(_MAGIC):
        raise ValueError("sealed payload bundle magic/schema mismatch")
    source_size = struct.unpack(">Q", raw[len(_MAGIC):_HEADER_SIZE])[0]
    remaining = len(raw) - _HEADER_SIZE
    if source_size <= 0 or source_size > 1024 * 1024 or source_size > remaining:
        raise ValueError("sealed payload source length is invalid")
    source = raw[_HEADER_SIZE:_HEADER_SIZE + source_size]
    input_bytes = raw[_HEADER_SIZE + source_size:]
    source.decode("utf-8", "strict")
    expected = {
        "schema": "frontier-payload-binding-v1",
        "source_sha256": _sha256(source),
        "source_size": len(source),
        "input_sha256": _sha256(input_bytes),
        "input_size": len(input_bytes),
        "payload_sha256": _sha256(raw),
        "payload_size": len(raw),
    }
    if dict(binding) != expected:
        raise ValueError("sealed payload bytes do not match the declared payload binding")
    return {
        "payload_digest": expected["payload_sha256"],
        "source": source,
        "input": input_bytes,
        "binding": expected,
    }
