from __future__ import annotations

import errno
import fcntl
import os

import pytest

from sandbox.payload_binding import (
    create_sealed_payload_memfd,
    inspect_sealed_payload_fd,
)


def test_sealed_payload_bundle_binds_exact_source_and_input_bytes():
    source = b"print(FRONTIER_INPUT)\n"
    input_bytes = b'{"value":7}'
    fd, binding = create_sealed_payload_memfd(source, input_bytes)
    try:
        observed = inspect_sealed_payload_fd(fd, binding)
        assert observed["source"] == source
        assert observed["input"] == input_bytes
        assert observed["payload_digest"] == binding["payload_sha256"]
        seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
        required = (
            fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK
            | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL
        )
        assert seals & required == required
        with pytest.raises(OSError) as exc:
            os.write(fd, b"replace")
        assert exc.value.errno in (errno.EPERM, errno.EBUSY)
    finally:
        os.close(fd)


def test_sealed_payload_rejects_tampered_manifest():
    fd, binding = create_sealed_payload_memfd(b"source", b"{}")
    try:
        changed = dict(binding)
        changed["source_sha256"] = "0" * 64
        with pytest.raises(ValueError, match="do not match"):
            inspect_sealed_payload_fd(fd, changed)
    finally:
        os.close(fd)


def test_sealed_payload_rejects_unsealed_regular_fd(tmp_path):
    path = tmp_path / "ordinary-file"
    path.write_bytes(b"x" * 256)
    fd = os.open(path, os.O_RDONLY)
    try:
        with pytest.raises(ValueError, match="sealable memfd"):
            inspect_sealed_payload_fd(fd, {})
    finally:
        os.close(fd)


def test_sealed_payload_rejects_invalid_source_encoding():
    fd = os.memfd_create(
        "frontier-invalid-payload",
        getattr(os, "MFD_ALLOW_SEALING", 0x0002),
    )
    try:
        import struct
        raw = b"FRONTIER-PAYLOAD-BUNDLE-v1\0" + struct.pack(">Q", 1) + b"\xff"
        os.write(fd, raw)
        required = (
            fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK
            | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL
        )
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, required)
        binding = {
            "schema": "frontier-payload-binding-v1",
            "source_sha256": "0" * 64,
            "source_size": 1,
            "input_sha256": "0" * 64,
            "input_size": 0,
            "payload_sha256": "0" * 64,
            "payload_size": len(raw),
        }
        with pytest.raises(UnicodeDecodeError):
            inspect_sealed_payload_fd(fd, binding)
    finally:
        os.close(fd)
