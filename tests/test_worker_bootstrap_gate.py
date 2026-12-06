from __future__ import annotations

import hashlib
import fcntl
import json
import os
import struct
import subprocess
import threading
import sys
from pathlib import Path

import pytest

from sandbox.execution_backend import (
    SandboxExecutionBackend,
    SandboxUnavailable,
    _WORKER_READY_MARKER,
)
from sandbox import worker_bootstrap


def _frame(source: bytes = b"print('released')\n", input_bytes: bytes = b"{}") -> bytes:
    return struct.pack(">II", len(source), len(input_bytes)) + source + input_bytes


def _read_from_pipe(frame: bytes, expected_sha256: str | None = None):
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, frame)
        os.close(write_fd)
        write_fd = -1
        return worker_bootstrap._read_payload_frame(
            read_fd,
            expected_sha256=expected_sha256 or hashlib.sha256(frame).hexdigest(),
            expected_size=len(frame),
        )
    finally:
        os.close(read_fd)
        if write_fd >= 0:
            os.close(write_fd)



def test_worker_bootstrap_refuses_multiple_threads_before_seccomp_lockdown():
    baseline = worker_bootstrap._assert_single_thread_before_lockdown()
    assert baseline == 1
    release = threading.Event()
    started = threading.Event()

    def hold_thread():
        started.set()
        release.wait(timeout=2.0)

    thread = threading.Thread(target=hold_thread, name="frontier-prelockdown-negative-control")
    thread.start()
    try:
        assert started.wait(timeout=1.0)
        with pytest.raises(RuntimeError, match="exactly one thread"):
            worker_bootstrap._assert_single_thread_before_lockdown()
    finally:
        release.set()
        thread.join(timeout=2.0)
        assert not thread.is_alive()
    assert worker_bootstrap._assert_single_thread_before_lockdown() == 1



def test_worker_payload_channel_requires_read_only_pipe():
    read_fd, write_fd = os.pipe()
    try:
        worker_bootstrap._verify_payload_channel(read_fd)
        with pytest.raises(RuntimeError, match="read-only"):
            worker_bootstrap._verify_payload_channel(write_fd)
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_worker_payload_channel_rejects_regular_file(tmp_path):
    path = tmp_path / "not-a-pipe"
    path.write_bytes(b"x")
    fd = os.open(path, os.O_RDONLY)
    try:
        with pytest.raises(RuntimeError, match="must be a pipe"):
            worker_bootstrap._verify_payload_channel(fd)
    finally:
        os.close(fd)


def test_worker_input_memfd_is_immutable_and_digest_pinned():
    raw = b'{"classification":"sealed","value":7}'
    fd, digest, size = worker_bootstrap._create_sealed_input_fd(raw)
    try:
        assert size == len(raw)
        assert hashlib.sha256(os.pread(fd, size, 0)).hexdigest() == digest
        assert os.pread(fd, size, 0) == raw
        required = (
            fcntl.F_SEAL_WRITE
            | fcntl.F_SEAL_SHRINK
            | fcntl.F_SEAL_GROW
            | fcntl.F_SEAL_SEAL
        )
        assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) & required == required
        with pytest.raises(OSError):
            os.write(fd, b"tamper")
        with pytest.raises(OSError):
            os.ftruncate(fd, 0)
        assert os.pread(fd, size, 0) == raw
    finally:
        os.close(fd)


def test_worker_payload_frame_reads_exact_source_and_input():
    frame = _frame()
    source, input_bytes = _read_from_pipe(frame)
    assert source == b"print('released')\n"
    assert json.loads(input_bytes) == {}


def test_worker_payload_frame_rejects_digest_mismatch():
    frame = _frame()
    with pytest.raises(RuntimeError, match="digest"):
        _read_from_pipe(frame, "0" * 64)


def test_worker_payload_frame_rejects_truncation():
    frame = _frame()
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, frame[:-1])
        os.close(write_fd)
        write_fd = -1
        with pytest.raises(RuntimeError, match="closed payload channel"):
            worker_bootstrap._read_payload_frame(
                read_fd,
                expected_sha256=hashlib.sha256(frame).hexdigest(),
                expected_size=len(frame),
            )
    finally:
        os.close(read_fd)
        if write_fd >= 0:
            os.close(write_fd)


def test_worker_payload_frame_rejects_trailing_bytes():
    frame = _frame()
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, frame + b"X")
        os.close(write_fd)
        write_fd = -1
        with pytest.raises(RuntimeError, match="beyond the one-shot frame"):
            worker_bootstrap._read_payload_frame(
                read_fd,
                expected_sha256=hashlib.sha256(frame).hexdigest(),
                expected_size=len(frame),
            )
    finally:
        os.close(read_fd)
        if write_fd >= 0:
            os.close(write_fd)


def test_worker_ready_marker_is_shared_with_supervisor():
    assert worker_bootstrap._WORKER_READY_MARKER == _WORKER_READY_MARKER


def test_worker_ready_is_announced_only_after_channel_and_fd_checks(monkeypatch):
    order = []
    monkeypatch.setattr(worker_bootstrap, "_verify_payload_channel", lambda fd: order.append(("channel", fd)))
    monkeypatch.setattr(worker_bootstrap, "_close_inherited_fds", lambda: order.append(("close",)))
    monkeypatch.setattr(worker_bootstrap, "_assert_only_stdio_open", lambda: order.append(("allowlist",)))
    monkeypatch.setattr(
        worker_bootstrap.os,
        "write",
        lambda fd, data: order.append(("ready", fd, data)) or len(data),
    )

    worker_bootstrap._announce_worker_ready()

    assert [item[0] for item in order] == ["channel", "close", "allowlist", "ready"]
    assert order[-1] == ("ready", 1, _WORKER_READY_MARKER)


class _Stream:
    def __init__(self, fd):
        self._fd = fd
        self.closed = False
        self.written = bytearray()

    def fileno(self):
        return self._fd

    def write(self, data):
        self.written.extend(data)
        return len(data)

    def flush(self):
        return None

    def close(self):
        if not self.closed:
            os.close(self._fd)
            self.closed = True


def _backend():
    backend = SandboxExecutionBackend.__new__(SandboxExecutionBackend)
    backend._pidfd_is_readable = lambda _fd: False
    return backend


def test_supervisor_does_not_release_payload_before_worker_ready(monkeypatch, tmp_path):
    backend = _backend()
    read_fd, write_fd = os.pipe()
    stream = _Stream(write_fd)
    process = type("Process", (), {"stdin": stream})()
    monkeypatch.setattr("sandbox.execution_backend._worker_os_evidence_complete", lambda _evidence: True)

    with pytest.raises(SandboxUnavailable, match="not reached"):
        backend._release_payload_after_admission(
            process, 99, {}, b"payload", worker_gate_ready=False
        )
    assert stream.closed
    assert os.read(read_fd, 1) == b""
    os.close(read_fd)


def test_supervisor_does_not_release_payload_when_evidence_is_incomplete(monkeypatch, tmp_path):
    backend = _backend()
    read_fd, write_fd = os.pipe()
    stream = _Stream(write_fd)
    process = type("Process", (), {"stdin": stream})()
    monkeypatch.setattr("sandbox.execution_backend._worker_os_evidence_complete", lambda _evidence: False)

    with pytest.raises(SandboxUnavailable, match="evidence is incomplete"):
        backend._release_payload_after_admission(
            process, 99, {}, b"payload", worker_gate_ready=True
        )
    assert stream.closed
    assert os.read(read_fd, 1) == b""
    os.close(read_fd)


def test_supervisor_does_not_release_payload_to_exited_worker(monkeypatch, tmp_path):
    backend = _backend()
    backend._pidfd_is_readable = lambda _fd: True
    read_fd, write_fd = os.pipe()
    stream = _Stream(write_fd)
    process = type("Process", (), {"stdin": stream})()
    monkeypatch.setattr("sandbox.execution_backend._worker_os_evidence_complete", lambda _evidence: True)

    with pytest.raises(SandboxUnavailable, match="exited before payload release"):
        backend._release_payload_after_admission(
            process, 99, {}, b"payload", worker_gate_ready=True
        )
    assert stream.closed
    assert os.read(read_fd, 1) == b""
    os.close(read_fd)


def test_supervisor_releases_payload_only_through_write_only_pipe(monkeypatch, tmp_path):
    backend = _backend()
    read_fd, write_fd = os.pipe()
    stream = os.fdopen(write_fd, "wb")
    process = type("Process", (), {"stdin": stream})()
    monkeypatch.setattr("sandbox.execution_backend._worker_os_evidence_complete", lambda _evidence: True)

    released = backend._release_payload_after_admission(
        process, 99, {"identity_verified": True}, b"sealed-payload",
        worker_gate_ready=True,
    )

    assert released is True
    assert stream.closed
    assert os.read(read_fd, len(b"sealed-payload")) == b"sealed-payload"
    assert os.read(read_fd, 1) == b""
    os.close(read_fd)


def test_supervisor_rejects_non_pipe_payload_channel(monkeypatch, tmp_path):
    backend = _backend()
    path = tmp_path / "regular-file"
    path.write_bytes(b"")
    write_fd = os.open(path, os.O_WRONLY)
    stream = _Stream(write_fd)
    process = type("Process", (), {"stdin": stream})()
    monkeypatch.setattr("sandbox.execution_backend._worker_os_evidence_complete", lambda _evidence: True)

    with pytest.raises(SandboxUnavailable, match="not a write-only pipe"):
        backend._release_payload_after_admission(
            process, 99, {}, b"payload", worker_gate_ready=True
        )
    assert stream.closed

def test_worker_bootstrap_sets_dumpable_for_external_prelaunch_evidence():
    repo_root = Path(__file__).resolve().parents[1]
    code = r"""
import sys
sys.path.insert(0, sys.argv[1])
from sandbox.worker_bootstrap import _set_dumpable
assert _set_dumpable(1) == 1
print("WORKER_DUMPABLE_READBACK=PASS")
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", code, str(repo_root)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    assert "WORKER_DUMPABLE_READBACK=PASS" in result.stdout
