from __future__ import annotations

import errno
import json
import os
import socket
import subprocess
import sys
import struct
import threading
import time
from pathlib import Path

import pytest

from sandbox import systemd_tcb_daemon
from sandbox.systemd_tcb_client import SystemdTcbClient


class _FakeController:
    def __init__(self, **kwargs):
        self.kwargs = kwargs

    def recover_startup_orphans(self):
        return []

    def configure_startup_admission(self, recovery):
        self.startup_recovery = recovery

    def startup_admission_blockers(self, _run_id):
        return ()


def _config(**overrides):
    value = {
        "backend_uid": 61001,
        "backend_gid": 61001,
        "worker_uid": 65534,
        "worker_gid": 65534,
        "tcb_uid": 61002,
        "tcb_gid": 61002,
        "private_key_path": "/unused/private.key",
        "key_id": "test-key",
        "expected_public_key_fingerprint": "a" * 64,
        "state_dir": "/unused/state",
        "launcher_path": "/unused/launcher",
        "launcher_sha256": "b" * 64,
        "wal_anchor_socket": "/unused/anchor.sock",
    }
    value.update(overrides)
    return value


def test_tcb_client_acl_allows_backend_but_never_worker(monkeypatch):
    monkeypatch.setattr(systemd_tcb_daemon, "SystemdTcbController", _FakeController)
    daemon = systemd_tcb_daemon.SystemdTcbDaemon(
        _config(allowed_client_uids=[61001, 61003])
    )
    assert daemon.allowed_client_uids == {61001, 61003}
    assert daemon.worker_uid == 65534
    assert daemon.worker_uid not in daemon.allowed_client_uids
    assert daemon.controller.kwargs["worker_uid"] == 65534


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"allowed_client_uids": [61001, 65534]}, "worker UID"),
        ({"allowed_client_uids": [61003]}, "include the backend UID"),
        ({"allowed_client_uids": [61001, 61001]}, "duplicate"),
        ({"allowed_client_uids": [61001, True]}, "positive exact integers"),
        ({"allowed_client_uids": []}, "non-empty JSON array"),
        ({"allowed_client_uids": (61001,)}, "non-empty JSON array"),
    ],
)
def test_tcb_client_acl_rejects_invalid_or_worker_principals(
    monkeypatch, changes, message
):
    monkeypatch.setattr(systemd_tcb_daemon, "SystemdTcbController", _FakeController)
    with pytest.raises(ValueError, match=message):
        systemd_tcb_daemon.SystemdTcbDaemon(_config(**changes))


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"worker_uid": 61001}, "identities must be distinct"),
        ({"worker_gid": 61001}, "identities must be distinct"),
        ({"worker_uid": 0}, "worker_uid must be a positive exact integer"),
        ({"backend_uid": True}, "backend_uid must be a positive exact integer"),
    ],
)
def test_tcb_rejects_colliding_or_malformed_worker_identity(
    monkeypatch, changes, message
):
    monkeypatch.setattr(systemd_tcb_daemon, "SystemdTcbController", _FakeController)
    with pytest.raises(ValueError, match=message):
        systemd_tcb_daemon.SystemdTcbDaemon(_config(**changes))


@pytest.mark.skipif(not hasattr(socket, "SOCK_SEQPACKET"), reason="Linux AF_UNIX seqpacket required")
def test_tcb_client_control_socket_is_explicitly_noninheritable(tmp_path: Path):
    socket_path = tmp_path / "tcb-control.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.bind(str(socket_path))
    listener.listen(1)
    client = SystemdTcbClient(
        socket_path,
        expected_tcb_uid=os.getuid(),
        expected_public_key_fingerprint="c" * 64,
    )
    conn = None
    try:
        conn = client._connect()
        assert conn.type & socket.SOCK_SEQPACKET == socket.SOCK_SEQPACKET
        assert conn.get_inheritable() is False
    finally:
        if conn is not None:
            conn.close()
        listener.close()


def _rights(fd_values):
    import array
    return (
        socket.SOL_SOCKET,
        socket.SCM_RIGHTS,
        array.array("i", fd_values).tobytes(),
    )


def _assert_closed(fd):
    with pytest.raises(OSError):
        os.fstat(fd)


def test_tcb_client_received_cgroup_fd_is_noninheritable():
    from sandbox.systemd_tcb_client import _decode_single_fd_response

    read_fd, write_fd = os.pipe()
    try:
        result, received_fd = _decode_single_fd_response(
            b'{"ok":true}', [_rights([read_fd])], 0
        )
        assert result == {"ok": True}
        assert received_fd == read_fd
        assert os.get_inheritable(received_fd) is False
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_tcb_client_closes_all_received_fds_on_multiple_fd_response():
    from sandbox.systemd_tcb_client import TcbClientError, _decode_single_fd_response

    read_a, write_a = os.pipe()
    read_b, write_b = os.pipe()
    try:
        with pytest.raises(TcbClientError, match="exactly one cgroup FD"):
            _decode_single_fd_response(
                b'{"ok":true}', [_rights([read_a, read_b])], 0
            )
        _assert_closed(read_a)
        _assert_closed(read_b)
    finally:
        for fd in (read_a, write_a, read_b, write_b):
            try:
                os.close(fd)
            except OSError:
                pass


def test_tcb_client_closes_received_fd_on_truncated_response():
    from sandbox.systemd_tcb_client import TcbClientError, _decode_single_fd_response

    read_fd, write_fd = os.pipe()
    try:
        with pytest.raises(TcbClientError, match="truncated"):
            _decode_single_fd_response(
                b'{"ok":true}', [_rights([read_fd])], socket.MSG_CTRUNC
            )
        _assert_closed(read_fd)
    finally:
        for fd in (read_fd, write_fd):
            try:
                os.close(fd)
            except OSError:
                pass


def test_tcb_client_closes_received_fd_before_parsing_invalid_json():
    from sandbox.systemd_tcb_client import _decode_single_fd_response

    read_fd, write_fd = os.pipe()
    try:
        with pytest.raises(UnicodeDecodeError):
            _decode_single_fd_response(b"\xff", [_rights([read_fd])], 0)
        _assert_closed(read_fd)
    finally:
        for fd in (read_fd, write_fd):
            try:
                os.close(fd)
            except OSError:
                pass


def test_tcb_client_closes_received_fd_for_negative_enrollment_response():
    from sandbox.systemd_tcb_client import TcbClientError, _decode_single_fd_response

    read_fd, write_fd = os.pipe()
    try:
        with pytest.raises(TcbClientError, match="denied"):
            _decode_single_fd_response(
                b'{"ok":false,"error":"denied"}', [_rights([read_fd])], 0
            )
        _assert_closed(read_fd)
    finally:
        for fd in (read_fd, write_fd):
            try:
                os.close(fd)
            except OSError:
                pass


@pytest.mark.skipif(not hasattr(socket, "SOCK_SEQPACKET"), reason="Linux AF_UNIX seqpacket required")
def test_tcb_request_receive_has_a_finite_deadline():
    server, client = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    expected_peer = _peer_credentials(server)
    try:
        with pytest.raises(socket.timeout):
            systemd_tcb_daemon._receive_request_packet(
                server,
                expected_peer_credentials=expected_peer,
                timeout_seconds=0.02,
            )
        assert server.gettimeout() is None
    finally:
        server.close()
        client.close()


@pytest.mark.skipif(not hasattr(socket, "SOCK_SEQPACKET"), reason="Linux AF_UNIX seqpacket required")
def test_tcb_request_receive_rejects_truncated_seqpacket_prefix():
    server, client = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    expected_peer = _peer_credentials(server)
    try:
        client.send(b'{"op":"ping"}' + b" " * 256)
        with pytest.raises(ValueError, match="packet.*truncated"):
            systemd_tcb_daemon._receive_request_packet(
                server,
                expected_peer_credentials=expected_peer,
                timeout_seconds=1.0,
                max_packet_bytes=32,
            )
    finally:
        server.close()
        client.close()


def test_tcb_request_timeout_configuration_is_bounded(monkeypatch):
    monkeypatch.setattr(systemd_tcb_daemon, "SystemdTcbController", _FakeController)
    for value in (0, -1, 60.1, float("inf"), True, "5"):
        with pytest.raises(ValueError, match="request_timeout_seconds"):
            systemd_tcb_daemon.SystemdTcbDaemon(_config(request_timeout_seconds=value))


def _peer_credentials(conn: socket.socket) -> tuple[int, int, int]:
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", raw)


def _credentials_message(credentials: tuple[int, int, int]):
    return (
        socket.SOL_SOCKET,
        socket.SCM_CREDENTIALS,
        struct.pack("3i", *credentials),
    )


class _FakeRecvmsgSocket:
    def __init__(self, ancillary, *, packet=b'{"op":"ping"}', flags=0):
        self.ancillary = ancillary
        self.packet = packet
        self.flags = flags
        self.timeout = None

    def gettimeout(self):
        return self.timeout

    def settimeout(self, value):
        self.timeout = value

    def getsockopt(self, level, option):
        assert (level, option) == (socket.SOL_SOCKET, socket.SO_PASSCRED)
        return 1

    def recvmsg(self, _packet_bytes, _ancillary_bytes, _flags):
        return self.packet, self.ancillary, self.flags, None


@pytest.mark.parametrize(
    "ancillary, message",
    [
        ([], "exactly one SCM_CREDENTIALS"),
        (
            [_credentials_message((123, 456, 789)), _credentials_message((123, 456, 789))],
            "exactly one SCM_CREDENTIALS",
        ),
        ([_credentials_message((124, 456, 789))], "do not match"),
        (
            [
                _credentials_message((123, 456, 789)),
                (socket.SOL_SOCKET, 0x7FFF, b"unexpected"),
            ],
            "unexpected ancillary data type",
        ),
    ],
)
def test_tcb_request_receive_rejects_missing_duplicate_mismatched_and_unknown_ancillary(
    ancillary, message
):
    fake = _FakeRecvmsgSocket(ancillary)
    with pytest.raises(ValueError, match=message):
        systemd_tcb_daemon._receive_request_packet(
            fake,
            expected_peer_credentials=(123, 456, 789),
            timeout_seconds=1.0,
        )


def test_tcb_request_receive_closes_received_fd_on_credential_mismatch():
    read_fd, write_fd = os.pipe()
    received_fd = os.dup(read_fd)
    fake = _FakeRecvmsgSocket(
        [
            _rights([received_fd]),
            _credentials_message((124, 456, 789)),
        ]
    )
    try:
        with pytest.raises(ValueError, match="do not match"):
            systemd_tcb_daemon._receive_request_packet(
                fake,
                expected_peer_credentials=(123, 456, 789),
                timeout_seconds=1.0,
            )
        _assert_closed(received_fd)
    finally:
        for fd in (read_fd, write_fd, received_fd):
            try:
                os.close(fd)
            except OSError:
                pass


@pytest.mark.skipif(not hasattr(os, "fork"), reason="Linux process credential test required")
def test_tcb_rejects_request_from_process_that_inherits_connected_socket_fd():
    receiver, sender = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    expected_peer = _peer_credentials(receiver)
    child_pid = os.fork()
    if child_pid == 0:
        try:
            receiver.close()
            sender.send(b'{"op":"ping"}')
        finally:
            os._exit(0)
    sender.close()
    try:
        with pytest.raises(ValueError, match="do not match"):
            systemd_tcb_daemon._receive_request_packet(
                receiver,
                expected_peer_credentials=expected_peer,
                timeout_seconds=1.0,
            )
    finally:
        os.waitpid(child_pid, 0)
        receiver.close()


def test_tcb_passcred_is_inherited_by_accepted_unix_seqpacket_socket(tmp_path: Path):
    socket_path = tmp_path / "tcb-passcred.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    listener.bind(str(socket_path))
    listener.listen(1)
    client = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        client.connect(str(socket_path))
        accepted, _ = listener.accept()
        try:
            assert listener.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
            assert accepted.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
        finally:
            accepted.close()
    finally:
        client.close()
        listener.close()


def test_tcb_request_receive_accepts_exact_per_message_credentials():
    receiver, sender = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    expected_peer = _peer_credentials(receiver)
    try:
        sender.send(b'{"op":"ping"}')
        packet, received_fds = systemd_tcb_daemon._receive_request_packet(
            receiver,
            expected_peer_credentials=expected_peer,
            timeout_seconds=1.0,
        )
        assert packet == b'{"op":"ping"}'
        assert received_fds == []
    finally:
        receiver.close()
        sender.close()


class _PingController:
    tcb_authority_present = True
    _runs = {}
    expected_public_key_fingerprint = "a" * 64

    @staticmethod
    def policy_binding():
        return {"test": True}



@pytest.mark.skipif(not hasattr(os, "pidfd_open"), reason="Linux pidfd_open required")
def test_tcb_operation_capabilities_are_bound_to_peer_and_operation():
    daemon = systemd_tcb_daemon.SystemdTcbDaemon.__new__(
        systemd_tcb_daemon.SystemdTcbDaemon
    )
    daemon._operation_capabilities = {}
    peer = (os.getpid(), os.getuid(), os.getgid())
    pidfd = os.pidfd_open(peer[0], 0)
    start_time = daemon._process_start_time(peer[0])
    tokens = daemon._register_operation_capabilities(
        "run-" + "a" * 24, peer, pidfd, start_time, "TEST_PIDFD"
    )
    record_id = "run-" + "a" * 24
    try:
        assert daemon._authorize_run_operation(
            peer, record_id, "verify_prelaunch",
            {"capability": tokens["verify_prelaunch"]},
        )
        assert not daemon._authorize_run_operation(
            peer, record_id, "finalize",
            {"capability": tokens["verify_prelaunch"]},
        )
        assert not daemon._authorize_run_operation(
            (peer[0] + 1, peer[1], peer[2]), record_id, "verify_prelaunch",
            {"capability": tokens["verify_prelaunch"]},
        )
        assert not daemon._authorize_run_operation(
            peer, record_id, "abort", {"capability": "0" * 64}
        )
    finally:
        daemon._revoke_operation_capabilities(record_id)
        assert record_id not in daemon._operation_capabilities
        with pytest.raises(OSError):
            os.fstat(pidfd)


@pytest.mark.skipif(not hasattr(os, "pidfd_open"), reason="Linux pidfd_open required")
def test_tcb_operation_capability_is_rejected_after_owner_process_exit():
    daemon = systemd_tcb_daemon.SystemdTcbDaemon.__new__(
        systemd_tcb_daemon.SystemdTcbDaemon
    )
    daemon._operation_capabilities = {}
    child = os.fork()
    if child == 0:
        time.sleep(0.5)
        os._exit(0)
    pidfd = os.pidfd_open(child, 0)
    peer = (child, os.getuid(), os.getgid())
    tokens = daemon._register_operation_capabilities(
        "run-" + "b" * 24, peer, pidfd, daemon._process_start_time(child), "TEST_PIDFD"
    )
    try:
        os.waitpid(child, 0)
        assert not daemon._authorize_run_operation(
            peer, "run-" + "b" * 24, "finalize",
            {"capability": tokens["finalize"]},
        )
    finally:
        daemon._revoke_operation_capabilities("run-" + "b" * 24)


def test_recovered_capabilities_wait_for_fresh_authenticated_reconnect(monkeypatch):
    from types import SimpleNamespace
    import hashlib

    daemon = systemd_tcb_daemon.SystemdTcbDaemon.__new__(
        systemd_tcb_daemon.SystemdTcbDaemon
    )
    daemon._operation_capabilities = {}
    pid = os.getpid()
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    run_id = "run-" + "7" * 24
    tokens = {
        "verify_prelaunch": "1" * 64,
        "finalize": "2" * 64,
        "abort": "3" * 64,
    }
    hashes = {
        name: hashlib.sha256(token.encode("ascii")).hexdigest()
        for name, token in tokens.items()
    }
    identity = SimpleNamespace(
        run_id=run_id,
        backend_pid=pid,
        backend_uid=os.getuid(),
        backend_gid=os.getgid(),
        backend_start_time=daemon._process_start_time(pid),
        backend_boot_id=boot_id,
    )
    handle = SimpleNamespace(identity=identity, operation_capability_hashes=hashes)
    daemon.controller = SimpleNamespace(
        _runs={run_id: handle},
        _current_boot_id=lambda: boot_id,
    )
    daemon.startup_recovery = [{"run_id": run_id, "status": "ADOPTED_LIVE_OWNER"}]

    def forbidden_pidfd_open(*_args, **_kwargs):
        raise AssertionError("recovery must not bind a saved numeric PID")

    monkeypatch.setattr(os, "pidfd_open", forbidden_pidfd_open)
    daemon._restore_recovered_operation_capabilities()

    assert daemon.startup_recovery[0]["status"] == "CAPABILITY_REBIND_PENDING"
    assert "SO_PEERPIDFD" in daemon.startup_recovery[0]["reason"]
    assert run_id not in daemon._operation_capabilities


def test_pending_rebind_is_autonomously_reaped_by_tcb_without_backend_capability(monkeypatch):
    from types import SimpleNamespace

    daemon = systemd_tcb_daemon.SystemdTcbDaemon.__new__(
        systemd_tcb_daemon.SystemdTcbDaemon
    )
    run_id = "run-" + "9" * 24
    identity = SimpleNamespace(run_id=run_id)
    handle = SimpleNamespace(identity=identity)
    calls = []

    class Controller:
        def __init__(self):
            self._runs = {run_id: handle}
            self.expected_public_key_fingerprint = "a" * 64

        def stop_exact_invocation(self, received, timeout):
            assert received is identity
            assert timeout == 8.0
            calls.append("stop")

        def observe_after_stop(self, received):
            assert received is identity
            calls.append("observe")
            return object()

        def attest_after_stop(self, received, observation):
            assert received is identity
            calls.append("attest")
            return SimpleNamespace(
                enrollment_signature=object(),
                observation_signature=object(),
                public_key=b"public",
                key_id="test-key",
            )

        def close_run(self, received):
            assert received is handle
            calls.append("close")
            self._runs.pop(run_id)

        def configure_startup_admission(self, recovery):
            calls.append(("admission", recovery[0]["status"]))

    daemon.controller = Controller()
    daemon.startup_recovery = [{
        "run_id": run_id,
        "status": "CAPABILITY_REBIND_PENDING",
    }]
    daemon._operation_capabilities = {}
    daemon._pending_reap_retry_at = {}
    monkeypatch.setattr(
        systemd_tcb_daemon,
        "evaluate_run_envelope",
        lambda *_args, **_kwargs: SimpleNamespace(
            verified=False, status="QUARANTINED",
            code="ERR_OOM_EVIDENCE_UNKNOWN",
        ),
    )

    daemon._reap_pending_recoveries()

    assert calls[:4] == ["stop", "observe", "attest", "close"]
    assert daemon.startup_recovery[0]["status"] == "TERMINATED_ORPHAN_INCOMPLETE"
    assert "QUARANTINED:ERR_OOM_EVIDENCE_UNKNOWN" in daemon.startup_recovery[0]["reason"]
    assert not daemon._pending_reap_retry_at


def test_pending_rebind_reaper_retries_without_restoring_peer_capability():
    from types import SimpleNamespace

    daemon = systemd_tcb_daemon.SystemdTcbDaemon.__new__(
        systemd_tcb_daemon.SystemdTcbDaemon
    )
    run_id = "run-" + "e" * 24
    handle = SimpleNamespace(identity=SimpleNamespace(run_id=run_id))

    class Controller:
        def __init__(self):
            self._runs = {run_id: handle}

        def stop_exact_invocation(self, *_args):
            raise RuntimeError("temporary systemd failure")

    daemon.controller = Controller()
    daemon.startup_recovery = [{
        "run_id": run_id,
        "status": "CAPABILITY_REBIND_PENDING",
    }]
    daemon._pending_reap_retry_at = {}
    daemon._reap_pending_recoveries()

    assert daemon.startup_recovery[0]["status"] == "CAPABILITY_REBIND_PENDING"
    assert "temporary systemd failure" in daemon.startup_recovery[0]["reason"]
    assert daemon._pending_reap_retry_at[run_id] > time.monotonic()


def test_recovered_capability_rebind_rejects_different_boot_epoch():
    from types import SimpleNamespace

    daemon = systemd_tcb_daemon.SystemdTcbDaemon.__new__(
        systemd_tcb_daemon.SystemdTcbDaemon
    )
    daemon._operation_capabilities = {}
    run_id = "run-" + "8" * 24
    identity = SimpleNamespace(
        run_id=run_id,
        backend_pid=os.getpid(),
        backend_uid=os.getuid(),
        backend_gid=os.getgid(),
        backend_start_time=daemon._process_start_time(os.getpid()),
        backend_boot_id="00000000-0000-0000-0000-000000000000",
    )
    handle = SimpleNamespace(
        identity=identity,
        operation_capability_hashes={
            "verify_prelaunch": "1" * 64,
            "finalize": "2" * 64,
            "abort": "3" * 64,
        },
    )
    daemon.controller = SimpleNamespace(
        _runs={run_id: handle},
        _current_boot_id=lambda: "11111111-2222-3333-4444-555555555555",
    )
    daemon.startup_recovery = [{"run_id": run_id, "status": "ADOPTED_LIVE_OWNER"}]

    daemon._restore_recovered_operation_capabilities()

    assert daemon.startup_recovery[0]["status"] == "CAPABILITY_REBIND_BLOCKED"
    assert run_id not in daemon._operation_capabilities


def test_remote_tcb_run_never_renders_operation_secrets_in_repr():
    from sandbox.systemd_tcb_client import RemoteTcbRun
    from types import SimpleNamespace

    identity = SimpleNamespace(run_id="run-" + "c" * 24)
    run = RemoteTcbRun(
        identity=identity,
        enrollment_signature={},
        leaf_fd=-1,
        leaf_path=Path("/unused"),
        public_key_fingerprint="d" * 64,
        worker_uid=65534,
        worker_gid=65534,
        verify_prelaunch_capability="1" * 64,
        finalize_capability="2" * 64,
        abort_capability="3" * 64,
    )
    rendered = repr(run)
    assert "111111" not in rendered
    assert "222222" not in rendered
    assert "333333" not in rendered







def test_tcb_peer_identity_is_pinned_to_noninheritable_pidfd():
    daemon = systemd_tcb_daemon.SystemdTcbDaemon.__new__(
        systemd_tcb_daemon.SystemdTcbDaemon
    )
    peer_socket, client_socket = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    pidfd = -1
    try:
        peer = _peer_credentials(peer_socket)
        pidfd, start_time, source = daemon._pin_peer_pidfd(peer_socket, peer)
        assert start_time == daemon._process_start_time(peer[0])
        assert daemon._pidfd_alive(pidfd)
        assert os.get_inheritable(pidfd) is False
        assert source == "SO_PEERPIDFD"
    finally:
        if pidfd >= 0:
            os.close(pidfd)
        peer_socket.close()
        client_socket.close()


def test_tcb_peer_pidfd_fails_closed_without_so_peerpidfd(monkeypatch):
    daemon = systemd_tcb_daemon.SystemdTcbDaemon.__new__(
        systemd_tcb_daemon.SystemdTcbDaemon
    )
    peer = (os.getpid(), os.getuid(), os.getgid())

    class UnsupportedPeerPidfd:
        def getsockopt(self, level, option, length):
            assert level == socket.SOL_SOCKET
            assert option == systemd_tcb_daemon._SO_PEERPIDFD
            raise OSError(errno.ENOPROTOOPT, "unsupported")

    def forbidden_pidfd_open(*_args, **_kwargs):
        raise AssertionError("unsafe pidfd_open fallback must not be attempted")

    monkeypatch.setattr(os, "pidfd_open", forbidden_pidfd_open)
    with pytest.raises(RuntimeError, match="SO_PEERPIDFD is unsupported"):
        daemon._pin_peer_pidfd(UnsupportedPeerPidfd(), peer)


@pytest.mark.parametrize(
    ("error_number", "message"),
    [
        (errno.EINVAL, "SO_PEERPIDFD rejected the option or descriptor length"),
        (errno.ESRCH, "SO_PEERPIDFD peer exited before identity pinning"),
    ],
)
def test_tcb_peer_pidfd_classifies_invalid_option_and_exited_peer(
    error_number, message
):
    daemon = systemd_tcb_daemon.SystemdTcbDaemon.__new__(
        systemd_tcb_daemon.SystemdTcbDaemon
    )
    peer = (os.getpid(), os.getuid(), os.getgid())

    class FailedPeerPidfd:
        def getsockopt(self, level, option, length):
            assert level == socket.SOL_SOCKET
            assert option == systemd_tcb_daemon._SO_PEERPIDFD
            raise OSError(error_number, "kernel rejected peer pidfd query")

    with pytest.raises(RuntimeError, match=message):
        daemon._pin_peer_pidfd(FailedPeerPidfd(), peer)


@pytest.mark.skipif(not hasattr(os, "pidfd_open"), reason="Linux pidfd_open required")
@pytest.mark.parametrize(
    "fdinfo_text",
    [
        "pos:\t0\nflags:\t02000002\nPid:\t999999\n",
        "pos:\t0\nflags:\t02000002\n",
        "pos:\t0\nflags:\t02000002\nPid:\n",
        "pos:\t0\nflags:\t02000002\nPid:\t{pid}\nPid:\t{pid}\n",
        "pos:\t0\nflags:\t02000002\nPid:\t0\n",
        "pos:\t0\nflags:\t02000002\nPid:\t-1\n",
        "pos:\t0\nflags:\t02000002\nPid:\t0{pid}\n",
    ],
    ids=["wrong-pid", "missing-pid", "malformed-pid", "duplicate-pid", "zero-pid", "negative-pid", "leading-zero-pid"],
)
def test_tcb_peer_pidfd_fdinfo_mismatch_fails_closed_and_closes_fd(
    monkeypatch, fdinfo_text
):
    daemon = systemd_tcb_daemon.SystemdTcbDaemon.__new__(
        systemd_tcb_daemon.SystemdTcbDaemon
    )
    peer_socket, client_socket = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    original_read_text = Path.read_text
    observed_pidfd = []

    def read_text(path, *args, **kwargs):
        path_text = str(path)
        if path_text.startswith("/proc/self/fdinfo/"):
            observed_pidfd.append(int(path_text.rsplit("/", 1)[1]))
            rendered = fdinfo_text.format(pid=os.getpid() + 1)
            return rendered
        return original_read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read_text)
    try:
        peer = _peer_credentials(peer_socket)
        with pytest.raises(RuntimeError, match="fdinfo"):
            daemon._pin_peer_pidfd(peer_socket, peer)
        assert len(observed_pidfd) == 1
        with pytest.raises(OSError) as exc_info:
            os.fstat(observed_pidfd[0])
        assert exc_info.value.errno == errno.EBADF
    finally:
        peer_socket.close()
        client_socket.close()


def test_tcb_handler_denies_same_uid_run_operation_without_capability(monkeypatch):
    class Controller:
        tcb_authority_present = True
        expected_public_key_fingerprint = "a" * 64
        _runs = {"run-" + "d" * 24: object()}
        mutation_count = 0

        @staticmethod
        def policy_binding():
            return {}

        def verify_prelaunch_policy(self, _handle):
            self.mutation_count += 1
            return {"verified": True}

    daemon = systemd_tcb_daemon.SystemdTcbDaemon.__new__(
        systemd_tcb_daemon.SystemdTcbDaemon
    )
    daemon.backend_gid = os.getgid()
    daemon.allowed_client_uids = {os.getuid()}
    daemon.controller = Controller()
    daemon._operation_capabilities = {}
    daemon.startup_recovery = ()
    peer = (os.getpid(), os.getuid(), os.getgid())
    pidfd = os.pidfd_open(peer[0], 0)
    daemon._register_operation_capabilities(
        "run-" + "d" * 24,
        peer,
        pidfd,
        daemon._process_start_time(peer[0]),
        "TEST_PIDFD",
    )
    replies = []
    monkeypatch.setattr(
        systemd_tcb_daemon, "_send", lambda _conn, payload, **_kwargs: replies.append(payload)
    )
    try:
        daemon._handle_packet(
            object(),
            peer,
            json.dumps({"op": "verify_prelaunch", "run_id": "run-" + "d" * 24}).encode(),
            [],
        )
        assert replies[-1]["error"] == "TCB_OPERATION_CAPABILITY_DENIED"
        assert daemon.controller.mutation_count == 0
    finally:
        daemon._revoke_operation_capabilities("run-" + "d" * 24)


def test_tcb_ping_exposes_health_but_not_run_or_recovery_inventory(monkeypatch):
    daemon = systemd_tcb_daemon.SystemdTcbDaemon.__new__(
        systemd_tcb_daemon.SystemdTcbDaemon
    )
    daemon.backend_gid = os.getgid()
    daemon.allowed_client_uids = {os.getuid()}
    daemon.controller = _PingController()
    daemon.startup_recovery = []
    replies = []
    monkeypatch.setattr(
        systemd_tcb_daemon, "_send", lambda _conn, payload, **_kwargs: replies.append(payload)
    )
    owner = (os.getpid(), os.getuid(), os.getgid())
    daemon._handle_packet(object(), owner, b'{"op":"ping"}', [])
    assert replies[-1] == {
        "ok": True,
        "tcb_authority_present": True,
        "startup_recovery_complete": True,
        "public_key_fingerprint": "a" * 64,
    }
    assert "active_run_ids" not in replies[-1]
    assert "startup_recovery" not in replies[-1]
    assert "enrollment_admission_blockers" not in replies[-1]


def test_tcb_policy_binding_is_a_separate_authenticated_operation(monkeypatch):
    daemon = systemd_tcb_daemon.SystemdTcbDaemon.__new__(
        systemd_tcb_daemon.SystemdTcbDaemon
    )
    daemon.backend_gid = os.getgid()
    daemon.allowed_client_uids = {os.getuid()}
    daemon.controller = _PingController()
    replies = []
    monkeypatch.setattr(
        systemd_tcb_daemon, "_send", lambda _conn, payload, **_kwargs: replies.append(payload)
    )
    owner = (os.getpid(), os.getuid(), os.getgid())
    daemon._handle_packet(object(), owner, b'{"op":"policy_binding"}', [])
    assert replies[-1] == {"ok": True, "policy_binding": {"test": True}}



def _start_selector_daemon(tmp_path: Path, *, max_connections=8, timeout=1.0):
    socket_path = tmp_path / "tcb-selector.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    listener.bind(str(socket_path))
    listener.listen(max_connections)

    daemon = systemd_tcb_daemon.SystemdTcbDaemon.__new__(
        systemd_tcb_daemon.SystemdTcbDaemon
    )
    daemon.backend_gid = os.getgid()
    daemon.allowed_client_uids = {os.getuid()}
    daemon.request_timeout_seconds = timeout
    daemon.first_record_timeout_seconds = timeout
    daemon.max_active_connections = max_connections
    daemon.max_pending_connections_per_pid = 1
    daemon.max_reserved_authenticated_connections = 2
    daemon.max_request_bytes = 4096
    daemon._operation_capabilities = {}
    daemon.controller = _PingController()
    daemon.startup_recovery = ()

    stop_event = threading.Event()
    thread = threading.Thread(
        target=daemon._serve_connections,
        args=(listener,),
        kwargs={"stop_event": stop_event},
        daemon=True,
    )
    thread.start()
    return socket_path, listener, daemon, stop_event, thread


def _spawn_idle_client(
    socket_path: Path, hold_seconds: float = 2.0, *, wait_for_server_close: bool = False
):
    code = (
        "import socket,sys,time; "
        "s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET); "
        "s.connect(sys.argv[1]); "
        + (
            "data=s.recv(1); sys.exit(0 if data == b'' else 3)"
            if wait_for_server_close
            else "time.sleep(float(sys.argv[2]))"
        )
    )
    return subprocess.Popen(
        [sys.executable, "-c", code, str(socket_path), str(hold_seconds)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _connect_seqpacket(socket_path: Path):
    client = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    client.settimeout(1.0)
    client.connect(str(socket_path))
    return client


def _stop_selector_daemon(listener, stop_event, thread):
    stop_event.set()
    thread.join(timeout=1.0)
    listener.close()
    assert not thread.is_alive(), "selector daemon did not stop cleanly"


def test_tcb_selector_does_not_let_idle_peers_starve_a_valid_request(tmp_path: Path):
    socket_path, listener, _daemon, stop_event, thread = _start_selector_daemon(
        tmp_path, max_connections=4, timeout=2.0
    )
    idle_processes = []
    valid = None
    try:
        idle_processes = [_spawn_idle_client(socket_path), _spawn_idle_client(socket_path)]
        time.sleep(0.05)
        valid = _connect_seqpacket(socket_path)
        started = time.monotonic()
        valid.send(b'{"op":"ping"}')
        response = json.loads(valid.recv(65536).decode("utf-8"))
        elapsed = time.monotonic() - started
        assert response["ok"] is True
        assert elapsed < 0.5, f"idle clients delayed the readable request for {elapsed:.3f}s"
    finally:
        if valid is not None:
            valid.close()
        for process in idle_processes:
            process.terminate()
            process.wait(timeout=2)
        _stop_selector_daemon(listener, stop_event, thread)


def test_tcb_selector_expires_idle_connection_at_absolute_first_record_deadline(tmp_path: Path):
    socket_path, listener, _daemon, stop_event, thread = _start_selector_daemon(
        tmp_path, max_connections=2, timeout=0.15
    )
    idle_process = _spawn_idle_client(
        socket_path, wait_for_server_close=True
    )
    try:
        # EOF is observed by the peer only when the daemon enforces its
        # first-record deadline and closes the not-yet-authenticated socket.
        assert idle_process.wait(timeout=0.6) == 0
    finally:
        if idle_process.poll() is None:
            idle_process.terminate()
            idle_process.wait(timeout=2)
        _stop_selector_daemon(listener, stop_event, thread)


def test_tcb_selector_rejects_connections_above_active_limit(tmp_path: Path):
    socket_path, listener, _daemon, stop_event, thread = _start_selector_daemon(
        tmp_path, max_connections=1, timeout=1.0
    )
    idle_process = _spawn_idle_client(socket_path)
    excess = None
    try:
        time.sleep(0.05)
        excess = _connect_seqpacket(socket_path)
        try:
            excess.send(b'{"op":"ping"}')
            try:
                response = excess.recv(1)
            except ConnectionResetError:
                response = b""
            assert response == b""
        except (BrokenPipeError, ConnectionResetError):
            pass
    finally:
        if excess is not None:
            excess.close()
        idle_process.terminate()
        idle_process.wait(timeout=2)
        _stop_selector_daemon(listener, stop_event, thread)


def test_tcb_selector_treats_empty_record_as_terminal(tmp_path: Path):
    socket_path, listener, _daemon, stop_event, thread = _start_selector_daemon(
        tmp_path, max_connections=2, timeout=1.0
    )
    client = None
    try:
        client = _connect_seqpacket(socket_path)
        client.send(b"")
        assert client.recv(1) == b""
    finally:
        if client is not None:
            client.close()
        _stop_selector_daemon(listener, stop_event, thread)


def test_tcb_selector_serializes_request_handlers_without_worker_threads(tmp_path: Path):
    socket_path, listener, daemon, stop_event, thread = _start_selector_daemon(
        tmp_path, max_connections=4, timeout=2.0
    )
    active = 0
    max_active = 0
    gate = threading.Lock()

    def tracked_handler(conn, peer, packet, fds):
        nonlocal active, max_active
        with gate:
            active += 1
            max_active = max(max_active, active)
        try:
            time.sleep(0.05)
            systemd_tcb_daemon._send(conn, {"ok": True})
        finally:
            with gate:
                active -= 1

    daemon.max_pending_connections_per_pid = 3
    daemon._handle_packet = tracked_handler
    clients = []
    replies = []

    def client_request():
        client = _connect_seqpacket(socket_path)
        clients.append(client)
        client.send(b'{"op":"ping"}')
        replies.append(client.recv(1024))
        client.close()

    workers = [threading.Thread(target=client_request) for _ in range(3)]
    try:
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=2.0)
        assert all(not worker.is_alive() for worker in workers)
        assert len(replies) == 3
        assert max_active == 1
    finally:
        for client in clients:
            client.close()
        _stop_selector_daemon(listener, stop_event, thread)




def test_tcb_first_record_timeout_and_request_size_are_tightly_bounded(monkeypatch):
    monkeypatch.setattr(systemd_tcb_daemon, "SystemdTcbController", _FakeController)
    config = _config()
    config["first_record_timeout_seconds"] = 0.5
    config["max_request_bytes"] = 16 * 1024
    daemon = systemd_tcb_daemon.SystemdTcbDaemon(config)
    assert daemon.first_record_timeout_seconds == 0.5
    assert daemon.max_request_bytes == 16 * 1024
    for invalid in (0, 0.01, 2.01, True, "0.5"):
        config = _config()
        config["first_record_timeout_seconds"] = invalid
        with pytest.raises(ValueError, match="first_record_timeout_seconds"):
            systemd_tcb_daemon.SystemdTcbDaemon(config)
    for invalid in (0, -1, 64 * 1024 + 1, True, "4096"):
        config = _config()
        config["max_request_bytes"] = invalid
        with pytest.raises(ValueError, match="max_request_bytes"):
            systemd_tcb_daemon.SystemdTcbDaemon(config)


@pytest.mark.skipif(not hasattr(os, "pidfd_open"), reason="Linux pidfd_open required")
def test_registered_owner_uses_reserved_slot_when_regular_pool_is_full(tmp_path: Path):
    socket_path, listener, daemon, stop_event, thread = _start_selector_daemon(
        tmp_path, max_connections=2, timeout=0.5
    )
    daemon.max_reserved_authenticated_connections = 1
    owner = (os.getpid(), os.getuid(), os.getgid())
    run_id = "run-" + "9" * 24
    pidfd = os.pidfd_open(owner[0], 0)
    daemon._register_operation_capabilities(
        run_id, owner, pidfd, daemon._process_start_time(owner[0]), "TEST_PIDFD"
    )
    daemon.controller._runs = {run_id: object()}
    idle_processes = []
    client = None
    try:
        idle_processes = [_spawn_idle_client(socket_path), _spawn_idle_client(socket_path)]
        time.sleep(0.08)
        client = _connect_seqpacket(socket_path)
        client.send(b'{"op":"ping"}')
        response = json.loads(client.recv(65536).decode("utf-8"))
        assert response["ok"] is True
        assert "active_run_ids" not in response
        assert "startup_recovery" not in response
    finally:
        if client is not None:
            client.close()
        for process in idle_processes:
            process.terminate()
            process.wait(timeout=2)
        daemon._revoke_operation_capabilities(run_id)
        _stop_selector_daemon(listener, stop_event, thread)


def test_tcb_selector_limits_pending_connections_per_process(tmp_path: Path):
    socket_path, listener, _daemon, stop_event, thread = _start_selector_daemon(
        tmp_path, max_connections=4, timeout=0.5
    )
    first = second = None
    try:
        first = _connect_seqpacket(socket_path)
        time.sleep(0.05)
        second = _connect_seqpacket(socket_path)
        try:
            second.send(b'{"op":"ping"}')
        except (BrokenPipeError, ConnectionResetError):
            rejected = True
        else:
            try:
                reply = second.recv(1)
            except ConnectionResetError:
                reply = b""
            rejected = reply == b""
        assert rejected, "second pending connection from the same PID was not rejected"
    finally:
        for client in (first, second):
            if client is not None:
                client.close()
        _stop_selector_daemon(listener, stop_event, thread)



def test_tcb_config_bounds_active_connections_and_request_size(monkeypatch):
    monkeypatch.setattr(systemd_tcb_daemon, "SystemdTcbController", _FakeController)
    for value in (0, -1, 257, True, "32"):
        with pytest.raises(ValueError, match="max_active_connections"):
            systemd_tcb_daemon.SystemdTcbDaemon(_config(max_active_connections=value))
    for value in (0, -1, 64 * 1024 + 1, True, "1024"):
        with pytest.raises(ValueError, match="max_request_bytes"):
            systemd_tcb_daemon.SystemdTcbDaemon(_config(max_request_bytes=value))
