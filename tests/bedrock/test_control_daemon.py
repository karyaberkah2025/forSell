import pytest

from forsell_control.control_daemon import ControlError, parse_request, valid_run_id


def test_run_id_is_fixed_width_lowercase_hex():
    assert valid_run_id("run-0123456789abcdef01234567")
    assert not valid_run_id("run-0123456789abcdef0123456G")
    assert not valid_run_id("../etc/passwd")


def test_start_request_defaults_to_ping():
    assert parse_request(b'{"op":"start"}\n') == {"op": "start", "capabilities": ["ping"]}


def test_control_protocol_rejects_unknown_capability():
    with pytest.raises(ControlError, match="capability"):
        parse_request(b'{"op":"start","capabilities":["read_file"]}\n')


def test_control_protocol_rejects_duplicate_json_keys():
    with pytest.raises(ControlError, match="strict JSON"):
        parse_request(b'{"op":"start","op":"stop"}\n')


def test_control_protocol_rejects_unknown_fields():
    with pytest.raises(ControlError, match="unknown"):
        parse_request(b'{"op":"start","capabilities":["ping"],"shell":"true"}\n')


def test_status_requires_valid_run_id():
    with pytest.raises(ControlError, match="run_id"):
        parse_request(b'{"op":"status","run_id":"../../tmp"}\n')

import socket
import threading
from types import SimpleNamespace

from forsell_control import control_daemon


def test_start_request_cannot_choose_its_own_run_id():
    with pytest.raises(ControlError, match="unknown start fields"):
        parse_request(b'{"op":"start","run_id":"run-0123456789abcdef01234567"}\\n')


def test_read_request_accepts_one_bounded_frame():
    left, right = socket.socketpair()
    try:
        right.sendall(b'{"op":"start"}\\n')
        assert control_daemon._read_request(left) == b'{"op":"start"}\\n'
    finally:
        left.close()
        right.close()


def test_read_request_rejects_multiple_frames_on_one_connection():
    left, right = socket.socketpair()
    try:
        right.sendall(b'{"op":"start"}\\n{"op":"stop"}\\n')
        with pytest.raises(ControlError, match="multiple requests"):
            control_daemon._read_request(left)
    finally:
        left.close()
        right.close()


def test_control_enforces_active_uid_pool_limit():
    monitor = SimpleNamespace(state={"run-" + "a" * 24: "RUNNING"})
    control = control_daemon.BedRockControl(
        monitor=monitor,
        verifier=object(),
        driver=object(),
        policy_digest="a" * 64,
        timeout=60,
        max_active_runs=1,
    )
    with pytest.raises(ControlError, match="UID pool is full"):
        control.start(["ping"])


def test_control_rejects_capacity_above_bedrock_uid_pool():
    with pytest.raises(ValueError, match="max_active_runs"):
        control_daemon.BedRockControl(
            monitor=SimpleNamespace(state={}),
            verifier=object(),
            driver=object(),
            policy_digest="a" * 64,
            timeout=60,
            max_active_runs=129,
        )


def test_bedrock_guest_channel_receives_the_run_uid_for_peer_validation(monkeypatch):
    observed = {}
    class FakeMonitor:
        def __init__(self):
            self.state = {}
            self.epoch = 1
        def admit_certified(self, run_id, _cert):
            self.state[run_id] = "ADMITTED"
        def start(self, run_id):
            self.state[run_id] = "RUNNING"
        def finish(self, run_id):
            self.state[run_id] = "DESTROYED"

    class FakeVerifier:
        def issue(self, run_id, capabilities, policy_digest, epoch):
            return (run_id, tuple(capabilities), policy_digest, epoch)

    class FakeDriver:
        def run_uid(self, _run_id):
            return 61007
        def sock_path(self, run_id):
            return "/tmp/" + run_id + ".sock"
        def log_exceeded(self, _run_id):
            return False
        def list(self):
            return set()

    def fake_serve(path, broker, *, timeout, watch, expect_uid):
        observed.update(path=path, timeout=timeout, expect_uid=expect_uid)
        return "EOF"

    monkeypatch.setattr(control_daemon, "serve", fake_serve)
    monitor = FakeMonitor()
    control = control_daemon.BedRockControl(
        monitor, FakeVerifier(), FakeDriver(), "a" * 64, 10
    )
    result = control.start(["ping"])
    thread = control.runs[result["run_id"]]["thread"]
    thread.join(timeout=2)
    assert not thread.is_alive()
    assert observed["expect_uid"] == 61007
    assert observed["path"] == "/tmp/" + result["run_id"] + ".sock"
