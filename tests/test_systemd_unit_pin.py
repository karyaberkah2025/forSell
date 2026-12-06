from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

# Bind only after the production dependency is available. Keeping this in an
# autouse fixture makes every D-Bus case visible in pytest collection.
HeaderFields = None
MessageType = None
pinmod = None


@pytest.fixture(autouse=True)
def require_real_jeepney():
    pytest.importorskip(
        "jeepney",
        reason="real Jeepney 0.9.0 from requirements-tcb-dbus.txt unavailable; D-Bus case NOT_RUN",
    )
    from jeepney import HeaderFields, MessageType
    import sandbox.systemd_unit_pin as pinmod
    globals().update({
        "HeaderFields": HeaderFields,
        "MessageType": MessageType,
        "pinmod": pinmod,
    })


UNIT = "frontier-run@run-" + "a" * 24 + ".service"
UNIT_PATH = "/org/freedesktop/systemd1/unit/frontier_2drun_40run_2d" + "a" * 24 + "_2eservice"
JOB_PATH = "/org/freedesktop/systemd1/job/77"


class FakeConnection:
    def __init__(self):
        self.calls = []
        self.closed = False
        self.get_unit_error_name = None
        self.owner_values = [":1.0"]
        self.owner_index = 0
        self.signal_queue = None
        self.signal = None
        self.start_signal = None
        self.get_properties = {
            "ActiveState": "inactive",
            "InvocationID": "b" * 32,
            "ControlGroup": "/system.slice/" + UNIT,
            "Result": "success",
        }
        self.signals = []

    def _owner(self):
        index = min(self.owner_index, len(self.owner_values) - 1)
        self.owner_index += 1
        return self.owner_values[index]

    def send_and_get_reply(self, message, timeout=None):
        address, method, signature, body = message
        self.calls.append((address, method, signature, body, timeout))
        if method == "GetNameOwner":
            payload = (self._owner(),)
        elif method == "LoadUnit":
            payload = (UNIT_PATH,)
        elif method == "GetUnit":
            if self.get_unit_error_name:
                return SimpleNamespace(
                    header=SimpleNamespace(
                        message_type=MessageType.error,
                        fields={HeaderFields.error_name: self.get_unit_error_name},
                    ),
                    body=(),
                )
            payload = (UNIT_PATH,)
        elif method == "StartUnit":
            if self.start_signal is not None and self.signal_queue is not None:
                self.signal_queue.append(self.start_signal)
                self.start_signal = None
            payload = (JOB_PATH,)
        elif method == "Get":
            payload = (("s", self.get_properties.get(body[1], "")),)
        elif method == "StopUnit":
            if self.signal is not None and self.signal_queue is not None:
                self.signal_queue.append(self.signal)
                self.signal = None
            payload = (JOB_PATH,)
        else:
            payload = ()
        return SimpleNamespace(
            header=SimpleNamespace(message_type=MessageType.method_return),
            body=payload,
        )

    @contextmanager
    def filter(self, _rule, queue=None):
        self.signal_queue = queue if queue is not None else deque()
        try:
            yield self.signal_queue
        finally:
            self.signal_queue = None

    def recv_until_filtered(self, queue, timeout=None):
        # Match Jeepney 0.9: this method returns and removes the next queued
        # message. Tests can also model a signal that arrives after the reply.
        if queue:
            return queue.popleft()
        if self.signals:
            return self.signals.pop(0)
        raise AssertionError("test attempted to block without a queued signal")

    def close(self):
        self.closed = True


def install_fakes(monkeypatch):
    connection = FakeConnection()
    monkeypatch.setattr(pinmod, "open_dbus_connection", lambda bus: connection)
    monkeypatch.setattr(
        pinmod, "DBusAddress",
        lambda path, bus_name, interface: (path, bus_name, interface),
    )
    monkeypatch.setattr(
        pinmod, "new_method_call",
        lambda address, method, signature="", body=(): (address, method, signature, body),
    )

    class FakeMatchRule:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            self.arg_conditions = []

        def add_arg_condition(self, argno, value):
            self.arg_conditions.append((argno, value))

        def serialise(self):
            return "test-match-rule"

    monkeypatch.setattr(pinmod, "MatchRule", FakeMatchRule)
    return connection


def signal(sender=":1.0", body=None):
    return SimpleNamespace(
        header=SimpleNamespace(fields={HeaderFields.sender: sender}),
        body=body or (77, JOB_PATH, UNIT, "done"),
    )


def test_unit_ref_is_held_until_explicit_close(monkeypatch):
    connection = install_fakes(monkeypatch)
    pin = pinmod.SystemdUnitPin(UNIT)
    assert [call[1] for call in connection.calls] == ["GetNameOwner", "GetUnit", "Ref"]
    assert pin.unit_path == UNIT_PATH
    pin.close()
    assert connection.calls[-1][1] == "Unref"
    assert connection.closed


def test_stop_waits_for_sender_pinned_matching_job_removed_done(monkeypatch):
    connection = install_fakes(monkeypatch)
    connection.signal = signal()
    pin = pinmod.SystemdUnitPin(UNIT)
    assert pin.stop_and_wait(timeout=2) == "done"
    names = [call[1] for call in connection.calls]
    assert names == [
        "GetNameOwner", "GetUnit", "Ref", "GetNameOwner",
        "AddMatch", "Subscribe", "StopUnit", "GetNameOwner",
        "Unsubscribe", "RemoveMatch",
    ]
    pin.close()


def test_stop_rejects_unexpected_sender_instead_of_accepting_signal(monkeypatch):
    connection = install_fakes(monkeypatch)
    connection.signal = signal(sender=":1.99")
    pin = pinmod.SystemdUnitPin(UNIT)
    with pytest.raises(pinmod.SystemdUnitPinError, match="sender differs"):
        pin.stop_and_wait(timeout=2)
    pin.close()


def test_stop_buffers_job_removed_arriving_before_stopunit_reply(monkeypatch):
    connection = install_fakes(monkeypatch)
    connection.signal = signal()
    pin = pinmod.SystemdUnitPin(UNIT)
    assert pin.stop_and_wait(timeout=2) == "done"
    assert connection.signal_queue is None
    pin.close()


def test_stop_rejects_non_done_job_result(monkeypatch):
    connection = install_fakes(monkeypatch)
    connection.signal = signal(body=(77, JOB_PATH, UNIT, "timeout"))
    pin = pinmod.SystemdUnitPin(UNIT)
    with pytest.raises(pinmod.SystemdUnitPinError, match="timeout"):
        pin.stop_and_wait(timeout=2)
    pin.close()


def test_stop_ignores_unrelated_job_then_accepts_exact_job(monkeypatch):
    connection = install_fakes(monkeypatch)
    connection.signals = [
        signal(body=(76, "/org/freedesktop/systemd1/job/76", UNIT, "done")),
        signal(),
    ]
    pin = pinmod.SystemdUnitPin(UNIT)
    assert pin.stop_and_wait(timeout=2) == "done"
    pin.close()


def test_unit_name_path_traversal_rejected_before_bus_connect(monkeypatch):
    called = []
    monkeypatch.setattr(pinmod, "open_dbus_connection", lambda bus: called.append(bus))
    with pytest.raises(ValueError):
        pinmod.SystemdUnitPin("../attacker.service")
    assert called == []


def test_noncanonical_systemd_unit_name_rejected(monkeypatch):
    called = []
    monkeypatch.setattr(pinmod, "open_dbus_connection", lambda bus: called.append(bus))
    with pytest.raises(ValueError):
        pinmod.SystemdUnitPin("frontier-other.service")
    assert called == []


def test_is_loaded_reports_getunit_success_and_rechecks_owner(monkeypatch):
    connection = install_fakes(monkeypatch)
    assert pinmod.SystemdUnitPin.is_loaded(UNIT) is True
    assert [call[1] for call in connection.calls] == [
        "GetNameOwner", "GetUnit", "GetNameOwner"
    ]
    assert connection.closed


def test_is_loaded_reports_exact_nosuchunit_after_owner_recheck(monkeypatch):
    connection = install_fakes(monkeypatch)
    connection.get_unit_error_name = "org.freedesktop.systemd1.NoSuchUnit"
    assert pinmod.SystemdUnitPin.is_loaded(UNIT) is False
    assert [call[1] for call in connection.calls] == ["GetNameOwner", "GetUnit", "GetNameOwner"]
    assert connection.closed


def test_is_loaded_propagates_access_denied(monkeypatch):
    connection = install_fakes(monkeypatch)
    connection.get_unit_error_name = "org.freedesktop.systemd1.AccessDenied"
    with pytest.raises(pinmod.DBusErrorResponse):
        pinmod.SystemdUnitPin.is_loaded(UNIT)
    assert connection.closed


def test_is_loaded_rejects_invalid_success_object_path(monkeypatch):
    connection = install_fakes(monkeypatch)
    monkeypatch.setattr(
        pinmod, "new_method_call",
        lambda address, method, signature="", body=(): (address, method, signature, body),
    )
    original = connection.send_and_get_reply

    def malformed(message, timeout=None):
        address, method, signature, body = message
        if method == "GetUnit":
            connection.calls.append((address, method, signature, body, timeout))
            return SimpleNamespace(
                header=SimpleNamespace(message_type=MessageType.method_return),
                body=("not-a-systemd-unit-path",),
            )
        return original(message, timeout)

    monkeypatch.setattr(connection, "send_and_get_reply", malformed)
    with pytest.raises(pinmod.SystemdUnitPinError, match="invalid Unit object path"):
        pinmod.SystemdUnitPin.is_loaded(UNIT)
    assert connection.closed


def test_load_unit_and_ref_happen_before_start_job(monkeypatch):
    connection = install_fakes(monkeypatch)
    connection.start_signal = signal()
    pin = pinmod.SystemdUnitPin(UNIT, load_from_disk=True)
    assert pin.start_and_wait(timeout=2) == "done"
    names = [call[1] for call in connection.calls]
    assert names == [
        "GetNameOwner", "LoadUnit", "Ref", "GetNameOwner",
        "AddMatch", "Subscribe", "StartUnit", "GetNameOwner",
        "Unsubscribe", "RemoveMatch",
    ]
    assert pin.unit_path == UNIT_PATH
    pin.close()


def test_start_requires_preloaded_unit_reference(monkeypatch):
    connection = install_fakes(monkeypatch)
    pin = pinmod.SystemdUnitPin(UNIT)
    with pytest.raises(pinmod.SystemdUnitPinError, match="loaded before"):
        pin.start_and_wait(timeout=2)
    assert "StartUnit" not in [call[1] for call in connection.calls]
    pin.close()


def test_start_rejects_non_done_job_result(monkeypatch):
    connection = install_fakes(monkeypatch)
    connection.start_signal = signal(body=(77, JOB_PATH, UNIT, "failed"))
    pin = pinmod.SystemdUnitPin(UNIT, load_from_disk=True)
    with pytest.raises(pinmod.SystemdUnitPinError, match="failed"):
        pin.start_and_wait(timeout=2)
    pin.close()


def test_start_buffers_job_removed_before_startunit_reply(monkeypatch):
    connection = install_fakes(monkeypatch)
    connection.start_signal = signal()
    pin = pinmod.SystemdUnitPin(UNIT, load_from_disk=True)
    assert pin.start_and_wait(timeout=2) == "done"
    assert connection.signal_queue is None
    pin.close()


def test_unit_observer_can_compare_without_ref(monkeypatch):
    connection = install_fakes(monkeypatch)
    pin = pinmod.SystemdUnitPin(UNIT, hold_ref=False)
    assert pin.hold_ref is False
    assert pin._referenced is False
    pin.close()
    names = [call[1] for call in connection.calls]
    assert names == ["GetNameOwner", "GetUnit"]
    assert "Ref" not in names and "Unref" not in names


def test_start_job_can_be_observed_without_unit_ref(monkeypatch):
    connection = install_fakes(monkeypatch)
    connection.start_signal = signal()
    pin = pinmod.SystemdUnitPin(UNIT, load_from_disk=True, hold_ref=False)
    assert pin.start_and_wait(timeout=2) == "done"
    assert pin._referenced is False
    pin.close()
    names = [call[1] for call in connection.calls]
    assert "LoadUnit" in names and "StartUnit" in names
    assert "Ref" not in names and "Unref" not in names


def test_read_properties_routes_unit_and_service_properties_correctly(monkeypatch):
    connection = install_fakes(monkeypatch)
    pin = pinmod.SystemdUnitPin(UNIT, hold_ref=False)
    values = pin.read_properties(
        ("ActiveState", "InvocationID", "ControlGroup", "Result"),
        interfaces={
            "ControlGroup": pinmod.SERVICE_IFACE,
            "Result": pinmod.SERVICE_IFACE,
        },
    )
    assert values == {
        "ActiveState": "inactive",
        "InvocationID": "b" * 32,
        "ControlGroup": "/system.slice/" + UNIT,
        "Result": "success",
    }
    get_calls = [call for call in connection.calls if call[1] == "Get"]
    assert [call[3][0] for call in get_calls] == [
        pinmod.UNIT_IFACE, pinmod.UNIT_IFACE,
        pinmod.SERVICE_IFACE, pinmod.SERVICE_IFACE,
    ]
    pin.close()


def test_start_accepts_job_removed_delivered_after_startunit_reply(monkeypatch):
    connection = install_fakes(monkeypatch)
    connection.signals = [signal()]
    pin = pinmod.SystemdUnitPin(UNIT, load_from_disk=True)
    assert pin.start_and_wait(timeout=2) == "done"
    pin.close()


def test_stop_accepts_job_removed_delivered_after_stopunit_reply(monkeypatch):
    connection = install_fakes(monkeypatch)
    connection.signals = [signal()]
    pin = pinmod.SystemdUnitPin(UNIT)
    assert pin.stop_and_wait(timeout=2) == "done"
    pin.close()


def test_read_properties_rejects_systemd_owner_change_during_observation(monkeypatch):
    connection = install_fakes(monkeypatch)
    connection.owner_values = [":1.0", ":1.99"]
    pin = pinmod.SystemdUnitPin(UNIT, hold_ref=False)
    with pytest.raises(pinmod.SystemdUnitPinError, match="owner changed"):
        pin.read_properties(("ActiveState",))
    pin.close()
