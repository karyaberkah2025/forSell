import pytest

from bedrock.control_daemon import ControlError, parse_request, valid_run_id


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
