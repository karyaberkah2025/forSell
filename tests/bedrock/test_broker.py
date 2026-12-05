import random

import pytest

from bedrock.broker import Broker


def test_allowed_op_works_and_id_echoed():
    b = Broker(["ping"])
    assert b.handle(b'{"id": 7, "op": "ping"}') == {"id": 7, "ok": True, "result": "pong"}


def test_default_deny_without_capability():
    b = Broker([])
    r = b.handle(b'{"id": 1, "op": "ping"}')
    assert r == {"id": 1, "ok": False, "error": "DENIED"}


def test_unknown_op_denied_and_never_executed():
    ran = []
    b = Broker(["ping"], handlers={"ping": lambda a: "pong",
                                   "read_file": lambda a: ran.append(1)})
    assert b.handle(b'{"id": 2, "op": "read_file"}')["error"] == "DENIED"
    assert ran == []


@pytest.mark.parametrize("raw", [
    b"not json", b"\xff\xfe", b"[]", b'{"id": 1}',
    b'{"id": 1, "op": "ping", "x": 1}',
    b'{"id": true, "op": "ping"}',
    b'{"id": "1", "op": "ping"}',
    b'{"id": 1, "op": 5}',
    b'{"id": 1, "op": "ping", "args": []}',
    b"[" * 900,
])
def test_malformed_rejected(raw):
    r = Broker(["ping"]).handle(raw)
    assert r["ok"] is False and r["error"] == "MALFORMED"


def test_too_large_rejected_before_parsing():
    r = Broker(["ping"]).handle(b"x" * 2000)
    assert r["error"] == "TOO_LARGE"


def test_quota_enforced():
    b = Broker(["ping"], max_requests=2)
    assert b.handle(b'{"id": 1, "op": "ping"}')["ok"]
    assert b.handle(b'{"id": 2, "op": "ping"}')["ok"]
    assert b.handle(b'{"id": 3, "op": "ping"}')["error"] == "QUOTA"


def test_violations_trigger_destroy():
    b = Broker(["ping"])
    b.handle(b'{"id": 1, "op": "nope"}')
    b.handle(b'{"id": 2, "op": "nope"}')
    assert not b.should_destroy
    b.handle(b'{"id": 3, "op": "nope"}')
    assert b.should_destroy


def test_handler_exception_becomes_internal_deny():
    b = Broker(["boom"], handlers={"boom": lambda a: 1 / 0})
    r = b.handle(b'{"id": 9, "op": "boom"}')
    assert r == {"id": 9, "ok": False, "error": "INTERNAL"}


def test_capability_without_handler_refused():
    with pytest.raises(ValueError):
        Broker(["ghost"])


def test_never_raises_on_random_bytes():
    rng = random.Random(1234)
    b = Broker(["ping"], max_requests=10**6, max_violations=10**6)
    for _ in range(2000):
        raw = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 1500)))
        r = b.handle(raw)
        assert isinstance(r, dict) and "ok" in r


def test_outer_guard_converts_unexpected_exception():
    b = Broker(["ping"])

    def boom(raw):
        raise RuntimeError("tak terduga")

    b._handle = boom
    r = b.handle(b'{"id": 1, "op": "ping"}')
    assert r == {"id": None, "ok": False, "error": "INTERNAL"}
    assert b.violations == 1
