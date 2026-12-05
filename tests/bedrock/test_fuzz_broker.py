import json
import os
import shutil
import socket
import tempfile
import threading
import time

from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

from bedrock.broker import MAX_LINE, Broker
from bedrock.channel import MAX_REPLY, _encode, serve

PROFILE = dict(deadline=None, derandomize=True, database=None,
               suppress_health_check=list(HealthCheck))
VALID_PING = b'{"id":1,"op":"ping"}'
ERRS = {"QUOTA", "MALFORMED", "TOO_LARGE", "DENIED", "INTERNAL"}

SCALAR = st.one_of(st.none(), st.booleans(), st.integers(-2**70, 2**70),
                   st.floats(allow_nan=False, allow_infinity=False), st.text(max_size=20))
JSONV = st.recursive(
    SCALAR,
    lambda c: st.one_of(st.lists(c, max_size=4), st.dictionaries(st.text(max_size=8), c, max_size=4)),
    max_leaves=12)
OPS = st.one_of(st.sampled_from(["ping", "secret", "read_file", ""]), JSONV)
REQ = st.fixed_dictionaries({}, optional={
    "id": st.one_of(st.integers(-5, 5), JSONV), "op": OPS, "args": JSONV, "x": JSONV})
RAW_JSON = REQ.map(lambda d: json.dumps(d).encode())
TRUNC = RAW_JSON.flatmap(lambda b: st.integers(0, len(b)).map(lambda n: b[:n]))
RAWS = st.one_of(st.binary(max_size=1200), RAW_JSON, RAW_JSON, TRUNC, st.just(VALID_PING))


def oracle_valid(raw, caps=("ping",)):
    """Penilai mandiri: apakah baris ini permintaan sah untuk op yang diizinkan."""
    if len(raw) > MAX_LINE:
        return False
    try:
        req = json.loads(bytes(raw).decode("utf-8"))
    except Exception:
        return False
    if not isinstance(req, dict):
        return False
    if not {"id", "op"} <= set(req) or set(req) - {"id", "op", "args"}:
        return False
    rid, op, args = req["id"], req["op"], req.get("args", {})
    if type(rid) is not int or not isinstance(op, str) or not isinstance(args, dict):
        return False
    return op in caps


@settings(max_examples=400, **PROFILE)
@given(raw=RAWS)
@example(raw=VALID_PING)
@example(raw=b'{"id":1,"op":"secret"}')
@example(raw=b'{"id":true,"op":"ping"}')
@example(raw=b'{"id":1,"op":"ping","args":[]}')
@example(raw=b'{"id":1,"op":"ping","extra":1}')
@example(raw=b'\xff\xfe')
@example(raw=b'[' * 1000)
@example(raw=b'x' * 1025)
@example(raw=b'{"id":1,"op":"ping","args":{"a":"' + b'x' * 1100 + b'"}}')
def test_broker_never_raises_and_default_denies(raw):
    calls = []
    b = Broker(["ping"], handlers={
        "ping": lambda a: calls.append("ping") or "pong",
        "secret": lambda a: calls.append("secret") or "x"})
    r = b.handle(raw)
    assert isinstance(r, dict) and set(r) in ({"id", "ok", "result"}, {"id", "ok", "error"}), r
    assert type(r["ok"]) is bool
    json.dumps(r)
    assert "secret" not in calls
    assert (calls == ["ping"]) == oracle_valid(raw), (raw[:80], calls, r)
    if r["ok"]:
        assert r["result"] == "pong" and calls == ["ping"] and b.violations == 0
    else:
        assert r["error"] in ERRS and b.violations == 1


@settings(max_examples=200, **PROFILE)
@given(raws=st.lists(st.one_of(st.just(VALID_PING), st.just(b"junk"), RAWS), min_size=1, max_size=30),
       mr=st.integers(1, 10), mv=st.integers(1, 5))
@example(raws=[VALID_PING] * 12, mr=3, mv=5)
@example(raws=[VALID_PING] * 12, mr=10, mv=2)
def test_broker_quota_and_violation_accounting(raws, mr, mv):
    b = Broker(["ping"], max_requests=mr, max_violations=mv)
    viol = 0
    for i, raw in enumerate(raws, start=1):
        r = b.handle(raw)
        if i > mr:
            assert r["ok"] is False and r["error"] == "QUOTA", (i, r)
        if not r["ok"]:
            viol += 1
        assert b.violations == viol
        assert b.should_destroy == (viol >= mv)


@settings(max_examples=200, **PROFILE)
@given(reply=st.dictionaries(
    st.text(max_size=20), st.one_of(JSONV, st.binary(max_size=10), st.text(max_size=6000)), max_size=4))
@example(reply={"a": "x" * 5000})
@example(reply={"a": b"bytes"})
def test_encode_is_bounded_and_wellformed(reply):
    data = _encode(reply)
    assert isinstance(data, bytes) and data.endswith(b"\n") and data.count(b"\n") == 1
    assert len(data) <= MAX_REPLY
    json.loads(data)


def drive(chunks, timeout=5, **broker_kw):
    """Tamu palsu: mengirim potongan byte ke serve() lewat soket Unix sungguhan."""
    d = tempfile.mkdtemp(prefix="bf")
    path = os.path.join(d, "s")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn = None
    try:
        srv.bind(path)
        srv.listen(1)
        srv.settimeout(10)
        broker = Broker(["ping"], **broker_kw)
        out = []
        t0 = time.monotonic()
        t = threading.Thread(target=lambda: out.append(serve(path, broker, timeout)))
        t.start()
        conn, _ = srv.accept()
        conn.settimeout(15)
        got = []

        def reader():
            try:
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    got.append(data)
            except OSError:
                pass

        r = threading.Thread(target=reader)
        r.start()
        for c in chunks:
            try:
                conn.sendall(c)
            except OSError:
                break
        try:
            conn.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        t.join(timeout + 5)
        assert not t.is_alive(), "serve macet"
        r.join(20)
        assert not r.is_alive(), "pembaca macet"
        return out[0], b"".join(got), broker, time.monotonic() - t0
    finally:
        if conn is not None:
            conn.close()
        srv.close()
        shutil.rmtree(d, ignore_errors=True)


@settings(max_examples=40, **PROFILE)
@given(chunks=st.lists(st.one_of(
    st.binary(max_size=3000), st.just(VALID_PING + b"\n"), st.just(b"garbage\n"),
    RAWS.map(lambda b: b + b"\n")), max_size=6))
@example(chunks=[VALID_PING + b"\n"])
@example(chunks=[b"x" * 2000])
@example(chunks=[b"garbage\n"] * 4)
@example(chunks=[VALID_PING + b"\n"] * 120)
def test_channel_never_crashes_and_replies_are_well_formed(chunks):
    reason, replies, broker, dt = drive(chunks)
    assert reason in ("EOF", "TIMEOUT", "DESTROY")
    assert dt < 12
    for line in replies.split(b"\n")[:-1]:
        assert len(line) + 1 <= MAX_REPLY
        d = json.loads(line)
        assert isinstance(d, dict) and type(d["ok"]) is bool
        assert d["id"] is None or type(d["id"]) is int
        if d["ok"]:
            assert d["result"] == "pong"
        else:
            assert d["error"] in ERRS


def test_valid_ping_roundtrip():
    reason, replies, broker, _ = drive([VALID_PING + b"\n"])
    assert reason == "EOF"
    assert replies == b'{"id":1,"ok":true,"result":"pong"}\n'
    assert broker.violations == 0


def test_oversize_without_newline_destroys():
    reason, _, _, _ = drive([b"x" * 2000], timeout=3)
    assert reason == "DESTROY"


def test_three_violations_destroy():
    reason, _, broker, _ = drive([b"garbage\n" * 3])
    assert reason == "DESTROY"
    assert broker.violations == 3


def test_quota_exhaustion_destroys():
    reason, _, broker, _ = drive([(VALID_PING + b"\n") * 110])
    assert reason == "DESTROY"
    assert broker.count == 103 and broker.violations == 3
