import json
import socket
import threading

from bedrock.broker import Broker
from bedrock.channel import serve


def start(tmp_path, broker, timeout=2):
    path = str(tmp_path / "s.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    out = []
    t = threading.Thread(target=lambda: out.append(serve(path, broker, timeout)))
    t.start()
    conn, _ = srv.accept()   # sisi "QEMU"
    conn.settimeout(5)
    return srv, conn, t, out


def read_all(conn):
    data = b""
    while True:
        chunk = conn.recv(4096)
        if not chunk:
            return data
        data += chunk


def test_ping_roundtrip_then_eof(tmp_path):
    srv, conn, t, out = start(tmp_path, Broker(["ping"]))
    conn.sendall(b'{"id":1,"op":"ping"}\n')
    reply = json.loads(conn.recv(4096).split(b"\n")[0])
    assert reply == {"id": 1, "ok": True, "result": "pong"}
    conn.close()
    t.join(5)
    srv.close()
    assert out == ["EOF"]


def test_repeated_violations_trigger_destroy(tmp_path):
    srv, conn, t, out = start(tmp_path, Broker(["ping"]))
    conn.sendall(b"".join(b'{"id":%d,"op":"nope"}\n' % i for i in (1, 2, 3)))
    replies = read_all(conn).splitlines()
    t.join(5)
    srv.close()
    assert out == ["DESTROY"]
    assert all(json.loads(r)["error"] == "DENIED" for r in replies)


def test_overflow_without_newline_triggers_destroy(tmp_path):
    srv, conn, t, out = start(tmp_path, Broker(["ping"]))
    conn.sendall(b"x" * 3000)
    t.join(5)
    conn.close()
    srv.close()
    assert out == ["DESTROY"]


def test_unserializable_result_becomes_internal(tmp_path):
    b = Broker(["bad"], handlers={"bad": lambda a: object()})
    srv, conn, t, out = start(tmp_path, b)
    conn.sendall(b'{"id":1,"op":"bad"}\n')
    reply = json.loads(conn.recv(4096).split(b"\n")[0])
    assert reply["ok"] is False and reply["error"] == "INTERNAL"
    conn.close()
    t.join(5)
    srv.close()
    assert out == ["EOF"]


def test_timeout_when_guest_silent(tmp_path):
    srv, conn, t, out = start(tmp_path, Broker(["ping"]), timeout=0.6)
    t.join(5)
    conn.close()
    srv.close()
    assert out == ["TIMEOUT"]


def test_oversized_reply_becomes_internal(tmp_path):
    b = Broker(["big"], handlers={"big": lambda a: "x" * 5000})
    srv, conn, t, out = start(tmp_path, b)
    conn.sendall(b'{"id":1,"op":"big"}\n')
    reply = json.loads(conn.recv(4096).split(b"\n")[0])
    assert reply["ok"] is False and reply["error"] == "INTERNAL"
    conn.close()
    t.join(5)
    srv.close()


def test_guest_that_never_reads_replies_triggers_destroy(tmp_path):
    b = Broker(["big"], handlers={"big": lambda a: "x" * 3000},
               max_requests=10**6, max_violations=10**6)
    srv, conn, t, out = start(tmp_path, b, timeout=4)
    conn.sendall(b"".join(b'{"id":%d,"op":"big"}\n' % i for i in range(200)))
    t.join(8)
    conn.close()
    srv.close()
    assert out == ["DESTROY"]
