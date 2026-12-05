import socket
import threading

from bedrock.broker import Broker
from bedrock.channel import serve
from bedrock.drivers import FakeVM
from bedrock.monitor import Monitor
from bedrock.supervisor import run_supervised


def listener(tmp_path):
    path = str(tmp_path / "s.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    return path, srv


def test_watch_callback_triggers_destroy(tmp_path):
    path, srv = listener(tmp_path)
    flag, out = [], []
    t = threading.Thread(
        target=lambda: out.append(serve(path, Broker(["ping"]), 5, lambda: bool(flag))))
    t.start()
    conn, _ = srv.accept()
    assert out == []   # watch belum aktif
    flag.append(1)
    t.join(5)
    conn.close()
    srv.close()
    assert out == ["DESTROY"]


def test_supervisor_wires_driver_log_watch(tmp_path):
    class LoudVM(FakeVM):
        def log_exceeded(self, run):
            return True

    path, srv = listener(tmp_path)
    m = Monitor(LoudVM())
    m.issue("a", "VALID")
    out = []
    t = threading.Thread(
        target=lambda: out.append(run_supervised(m, "a", Broker(["ping"]), path, 5)))
    t.start()
    conn, _ = srv.accept()
    t.join(5)
    conn.close()
    srv.close()
    assert out == ["DESTROY"]
    assert m.driver.list() == set()
    assert m.ledger.events("a") == ["ADMIT", "START", "DESTROY"]
