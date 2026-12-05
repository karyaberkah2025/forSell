import json
import socket
import time

from .broker import MAX_LINE

MAX_REPLY = 4096
_INTERNAL = b'{"id":null,"ok":false,"error":"INTERNAL"}\n'


def _encode(reply):
    try:
        data = (json.dumps(reply, separators=(",", ":")) + "\n").encode()
    except (TypeError, ValueError):
        return _INTERNAL
    if len(data) > MAX_REPLY:
        return _INTERNAL
    return data


def serve(path, broker, timeout=60, watch=None):
    """Layani satu tamu lewat socket Unix.
    Mengembalikan alasan berhenti: EOF, TIMEOUT, atau DESTROY."""
    deadline = time.monotonic() + timeout
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        while True:
            try:
                s.connect(path)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if time.monotonic() > deadline:
                    return "TIMEOUT"
                time.sleep(0.1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        s.settimeout(0.5)
        buf = b""
        while time.monotonic() < deadline:
            if watch is not None and watch():
                return "DESTROY"
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                continue
            if not chunk:
                return "EOF"
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                try:
                    s.sendall(_encode(broker.handle(line.rstrip(b"\r"))))
                except OSError:   # tamu tidak membaca balasan: perlakukan sebagai pelanggaran
                    return "DESTROY"
                if broker.should_destroy:
                    return "DESTROY"
            if len(buf) > MAX_LINE:   # framing hilang: jangan lanjut
                return "DESTROY"
        return "TIMEOUT"
    finally:
        s.close()
