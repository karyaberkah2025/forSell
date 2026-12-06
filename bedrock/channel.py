import json
import os
import socket
import stat
import struct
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

def _path_ok(path, expect_uid):
    """True/False bila ada sesuatu di path itu; None bila belum ada (coba lagi)."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return stat.S_ISSOCK(st.st_mode) and st.st_uid == expect_uid

def _peer_ok(s, expect_uid):
    try:
        _pid, uid, _gid = struct.unpack(
            "3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    except OSError:
        return False
    return uid == expect_uid

def serve(path, broker, timeout=60, watch=None, expect_uid=None):
    """Layani satu tamu lewat socket Unix.
    expect_uid (uid run): path harus soket (bukan symlink) milik uid itu, dan peer harus uid itu.
    Mengembalikan alasan berhenti: EOF, TIMEOUT, atau DESTROY."""
    deadline = time.monotonic() + timeout
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        while True:
            if expect_uid is not None and _path_ok(path, expect_uid) is False:
                return "DESTROY"
            try:
                s.connect(path)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if time.monotonic() > deadline:
                    return "TIMEOUT"
                time.sleep(0.1)
        if expect_uid is not None and not _peer_ok(s, expect_uid):
            return "DESTROY"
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
