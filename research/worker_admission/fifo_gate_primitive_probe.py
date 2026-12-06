"""Historical FIFO admission-gate primitive probe.

NOT PRODUCTION CODE. NOT A SECURITY BOUNDARY. This intentionally preserves the
small 2026-11-25 primitive experiment for reproducibility. It does not use
Bubblewrap, AppArmor, seccomp, cgroups, a user namespace, or the FRONTIER
execution backend. Its FIFO is path-addressable and mode 0444; later adversarial
review demonstrated inode substitution, frame theft, user-namespace DAC
override, and same-interpreter trust collapse. Do not integrate this design.
"""
import hashlib
import json
import os
import select
import stat
import struct
import tempfile
import time

MAGIC = b"FRNTAD01"
RUN = b"run-probe-0001"
NONCE = b"N" * 32
SOURCE = b"import os\nos.write(1, b'PAYLOAD_CANARY\\n')\n"
TOKEN = b"T" * 32
SOURCE_HASH = hashlib.sha256(SOURCE).digest()
TOKEN_DIGEST = hashlib.sha256(TOKEN + RUN + NONCE + SOURCE_HASH).digest()
HEADER = MAGIC + struct.pack("!I", len(SOURCE)) + SOURCE_HASH + NONCE + TOKEN


def run_case(name: str, mode: str) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="frontier-gate-") as td:
        fifo = os.path.join(td, "worker.py")
        os.chmod(td, 0o755)
        os.mkfifo(fifo, 0o600)
        writer_fd = os.open(
            fifo, os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC
        )
        os.chmod(fifo, 0o444)
        ready_r, ready_w = os.pipe()
        marker_r, marker_w = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(ready_r)
                os.close(marker_r)
                os.close(writer_fd)  # Critical: inherited writer prevents EOF.
                if os.geteuid() == 0:
                    os.setgid(65534)
                    os.setuid(65534)
                reader_fd = os.open(
                    fifo, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
                )
                try:
                    os.open(
                        fifo, os.O_WRONLY | os.O_NONBLOCK | os.O_CLOEXEC
                    )
                    os._exit(93)
                except OSError as exc:
                    if exc.errno not in (13, 30):
                        os._exit(94)
                os.write(ready_w, b"R")
                os.close(ready_w)
                poller = select.poll()
                poller.register(
                    reader_fd, select.POLLIN | select.POLLHUP | select.POLLERR
                )
                deadline = time.monotonic() + 2.0
                buffer = bytearray()
                expected = len(MAGIC) + 4 + 32 + 32 + 32 + len(SOURCE)
                while len(buffer) < expected and time.monotonic() < deadline:
                    events = poller.poll(100)
                    if not events:
                        continue
                    try:
                        block = os.read(reader_fd, expected - len(buffer))
                    except BlockingIOError:
                        continue
                    if not block:
                        os._exit(90)
                    buffer.extend(block)
                if len(buffer) != expected:
                    os._exit(91)
                raw = bytes(buffer)
                magic = raw[:8]
                source_size = struct.unpack("!I", raw[8:12])[0]
                digest = raw[12:44]
                nonce = raw[44:76]
                token = raw[76:108]
                source = raw[108:]
                token_digest = hashlib.sha256(
                    token + RUN + nonce + digest
                ).digest()
                if (
                    magic != MAGIC
                    or source_size != len(source)
                    or digest != hashlib.sha256(source).digest()
                    or nonce != NONCE
                    or token_digest != TOKEN_DIGEST
                ):
                    os._exit(92)
                os.write(marker_w, b"PAYLOAD_CANARY")
                os._exit(0)
            except BaseException:
                os._exit(99)

        os.close(ready_w)
        os.close(marker_w)
        assert os.read(ready_r, 1) == b"R"
        os.close(ready_r)
        readable, _, _ = select.select([marker_r], [], [], 0)
        assert not readable, f"{name}: marker appeared before ADMIT"

        if mode == "valid":
            frame = HEADER + SOURCE
        elif mode == "bad-token":
            frame = HEADER[:-32] + b"X" * 32 + SOURCE
        elif mode == "bad-nonce":
            frame = (
                MAGIC
                + struct.pack("!I", len(SOURCE))
                + SOURCE_HASH
                + b"Z" * 32
                + TOKEN
                + SOURCE
            )
        elif mode == "eof":
            frame = b""
        else:
            raise ValueError(mode)

        if frame:
            view = memoryview(frame)
            while view:
                try:
                    written = os.write(writer_fd, view)
                    view = view[written:]
                except BlockingIOError:
                    select.select([], [writer_fd], [], 1)
        os.close(writer_fd)
        _, status = os.waitpid(pid, 0)
        exit_code = os.waitstatus_to_exitcode(status)
        emitted = b""
        readable, _, _ = select.select([marker_r], [], [], 0.1)
        if readable:
            emitted = os.read(marker_r, 128)
        os.close(marker_r)

        expected_result = (
            (0, b"PAYLOAD_CANARY")
            if mode == "valid"
            else ((90, b"") if mode == "eof" else (92, b""))
        )
        assert (exit_code, emitted) == expected_result, (
            name, exit_code, emitted, expected_result
        )
        return {
            "case": name,
            "worker_uid": 65534 if os.geteuid() == 0 else os.geteuid(),
            "fifo_mode": "0o444",
            "exit": exit_code,
            "marker": emitted.decode(),
            "worker_write_denied": True,
        }


def main() -> None:
    cases = (
        ("admit-positive", "valid"),
        ("deny-eof", "eof"),
        ("deny-bad-token", "bad-token"),
        ("deny-replay-nonce", "bad-nonce"),
    )
    for name, mode in cases:
        print(json.dumps(run_case(name, mode), sort_keys=True))


if __name__ == "__main__":
    main()
