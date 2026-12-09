"""Authenticated Unix-socket bridge from the BedRock API to the TCB-bound Research Core."""
from __future__ import annotations

import os
from pathlib import Path
import pwd
import re
import select
import signal
import socket
import socketserver
import stat
import struct
import subprocess
import tempfile
import threading
import time
from typing import Any

from engine.artifact_store import canonicalize_to_bytes, parse_json_strict

_REQUEST_SCHEMA = "FORESELL-RESEARCH-BACKEND-REQUEST-1"
_ERROR_SCHEMA = "FORESELL-RESEARCH-BACKEND-ERROR-1"
_MAX_REQUEST_BYTES = 64 * 1024
_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
_MAX_STDERR_BYTES = 64 * 1024
_MAX_RUNTIME_SECONDS = 840
_MAX_ACTIVE_JOBS = 2
_JOB_ID_RE = re.compile(r"job-[0-9a-f]{32}", re.ASCII)
_ACTIVE_JOBS = threading.BoundedSemaphore(_MAX_ACTIVE_JOBS)


class ResearchBackendError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _send_json(connection: socket.socket, value: dict[str, Any]) -> None:
    payload = canonicalize_to_bytes(value) + b"\n"
    connection.sendall(payload)


def _send_error(connection: socket.socket, code: str, message: str) -> None:
    try:
        _send_json(connection, {
            "schema": _ERROR_SCHEMA,
            "code": code,
            "message": message[:1_000],
        })
    except OSError:
        pass


def _read_request_line(connection: socket.socket) -> bytes:
    data = bytearray()
    while True:
        chunk = connection.recv(min(8192, _MAX_REQUEST_BYTES + 1 - len(data)))
        if not chunk:
            raise ResearchBackendError("INVALID_REQUEST", "client closed before completing the request")
        newline = chunk.find(b"\n")
        if newline >= 0:
            data.extend(chunk[:newline])
            if newline != len(chunk) - 1:
                raise ResearchBackendError("INVALID_REQUEST", "only one request line is permitted")
            readable, _, _ = select.select([connection], [], [], 0)
            if readable:
                try:
                    extra = connection.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
                except BlockingIOError:
                    extra = b""
                if extra:
                    raise ResearchBackendError("INVALID_REQUEST", "only one request line is permitted")
            break
        data.extend(chunk)
        if len(data) > _MAX_REQUEST_BYTES:
            raise ResearchBackendError("REQUEST_TOO_LARGE", "research backend request exceeds 64 KiB")
    if not data or len(data) > _MAX_REQUEST_BYTES:
        raise ResearchBackendError("INVALID_REQUEST", "research backend request is empty or oversized")
    return bytes(data)


def _validate_request(raw: bytes) -> tuple[str, bytes, bool]:
    try:
        value = parse_json_strict(raw)
    except Exception as exc:
        raise ResearchBackendError("INVALID_REQUEST", "research backend request is not strict JSON") from exc
    if type(value) is not dict or set(value) != {
        "schema", "job_id", "input", "acquire_literature",
    }:
        raise ResearchBackendError("INVALID_REQUEST", "research backend request fields are invalid")
    if value["schema"] != _REQUEST_SCHEMA:
        raise ResearchBackendError("INVALID_REQUEST", "research backend request schema is unsupported")
    job_id = value["job_id"]
    if type(job_id) is not str or _JOB_ID_RE.fullmatch(job_id) is None:
        raise ResearchBackendError("INVALID_REQUEST", "research backend job_id is invalid")
    if type(value["input"]) is not dict or type(value["acquire_literature"]) is not bool:
        raise ResearchBackendError("INVALID_REQUEST", "research backend input or literature flag is invalid")
    try:
        input_bytes = canonicalize_to_bytes(value["input"])
    except (TypeError, ValueError, RecursionError) as exc:
        raise ResearchBackendError("INVALID_REQUEST", "research input cannot be canonicalized") from exc
    if len(input_bytes) > _MAX_REQUEST_BYTES:
        raise ResearchBackendError("REQUEST_TOO_LARGE", "research input exceeds 64 KiB")
    return job_id, input_bytes, value["acquire_literature"]


def _client_disconnected(connection: socket.socket) -> bool:
    readable, _, _ = select.select([connection], [], [], 0)
    if not readable:
        return False
    try:
        data = connection.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
    except BlockingIOError:
        return False
    except OSError:
        return True
    # The client sends exactly one line. EOF means cancellation; additional
    # bytes are a protocol violation and also terminate the active job.
    return data == b"" or bool(data)


def _terminate_process_group(process: subprocess.Popen) -> None:
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except OSError:
        pass
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            pass
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def _run_cli(
    connection: socket.socket,
    *,
    job_id: str,
    input_bytes: bytes,
    acquire_literature: bool,
) -> bytes | None:
    if os.environ.get("FORESELL_REQUIRE_TCB_MATH") != "1":
        raise ResearchBackendError(
            "TCB_POLICY_DISABLED",
            "research backend refuses to run without FORESELL_REQUIRE_TCB_MATH=1",
        )
    runtime_root = Path(os.environ.get("FORSELL_RUNTIME_ROOT", "/opt/forsell/current")).resolve()
    workspace = Path(os.environ.get("FORSELL_RESEARCH_WORKSPACE", "/var/lib/forsell/research"))
    if not runtime_root.is_dir() or not workspace.is_absolute():
        raise ResearchBackendError("BACKEND_NOT_CONFIGURED", "research runtime/workspace paths are invalid")
    workspace.mkdir(parents=True, exist_ok=True, mode=0o700)
    workspace_stat = workspace.lstat()
    if (
        not stat.S_ISDIR(workspace_stat.st_mode)
        or stat.S_ISLNK(workspace_stat.st_mode)
        or workspace_stat.st_uid != os.getuid()
        or workspace_stat.st_gid != os.getgid()
        or stat.S_IMODE(workspace_stat.st_mode) != 0o700
    ):
        raise ResearchBackendError(
            "BACKEND_NOT_CONFIGURED",
            "research workspace must be owned by frontier-backend and private (0700)",
        )

    command = [
        "/usr/bin/python3", "-m", "engine.hypothesis_cli", "-",
        "--artifact-dir", str(workspace),
    ]
    if not acquire_literature:
        command.append("--no-literature")
    stdout_file = tempfile.TemporaryFile()
    stderr_file = tempfile.TemporaryFile()
    process = subprocess.Popen(
        command,
        cwd=str(runtime_root),
        env={**os.environ, "PYTHONPATH": str(runtime_root)},
        stdin=subprocess.PIPE,
        stdout=stdout_file,
        stderr=stderr_file,
        close_fds=True,
        start_new_session=True,
    )
    try:
        if process.stdin is None:
            raise ResearchBackendError("BACKEND_START_FAILED", "research child stdin is unavailable")
        process.stdin.write(input_bytes)
        process.stdin.close()
        deadline = time.monotonic() + _MAX_RUNTIME_SECONDS
        while process.poll() is None:
            if time.monotonic() >= deadline:
                _terminate_process_group(process)
                raise ResearchBackendError("RESEARCH_TIMEOUT", "research execution exceeded 840 seconds")
            if _client_disconnected(connection):
                _terminate_process_group(process)
                return None
            stdout_size = os.fstat(stdout_file.fileno()).st_size
            stderr_size = os.fstat(stderr_file.fileno()).st_size
            if stdout_size > _MAX_RESPONSE_BYTES or stderr_size > _MAX_STDERR_BYTES:
                _terminate_process_group(process)
                raise ResearchBackendError("OUTPUT_LIMIT", "research child exceeded its output budget")
            time.sleep(0.05)

        exit_code = process.wait()
        if exit_code != 0:
            raise ResearchBackendError(
                "RESEARCH_FAILED",
                f"research child for {job_id} exited with status {exit_code}",
            )
        stdout_size = os.fstat(stdout_file.fileno()).st_size
        stderr_size = os.fstat(stderr_file.fileno()).st_size
        if stdout_size <= 0 or stdout_size > _MAX_RESPONSE_BYTES or stderr_size > _MAX_STDERR_BYTES:
            raise ResearchBackendError("OUTPUT_LIMIT", "research child output is empty or oversized")
        stdout_file.seek(0)
        output = stdout_file.read(_MAX_RESPONSE_BYTES + 1)
        if len(output) > _MAX_RESPONSE_BYTES:
            raise ResearchBackendError("OUTPUT_LIMIT", "research child output exceeded 4 MiB")
        try:
            result = parse_json_strict(output)
        except Exception as exc:
            raise ResearchBackendError("INVALID_RESEARCH_RESULT", "research child returned invalid JSON") from exc
        if type(result) is not dict:
            raise ResearchBackendError("INVALID_RESEARCH_RESULT", "research child result must be an object")
        return output.rstrip(b"\n") + b"\n"
    finally:
        if process.poll() is None:
            _terminate_process_group(process)
        stdout_file.close()
        stderr_file.close()


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        connection: socket.socket = self.request
        try:
            connection.settimeout(5.0)
            credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _peer_pid, peer_uid, _peer_gid = struct.unpack("3i", credentials)
            expected_uid = pwd.getpwnam("bedrock-api").pw_uid
            if peer_uid != expected_uid:
                _send_error(connection, "UNAUTHORIZED_PEER", "only the bedrock-api UID may submit research jobs")
                return
            raw = _read_request_line(connection)
            job_id, input_bytes, acquire_literature = _validate_request(raw)
            connection.settimeout(None)
        except ResearchBackendError as exc:
            _send_error(connection, exc.code, str(exc))
            return
        except (OSError, KeyError, ValueError) as exc:
            _send_error(connection, "BACKEND_PROTOCOL_ERROR", type(exc).__name__)
            return

        if not _ACTIVE_JOBS.acquire(blocking=False):
            _send_error(connection, "BACKEND_BUSY", "research backend concurrency limit reached")
            return
        try:
            output = _run_cli(
                connection,
                job_id=job_id,
                input_bytes=input_bytes,
                acquire_literature=acquire_literature,
            )
            if output is not None:
                connection.sendall(output)
        except ResearchBackendError as exc:
            _send_error(connection, exc.code, str(exc))
        except Exception as exc:
            _send_error(connection, "BACKEND_INTERNAL_ERROR", type(exc).__name__)
        finally:
            _ACTIVE_JOBS.release()


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = False
    request_queue_size = 8


def _bind_backend_control_socket(
    socket_path: Path,
    *,
    backend_uid: int,
    api_gid: int,
) -> _Server:
    """Bind a group-inherited API socket without supplementary group privileges."""
    parent = socket_path.parent.lstat()
    if (
        not stat.S_ISDIR(parent.st_mode)
        or stat.S_ISLNK(parent.st_mode)
        or parent.st_uid != backend_uid
        or parent.st_gid != api_gid
        or stat.S_IMODE(parent.st_mode) != 0o2710
    ):
        raise RuntimeError(
            "research backend runtime directory must be backend-owned, "
            "bedrock-api-group, setgid and mode 02710"
        )
    try:
        existing = socket_path.lstat()
    except FileNotFoundError:
        existing = None
    if existing is not None:
        if not stat.S_ISSOCK(existing.st_mode) or existing.st_uid != backend_uid:
            raise RuntimeError("refusing to replace a non-owned or non-socket research backend path")
        socket_path.unlink()

    server = _Server(str(socket_path), _Handler)
    try:
        # Linux inherits the parent directory's GID for new entries in a
        # setgid directory. Do not chown: the backend intentionally has no
        # bedrock-api supplementary group or CAP_CHOWN.
        bound = socket_path.lstat()
        if (
            not stat.S_ISSOCK(bound.st_mode)
            or bound.st_uid != backend_uid
            or bound.st_gid != api_gid
        ):
            raise RuntimeError("research backend socket did not inherit the bedrock-api group")
        os.chmod(socket_path, 0o660, follow_symlinks=False)
        secured = socket_path.lstat()
        if (
            not stat.S_ISSOCK(secured.st_mode)
            or secured.st_uid != backend_uid
            or secured.st_gid != api_gid
            or stat.S_IMODE(secured.st_mode) != 0o660
        ):
            raise RuntimeError("research backend socket ownership/mode did not match API-only access")
        return server
    except Exception:
        server.server_close()
        try:
            current = socket_path.lstat()
            if stat.S_ISSOCK(current.st_mode) and current.st_uid == backend_uid:
                socket_path.unlink()
        except FileNotFoundError:
            pass
        raise


def main() -> int:
    backend_uid = pwd.getpwnam("frontier-backend").pw_uid
    backend_gid = pwd.getpwnam("frontier-backend").pw_gid
    api_gid = pwd.getpwnam("bedrock-api").pw_gid
    if os.getuid() != backend_uid:
        raise RuntimeError("research backend daemon must run as the frontier-backend UID")
    if os.getgid() != backend_gid:
        raise RuntimeError("research backend daemon must use the frontier-backend primary GID")
    socket_path = Path(os.environ.get(
        "FORSELL_RESEARCH_BACKEND_SOCKET", "/run/forsell-research/control.sock"
    ))
    if not socket_path.is_absolute():
        raise RuntimeError("research backend socket path must be absolute")
    server = _bind_backend_control_socket(
        socket_path, backend_uid=backend_uid, api_gid=api_gid,
    )
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        server.server_close()
        try:
            current = socket_path.lstat()
            if stat.S_ISSOCK(current.st_mode) and current.st_uid == backend_uid:
                socket_path.unlink()
        except FileNotFoundError:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
