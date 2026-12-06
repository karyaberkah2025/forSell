"""forSell adapter between the HTTP API and the pinned BedRock runtime."""
from __future__ import annotations

import concurrent.futures
import grp
import json
import logging
import os
import pwd
import secrets
import select
import socket
import stat
import struct
import threading
import time
from pathlib import Path
from typing import Any

from engine.artifact_store import parse_json_strict
from bedrock.broker import Broker
from bedrock.channel import serve
from bedrock.drivers import SystemdQemuVM
from bedrock.monitor import LIVE, Monitor
from bedrock.service import build_monitor

LOG = logging.getLogger("forsell.bedrock-control")

MAX_REQUEST = 8192
MAX_REPLY = 8192
MAX_CONNECTIONS = 32
MAX_ACTIVE_RUNS = 128
REQUEST_DEADLINE_SECONDS = 5.0
ALLOWED_CAPABILITIES = frozenset({"ping"})


class ControlError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def valid_run_id(value: object) -> bool:
    return (
        type(value) is str
        and len(value) == 28
        and value.startswith("run-")
        and all(c in "0123456789abcdef" for c in value[4:])
    )


def parse_request(raw: bytes) -> dict[str, Any]:
    if not raw or len(raw) > MAX_REQUEST or not raw.endswith(b"\n"):
        raise ControlError("MALFORMED", "invalid request framing")
    try:
        value = parse_json_strict(raw[:-1])
    except (TypeError, ValueError):
        raise ControlError("MALFORMED", "request is not strict JSON") from None
    if type(value) is not dict or type(value.get("op")) is not str:
        raise ControlError("MALFORMED", "request schema is invalid")
    op = value["op"]
    if op == "start":
        if set(value) - {"op", "capabilities"}:
            raise ControlError("MALFORMED", "unknown start fields")
        caps = value.get("capabilities", ["ping"])
        if type(caps) is not list or not caps or any(type(c) is not str for c in caps):
            raise ControlError("INVALID_CAPABILITIES", "capabilities must be a non-empty string list")
        if len(caps) != len(set(caps)) or not set(caps) <= ALLOWED_CAPABILITIES:
            raise ControlError("INVALID_CAPABILITIES", "capability is not allowed")
        return {"op": op, "capabilities": caps}
    if op in ("status", "stop"):
        if set(value) != {"op", "run_id"} or not valid_run_id(value["run_id"]):
            raise ControlError("INVALID_RUN_ID", "run_id is invalid")
        return {"op": op, "run_id": value["run_id"]}
    raise ControlError("UNKNOWN_OPERATION", "operation is not supported")


def _read_request(conn: socket.socket, *, timeout: float = REQUEST_DEADLINE_SECONDS) -> bytes:
    """Read exactly one bounded line under a total wall-clock deadline."""
    deadline = time.monotonic() + timeout
    raw = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ControlError("REQUEST_TIMEOUT", "request deadline exceeded")
        readable, _, _ = select.select([conn], [], [], remaining)
        if not readable:
            raise ControlError("REQUEST_TIMEOUT", "request deadline exceeded")
        chunk = conn.recv(min(4096, MAX_REQUEST + 1 - len(raw)))
        if not chunk:
            raise ControlError("MALFORMED", "request ended before newline")
        raw.extend(chunk)
        if len(raw) > MAX_REQUEST:
            raise ControlError("TOO_LARGE", "request exceeds size limit")
        newline = raw.find(b"\n")
        if newline >= 0:
            if newline != len(raw) - 1:
                raise ControlError("MALFORMED", "multiple requests on one connection are prohibited")
            return bytes(raw)


class BedRockControl:
    """Owns admission for one BedRock Monitor; the API never controls VMs directly."""

    def __init__(
        self,
        monitor: Monitor,
        verifier: Any,
        driver: SystemdQemuVM,
        policy_digest: str,
        timeout: int,
        max_active_runs: int = MAX_ACTIVE_RUNS,
    ):
        if type(timeout) is not int or not 1 <= timeout <= 900:
            raise ValueError("timeout must be an exact integer in [1, 900]")
        if type(max_active_runs) is not int or not 1 <= max_active_runs <= MAX_ACTIVE_RUNS:
            raise ValueError(f"max_active_runs must be an exact integer in [1, {MAX_ACTIVE_RUNS}]")
        if type(policy_digest) is not str or len(policy_digest) != 64 or any(c not in "0123456789abcdef" for c in policy_digest):
            raise ValueError("policy_digest must be a lowercase SHA-256 digest")
        self.monitor, self.verifier, self.driver = monitor, verifier, driver
        self.policy_digest, self.timeout = policy_digest, timeout
        self.max_active_runs = max_active_runs
        self.lock = threading.RLock()
        self.runs: dict[str, dict[str, Any]] = {}

    def _active_count(self) -> int:
        return sum(1 for state in self.monitor.state.values() if state in LIVE)

    def start(self, capabilities: list[str]) -> dict[str, Any]:
        if type(capabilities) is not list or not capabilities or not set(capabilities) <= ALLOWED_CAPABILITIES:
            raise ControlError("INVALID_CAPABILITIES", "capability is not allowed")
        with self.lock:
            if self._active_count() >= self.max_active_runs:
                raise ControlError("CAPACITY", "the per-run UID pool is full")
            run_id = "run-" + secrets.token_hex(12)
            cert = self.verifier.issue(run_id, capabilities, self.policy_digest, self.monitor.epoch)
            broker = Broker(capabilities)
            stop_event = threading.Event()
            try:
                self.monitor.admit_certified(run_id, cert)
                self.monitor.start(run_id)
                expected_uid = self.driver.run_uid(run_id)
                if type(expected_uid) is not int or not 61000 <= expected_uid < 61128:
                    raise RuntimeError("BedRock returned an invalid per-run UID")
            except Exception as exc:
                LOG.exception("run startup failed run_id=%s", run_id)
                if self.monitor.state.get(run_id) in LIVE:
                    try:
                        self.monitor.finish(run_id)
                    except Exception:
                        LOG.exception("run startup rollback failed run_id=%s", run_id)
                        raise ControlError("FINALIZATION_FAILED", "start cleanup failed closed") from None
                raise ControlError("START_FAILED", type(exc).__name__) from None

            record = {"state": "RUNNING", "reason": None, "stop": stop_event}
            self.runs[run_id] = record
            worker = threading.Thread(
                target=self._serve_guest,
                args=(run_id, broker, stop_event, expected_uid),
                name=f"forsell-{run_id}",
                daemon=True,
            )
            record["thread"] = worker
            worker.start()
            return {"run_id": run_id, "state": "RUNNING", "capabilities": capabilities}

    def _serve_guest(
        self,
        run_id: str,
        broker: Broker,
        stop_event: threading.Event,
        expected_uid: int,
    ) -> None:
        reason = "ERROR"
        try:
            reason = serve(
                self.driver.sock_path(run_id),
                broker,
                timeout=self.timeout,
                watch=lambda: stop_event.is_set() or self.driver.log_exceeded(run_id),
                expect_uid=expected_uid,
            )
        except Exception:
            LOG.exception("guest broker session failed run_id=%s", run_id)
            reason = "ERROR"
        else:
            LOG.info("guest broker session ended run_id=%s reason=%s", run_id, reason)
        finally:
            with self.lock:
                if self.monitor.state.get(run_id) in LIVE:
                    try:
                        self.monitor.finish(run_id)
                    except Exception:
                        LOG.exception("guest finalization failed run_id=%s", run_id)
                        reason = "FINALIZATION_FAILED"
                record = self.runs.get(run_id)
                if record is not None:
                    record["state"] = self.monitor.state.get(run_id, "UNKNOWN")
                    record["reason"] = reason

    def status(self, run_id: str) -> dict[str, Any]:
        with self.lock:
            if run_id not in self.monitor.state and run_id not in self.runs:
                raise ControlError("NOT_FOUND", "run does not exist")
            record = self.runs.get(run_id, {})
            try:
                active = run_id in self.driver.list()
            except Exception:
                raise ControlError("STATUS_UNAVAILABLE", "driver state unavailable") from None
            return {
                "run_id": run_id,
                "state": self.monitor.state.get(run_id, "UNKNOWN"),
                "reason": record.get("reason"),
                "active": active,
            }

    def stop(self, run_id: str) -> dict[str, Any]:
        with self.lock:
            if run_id not in self.monitor.state and run_id not in self.runs:
                raise ControlError("NOT_FOUND", "run does not exist")
            record = self.runs.get(run_id)
            if record:
                record["stop"].set()
            if self.monitor.state.get(run_id) in LIVE:
                try:
                    self.monitor.finish(run_id)
                except Exception:
                    LOG.exception("run finalization failed run_id=%s", run_id)
                    raise ControlError("FINALIZATION_FAILED", "VM finalization failed closed") from None
            # Repeated DELETE remains safe: a finalized run returns its terminal state.
            return self.status(run_id)


def _peer_is_api_client(conn: socket.socket, expected_uid: int) -> bool:
    if not hasattr(socket, "SO_PEERCRED"):
        return False
    try:
        raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", raw)
        return uid == expected_uid
    except OSError:
        return False


def _reply(conn: socket.socket, payload: dict[str, Any]) -> None:
    raw = (json.dumps(payload, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
    if len(raw) > MAX_REPLY:
        raw = b'{"ok":false,"error":{"code":"INTERNAL","message":"reply too large"}}\n'
    conn.sendall(raw)


def _handle_connection(conn: socket.socket, control: BedRockControl, api_uid: int) -> None:
    with conn:
        conn.settimeout(5)
        if not _peer_is_api_client(conn, api_uid):
            _reply(conn, {"ok": False, "error": {"code": "PEER_DENIED", "message": "peer identity denied"}})
            return
        try:
            req = parse_request(_read_request(conn))
            if req["op"] == "start":
                result = control.start(req["capabilities"])
            elif req["op"] == "status":
                result = control.status(req["run_id"])
            else:
                result = control.stop(req["run_id"])
            _reply(conn, {"ok": True, "result": result})
        except ControlError as exc:
            _reply(conn, {"ok": False, "error": {"code": exc.code, "message": str(exc)}})
        except (OSError, TimeoutError):
            _reply(conn, {"ok": False, "error": {"code": "IO", "message": "control I/O failed"}})
        except Exception:
            LOG.exception("unexpected control request failure")
            try:
                _reply(conn, {"ok": False, "error": {"code": "INTERNAL", "message": "internal control error"}})
            except OSError:
                pass


def _serve_client(conn: socket.socket, control: BedRockControl, api_uid: int, slots: threading.BoundedSemaphore) -> None:
    try:
        _handle_connection(conn, control, api_uid)
    finally:
        slots.release()


def main() -> int:
    socket_path = Path(os.environ.get("BEDROCK_CONTROL_SOCKET", "/run/bedrock-control/control.sock"))
    state_dir = os.environ.get("BEDROCK_STATE_DIR", "/var/lib/bedrock/state")
    key_path = os.environ.get("BEDROCK_MASTER_KEY_FILE", "/etc/bedrock/master.key")
    kernel = os.environ.get("BEDROCK_KERNEL", "/var/lib/bedrock/img/vmlinuz")
    initrd = os.environ.get("BEDROCK_INITRD", "/var/lib/bedrock/img/initramfs.gz")
    policy_digest = os.environ.get("BEDROCK_POLICY_DIGEST", "")
    try:
        timeout = int(os.environ.get("BEDROCK_RUN_TIMEOUT", "840"))
    except ValueError as exc:
        raise RuntimeError("BEDROCK_RUN_TIMEOUT must be an integer") from exc
    if not 1 <= timeout <= 900:
        raise RuntimeError("BEDROCK_RUN_TIMEOUT must be between 1 and 900 seconds")
    if len(policy_digest) != 64 or any(c not in "0123456789abcdef" for c in policy_digest):
        raise RuntimeError("BEDROCK_POLICY_DIGEST must be a lowercase SHA-256 digest")

    parent_stat = os.lstat(socket_path.parent)
    if not stat.S_ISDIR(parent_stat.st_mode) or parent_stat.st_uid != os.geteuid() or parent_stat.st_mode & 0o022:
        raise RuntimeError("control socket directory must be owned by daemon and not group/world-writable")
    api_uid = pwd.getpwnam("bedrock-api").pw_uid
    api_gid = grp.getgrnam("bedrock-api").gr_gid
    driver = SystemdQemuVM(kernel, initrd)
    monitor, verifier = build_monitor(state_dir, key_path, driver, policy_digest)
    control = BedRockControl(monitor, verifier, driver, policy_digest, timeout)

    if os.path.lexists(socket_path):
        old = os.lstat(socket_path)
        if not stat.S_ISSOCK(old.st_mode) or old.st_uid != os.geteuid():
            raise RuntimeError("refusing to replace non-owned or non-socket control path")
        os.unlink(socket_path)

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(socket_path))
    os.chown(socket_path, os.geteuid(), api_gid)
    os.chmod(socket_path, 0o660)
    server.listen(MAX_CONNECTIONS)

    slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=MAX_CONNECTIONS, thread_name_prefix="forsell-control")
    try:
        while True:
            conn, _ = server.accept()
            if not slots.acquire(blocking=False):
                try:
                    conn.settimeout(1)
                    _reply(conn, {"ok": False, "error": {"code": "BUSY", "message": "control connection limit reached"}})
                except OSError:
                    pass
                finally:
                    conn.close()
                continue
            pool.submit(_serve_client, conn, control, api_uid, slots)
    finally:
        server.close()
        pool.shutdown(wait=True, cancel_futures=True)
        try:
            os.unlink(socket_path)
        except FileNotFoundError:
            pass
        monitor.ledger.close()


if __name__ == "__main__":
    raise SystemExit(main())
