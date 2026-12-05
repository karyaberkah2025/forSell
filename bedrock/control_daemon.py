"""BedRock control-plane IPC daemon; only the Rust API account may connect."""
from __future__ import annotations

import grp
import json
import logging
import os
import pwd
import secrets
import socket
import stat
import struct
import threading
from pathlib import Path
from typing import Any

from engine.artifact_store import parse_json_strict
from bedrock.broker import Broker
from bedrock.channel import serve
from bedrock.drivers import SystemdQemuVM
from bedrock.monitor import LIVE, Monitor
from bedrock.service import build_monitor

LOG = logging.getLogger("bedrock.control")

MAX_REQUEST = 8192
MAX_REPLY = 8192
ALLOWED_CAPABILITIES = frozenset({"ping"})


class ControlError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def valid_run_id(value: object) -> bool:
    return (
        type(value) is str and len(value) == 28 and value.startswith("run-")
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


class BedRockControl:
    def __init__(self, monitor: Monitor, verifier: Any, driver: SystemdQemuVM,
                 policy_digest: str, timeout: int):
        self.monitor, self.verifier, self.driver = monitor, verifier, driver
        self.policy_digest, self.timeout = policy_digest, timeout
        self.lock = threading.RLock()
        self.runs: dict[str, dict[str, Any]] = {}

    def start(self, capabilities: list[str]) -> dict[str, Any]:
        run_id = "run-" + secrets.token_hex(12)
        cert = self.verifier.issue(run_id, capabilities, self.policy_digest, self.monitor.epoch)
        broker = Broker(capabilities)
        stop_event = threading.Event()
        with self.lock:
            try:
                self.monitor.admit_certified(run_id, cert)
                self.monitor.start(run_id)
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
                target=self._serve_guest, args=(run_id, broker, stop_event),
                name=f"bedrock-{run_id}", daemon=True,
            )
            record["thread"] = worker
            worker.start()
        return {"run_id": run_id, "state": "RUNNING", "capabilities": capabilities}

    def _serve_guest(self, run_id: str, broker: Broker, stop_event: threading.Event) -> None:
        reason = "ERROR"
        try:
            reason = serve(
                self.driver.sock_path(run_id), broker, timeout=self.timeout,
                watch=lambda: stop_event.is_set() or self.driver.log_exceeded(run_id),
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
                "run_id": run_id, "state": self.monitor.state.get(run_id, "UNKNOWN"),
                "reason": record.get("reason"), "active": active,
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
            raw = conn.makefile("rb").readline(MAX_REQUEST + 1)
            if len(raw) > MAX_REQUEST:
                raise ControlError("TOO_LARGE", "request exceeds size limit")
            req = parse_request(raw)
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


def main() -> int:
    socket_path = Path(os.environ.get("BEDROCK_CONTROL_SOCKET", "/run/bedrock-control/control.sock"))
    state_dir = os.environ.get("BEDROCK_STATE_DIR", "/var/lib/bedrock/state")
    key_path = os.environ.get("BEDROCK_MASTER_KEY_FILE", "/etc/bedrock/master.key")
    kernel = os.environ.get("BEDROCK_KERNEL", "/var/lib/bedrock/img/vmlinuz")
    initrd = os.environ.get("BEDROCK_INITRD", "/var/lib/bedrock/img/initramfs.gz")
    policy_digest = os.environ.get("BEDROCK_POLICY_DIGEST", "")
    timeout = int(os.environ.get("BEDROCK_RUN_TIMEOUT", "840"))
    if len(policy_digest) != 64 or any(c not in "0123456789abcdef" for c in policy_digest):
        raise RuntimeError("BEDROCK_POLICY_DIGEST must be a lowercase SHA-256 digest")
    if not 1 <= timeout <= 900:
        raise RuntimeError("BEDROCK_RUN_TIMEOUT must be between 1 and 900 seconds")
    parent_stat = os.stat(socket_path.parent, follow_symlinks=False)
    if (not stat.S_ISDIR(parent_stat.st_mode) or parent_stat.st_uid != os.geteuid()
            or parent_stat.st_mode & 0o002):
        raise RuntimeError("control socket directory must be owned by daemon and not world-writable")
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
    server.listen(32)
    try:
        while True:
            conn, _ = server.accept()
            _handle_connection(conn, control, api_uid)
    finally:
        server.close()
        try:
            os.unlink(socket_path)
        except FileNotFoundError:
            pass
        monitor.ledger.close()


if __name__ == "__main__":
    raise SystemExit(main())
