"""Unix-socket daemon for the dedicated-UID FRONTIER systemd TCB."""
from __future__ import annotations

import array
import errno
import hashlib
import hmac
import json
import math
import os
import secrets
import select
import selectors
import socket
import stat
import struct
import time
from dataclasses import asdict
from pathlib import Path

from sandbox.run_envelope import evaluate_run_envelope
from sandbox.systemd_tcb_controller import SystemdTcbController
from sandbox.tcb_anchor_client import SocketMonotonicAnchor
from sandbox.fd_hygiene import close_fds, cmsg_cloexec_flag, extract_scm_rights_fds


_UCRED = struct.Struct("3i")
_MAX_RIGHTS_FDS = 8
_SO_PEERPIDFD = 77  # Linux UAPI; unsupported kernels fail closed (no PID fallback).
_TCB_OPERATIONS = ("verify_prelaunch", "finalize", "abort")


def _read_config(path: Path) -> dict:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            raise RuntimeError("TCB config must be a regular file owned by the TCB UID")
        if stat.S_IMODE(st.st_mode) not in (0o400, 0o600):
            raise RuntimeError("TCB config mode must be 0400 or 0600")
        chunks = []
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            chunks.append(block)
        return json.loads(b"".join(chunks).decode("utf-8", "strict"))
    finally:
        os.close(fd)


def _json_safe(value):
    if isinstance(value, bytes):
        import base64
        return {"$bytes_b64": base64.b64encode(value).decode("ascii")}
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return value


def _receive_request_packet(
    conn: socket.socket,
    *,
    expected_peer_credentials: tuple[int, int, int],
    timeout_seconds: float = 5.0,
    max_packet_bytes: int = 64 * 1024,
    nonblocking: bool = False,
) -> tuple[bytes, list[int]]:
    """Receive one bounded record and authenticate its actual sending process.

    SO_PEERCRED identifies the process that established the connection.
    SO_PASSCRED supplies SCM_CREDENTIALS for each record, detecting a connected
    socket FD that was later transferred to a different process.
    """
    if (
        type(timeout_seconds) not in (int, float)
        or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0
    ):
        raise ValueError("request receive timeout must be a finite positive number")
    if type(max_packet_bytes) is not int or max_packet_bytes <= 0:
        raise ValueError("maximum request packet size must be a positive exact integer")
    if (
        type(expected_peer_credentials) is not tuple
        or len(expected_peer_credentials) != 3
        or any(type(value) is not int for value in expected_peer_credentials)
        or expected_peer_credentials[0] <= 0
        or expected_peer_credentials[1] < 0
        or expected_peer_credentials[2] < 0
    ):
        raise ValueError("expected peer credentials must be an exact (pid, uid, gid) tuple")
    if not hasattr(socket, "SO_PASSCRED") or not hasattr(socket, "SCM_CREDENTIALS"):
        raise RuntimeError("Linux per-message AF_UNIX credentials are required")
    if conn.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) != 1:
        raise ValueError("TCB control socket does not have SO_PASSCRED enabled")

    previous_timeout = conn.gettimeout()
    recv_flags = cmsg_cloexec_flag()
    if nonblocking:
        recv_flags |= int(getattr(socket, "MSG_DONTWAIT", 0))
    else:
        conn.settimeout(float(timeout_seconds))
    try:
        packet, ancillary, flags, _address = conn.recvmsg(
            max_packet_bytes,
            socket.CMSG_SPACE(_MAX_RIGHTS_FDS * struct.calcsize("i"))
            + socket.CMSG_SPACE(_UCRED.size),
            recv_flags,
        )
    finally:
        if not nonblocking:
            conn.settimeout(previous_timeout)

    # Extract first so every descriptor installed by recvmsg is owned and can
    # be closed on every subsequent validation failure, including bad creds.
    received_fds = extract_scm_rights_fds(ancillary)
    try:
        if flags & getattr(socket, "MSG_CTRUNC", 0) or flags & getattr(socket, "MSG_TRUNC", 0):
            raise ValueError("request packet or ancillary descriptor data was truncated")

        credentials = []
        for level, kind, data in ancillary:
            if level != socket.SOL_SOCKET:
                raise ValueError("request contains unexpected ancillary data level")
            if kind == socket.SCM_RIGHTS:
                continue
            if kind == socket.SCM_CREDENTIALS:
                raw = bytes(data)
                if len(raw) != _UCRED.size:
                    raise ValueError("SCM_CREDENTIALS has an invalid ucred size")
                credentials.append(_UCRED.unpack(raw))
                continue
            raise ValueError("request contains unexpected ancillary data type")

        if len(credentials) != 1:
            raise ValueError("request must contain exactly one SCM_CREDENTIALS record")
        if credentials[0] != expected_peer_credentials:
            raise ValueError("per-message credentials do not match the connected peer identity")
        return packet, received_fds
    except BaseException:
        close_fds(received_fds)
        raise

def _send(conn: socket.socket, payload: dict, fd: int | None = None) -> None:
    data = json.dumps(_json_safe(payload), sort_keys=True, separators=(",", ":")).encode("utf-8")
    if fd is None:
        conn.sendall(data)
        return
    rights = array.array("i", [fd])
    ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)]
    conn.sendmsg([data], ancillary)


class SystemdTcbDaemon:
    @staticmethod
    def _positive_config_uid(config: dict, key: str) -> int:
        value = config.get(key)
        if type(value) is not int or value <= 0:
            raise ValueError(f"TCB {key} must be a positive exact integer")
        return value

    def __init__(self, config: dict):
        self.config = config
        self.backend_uid = self._positive_config_uid(config, "backend_uid")
        self.backend_gid = self._positive_config_uid(config, "backend_gid")
        worker_uid = self._positive_config_uid(config, "worker_uid")
        worker_gid = self._positive_config_uid(config, "worker_gid")
        tcb_uid = self._positive_config_uid(config, "tcb_uid")
        tcb_gid = self._positive_config_uid(config, "tcb_gid")
        if worker_uid == self.backend_uid or worker_gid == self.backend_gid:
            raise ValueError("TCB worker and backend identities must be distinct")

        raw_allowed = config.get("allowed_client_uids", [self.backend_uid])
        if type(raw_allowed) is not list or not raw_allowed:
            raise ValueError("allowed_client_uids must be a non-empty JSON array")
        if any(type(uid) is not int or uid <= 0 for uid in raw_allowed):
            raise ValueError("allowed_client_uids must contain positive exact integers")
        self.allowed_client_uids = set(raw_allowed)
        if len(self.allowed_client_uids) != len(raw_allowed):
            raise ValueError("allowed_client_uids must not contain duplicate identities")
        if self.backend_uid not in self.allowed_client_uids:
            raise ValueError("allowed_client_uids must include the backend UID")
        if worker_uid in self.allowed_client_uids:
            raise ValueError("worker UID must never be authorized as a TCB client")

        self.worker_uid = worker_uid
        self.worker_gid = worker_gid
        request_timeout = config.get("request_timeout_seconds", 5.0)
        if type(request_timeout) not in (int, float) or not math.isfinite(request_timeout) or request_timeout <= 0 or request_timeout > 60:
            raise ValueError("request_timeout_seconds must be a finite number in (0, 60]")
        self.request_timeout_seconds = float(request_timeout)
        first_record_timeout = config.get("first_record_timeout_seconds", 0.5)
        if (
            type(first_record_timeout) not in (int, float)
            or not math.isfinite(first_record_timeout)
            or first_record_timeout < 0.05
            or first_record_timeout > 2.0
        ):
            raise ValueError("first_record_timeout_seconds must be finite and in [0.05, 2.0]")
        self.first_record_timeout_seconds = float(first_record_timeout)
        max_pending_per_pid = config.get("max_pending_connections_per_pid", 1)
        if type(max_pending_per_pid) is not int or max_pending_per_pid < 1 or max_pending_per_pid > 8:
            raise ValueError("max_pending_connections_per_pid must be an exact integer in [1, 8]")
        self.max_pending_connections_per_pid = max_pending_per_pid
        max_reserved = config.get("max_reserved_authenticated_connections", 2)
        if type(max_reserved) is not int or max_reserved < 1 or max_reserved > 16:
            raise ValueError("max_reserved_authenticated_connections must be an exact integer in [1, 16]")
        self.max_reserved_authenticated_connections = max_reserved
        max_connections = config.get("max_active_connections", 32)
        if type(max_connections) is not int or max_connections < 1 or max_connections > 256:
            raise ValueError("max_active_connections must be an exact integer in [1, 256]")
        self.max_active_connections = max_connections
        max_request_bytes = config.get("max_request_bytes", 16 * 1024)
        if type(max_request_bytes) is not int or max_request_bytes < 1 or max_request_bytes > 64 * 1024:
            raise ValueError("max_request_bytes must be an exact integer in [1, 65536]")
        self.max_request_bytes = max_request_bytes
        self._operation_capabilities: dict[str, dict] = {}
        self.socket_path = Path(config.get("socket_path", "/run/frontier-tcb/control.sock"))
        anchor_socket = config.get("wal_anchor_socket")
        if type(anchor_socket) is not str or not anchor_socket.startswith("/"):
            raise ValueError("wal_anchor_socket must be configured as an absolute root-broker socket path")
        self.wal_anchor = SocketMonotonicAnchor(anchor_socket)
        self.controller = SystemdTcbController(
            tcb_uid=tcb_uid,
            tcb_gid=tcb_gid,
            worker_uid=self.worker_uid,
            worker_gid=self.worker_gid,
            backend_uid=self.backend_uid,
            backend_gid=self.backend_gid,
            private_key_path=config["private_key_path"],
            key_id=config["key_id"],
            expected_public_key_fingerprint=config["expected_public_key_fingerprint"],
            state_dir=config["state_dir"],
            launcher_path=config["launcher_path"],
            launcher_sha256=config["launcher_sha256"],
            cgroup_root=config.get("cgroup_root", "/sys/fs/cgroup"),
            systemd_run=config.get("systemd_run", "/usr/bin/systemd-run"),
            systemctl=config.get("systemctl", "/usr/bin/systemctl"),
            wal_anchor=self.wal_anchor,
        )
        self.startup_recovery = self.controller.recover_startup_orphans()
        self.controller.configure_startup_admission(self.startup_recovery)
        self._restore_recovered_operation_capabilities()
        self._pending_reap_retry_at: dict[str, float] = {}
        self._reap_pending_recoveries()
        self.controller.configure_startup_admission(self.startup_recovery)

    def _peer_credentials(self, conn: socket.socket) -> tuple[int, int, int]:
        raw = conn.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
        )
        pid, uid, gid = struct.unpack("3i", raw)
        return pid, uid, gid

    @staticmethod
    def _process_start_time(pid: int) -> str:
        """Read Linux /proc stat starttime without splitting the comm field."""
        raw = Path(f"/proc/{pid}/stat").read_bytes()
        close_paren = raw.rfind(b")")
        if close_paren < 0:
            raise RuntimeError("proc stat has no command terminator")
        fields = raw[close_paren + 1:].split()
        # Tail begins at field 3 (state); starttime is field 22 => index 19.
        if len(fields) <= 19 or not fields[19].isdigit():
            raise RuntimeError("proc stat starttime field is malformed")
        return fields[19].decode("ascii")

    @staticmethod
    def _pidfd_alive(pidfd: int) -> bool:
        poller = select.poll()
        poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
        return not bool(poller.poll(0))

    @staticmethod
    def _pidfd_target_pid(pidfd: int) -> str:
        """Read exactly one well-formed target PID from this process's pidfd fdinfo."""
        fdinfo = Path(f"/proc/self/fdinfo/{pidfd}").read_text(encoding="ascii")
        pid_rows = []
        for line in fdinfo.splitlines():
            if not line.startswith("Pid:"):
                continue
            fields = line.split()
            if len(fields) != 2 or not fields[1].isdigit():
                raise RuntimeError("pidfd fdinfo contains a malformed Pid field")
            pid_rows.append(fields[1])
        if len(pid_rows) != 1:
            raise RuntimeError("pidfd fdinfo must contain exactly one Pid field")
        return pid_rows[0]

    def _pin_peer_pidfd(
        self,
        conn: socket.socket,
        peer_credentials: tuple[int, int, int],
    ) -> tuple[int, str, str]:
        """Pin the SO_PEERCRED peer atomically through SO_PEERPIDFD; verify starttime."""
        pid, _uid, _gid = peer_credentials
        # SO_PEERCRED exposes a numeric PID captured at connect time. A later
        # pidfd_open(pid) cannot prove that the PID still names that peer: PID
        # reuse may occur before the first /proc read. Require the kernel-issued
        # peer pidfd so the identity is pinned atomically by the socket layer.
        try:
            raw = conn.getsockopt(
                socket.SOL_SOCKET, _SO_PEERPIDFD, struct.calcsize("i")
            )
        except OSError as exc:
            if exc.errno in {
                errno.ENOPROTOOPT,
                errno.EOPNOTSUPP,
                getattr(errno, "ENOTSUP", errno.EOPNOTSUPP),
            }:
                raise RuntimeError(
                    "SO_PEERPIDFD is unsupported; refusing all numeric-PID fallbacks"
                ) from exc
            if exc.errno == errno.EINVAL:
                raise RuntimeError(
                    "SO_PEERPIDFD rejected the option or descriptor length (EINVAL)"
                ) from exc
            if exc.errno == errno.ESRCH:
                raise RuntimeError(
                    "SO_PEERPIDFD peer exited before identity pinning (ESRCH)"
                ) from exc
            raise
        if len(raw) != struct.calcsize("i"):
            raise OSError(errno.EPROTO, "SO_PEERPIDFD returned an invalid descriptor")
        pidfd = struct.unpack("i", raw)[0]
        if pidfd < 0:
            raise OSError(errno.EBADF, "SO_PEERPIDFD returned a negative descriptor")
        try:
            os.set_inheritable(pidfd, False)
            if os.get_inheritable(pidfd):
                raise RuntimeError("TCB peer pidfd is unexpectedly inheritable")
            if self._pidfd_target_pid(pidfd) != str(pid):
                raise RuntimeError("peer pidfd fdinfo does not identify SO_PEERCRED PID")
            if not self._pidfd_alive(pidfd):
                raise RuntimeError("peer process exited while its identity was being pinned")
            start_time = self._process_start_time(pid)
            if not self._pidfd_alive(pidfd):
                raise RuntimeError("peer process exited while its start time was being read")
            if self._pidfd_target_pid(pidfd) != str(pid):
                raise RuntimeError("peer pidfd target changed while its identity was being pinned")
            return pidfd, start_time, "SO_PEERPIDFD"
        except BaseException:
            os.close(pidfd)
            raise

    def _register_operation_capabilities(
        self,
        run_id: str,
        peer_credentials: tuple[int, int, int],
        pidfd: int,
        process_start_time: str,
        pidfd_source: str,
        *,
        tokens: dict[str, str] | None = None,
        capability_hashes_hex: dict[str, str] | None = None,
    ) -> dict[str, str]:
        if run_id in self._operation_capabilities:
            raise RuntimeError("operation capabilities already exist for this run")
        names = set(_TCB_OPERATIONS)
        if tokens is None and capability_hashes_hex is None:
            tokens = {name: secrets.token_hex(32) for name in _TCB_OPERATIONS}
        if tokens is not None and (
            type(tokens) is not dict
            or set(tokens) != names
            or any(
                type(value) is not str
                or len(value) != 64
                or any(ch not in "0123456789abcdef" for ch in value)
                for value in tokens.values()
            )
        ):
            raise ValueError("operation capability tokens are malformed")
        if capability_hashes_hex is None:
            assert tokens is not None
            capability_hashes_hex = {
                name: hashlib.sha256(token.encode("ascii")).hexdigest()
                for name, token in tokens.items()
            }
        if (
            type(capability_hashes_hex) is not dict
            or set(capability_hashes_hex) != names
            or any(
                type(value) is not str
                or len(value) != 64
                or any(ch not in "0123456789abcdef" for ch in value)
                for value in capability_hashes_hex.values()
            )
        ):
            raise ValueError("operation capability hashes are malformed")
        hashes = {
            name: bytes.fromhex(value)
            for name, value in capability_hashes_hex.items()
        }
        if tokens is not None:
            observed = {
                name: hashlib.sha256(token.encode("ascii")).digest()
                for name, token in tokens.items()
            }
            if observed != hashes:
                raise ValueError("operation capability tokens do not match durable hashes")
        self._operation_capabilities[run_id] = {
            "peer_credentials": tuple(peer_credentials),
            "process_start_time": process_start_time,
            "pidfd": pidfd,
            "pidfd_source": pidfd_source,
            "capability_hashes": hashes,
        }
        return dict(tokens or {})

    def _restore_recovered_operation_capabilities(self) -> None:
        """Quarantine recovered owners until a fresh authenticated rebind exists.

        A saved numeric PID plus start-time is not a reconnect credential.
        pidfd_open(saved_pid) would bind whichever process currently owns that
        PID, not prove it is the process authenticated during enrollment.
        This daemon version deliberately restores no operation capabilities.
        """
        live_statuses = {"ADOPTED_LIVE_OWNER", "PRESERVED_PENDING_LIVE_OWNER"}
        for item in self.startup_recovery:
            if type(item) is not dict or item.get("status") not in live_statuses:
                continue
            run_id = item.get("run_id")
            handle = self.controller._runs.get(run_id)
            if handle is None:
                item["status"] = "CAPABILITY_REBIND_BLOCKED"
                item["reason"] = "recovery status has no identity-bearing controller handle"
                continue
            identity = handle.identity
            if identity.backend_boot_id != self.controller._current_boot_id():
                item["status"] = "CAPABILITY_REBIND_BLOCKED"
                item["reason"] = "recovered backend belongs to a different boot epoch"
                continue
            hashes = getattr(handle, "operation_capability_hashes", None)
            if (
                type(hashes) is not dict
                or set(hashes) != set(_TCB_OPERATIONS)
                or any(
                    type(value) is not str
                    or len(value) != 64
                    or any(ch not in "0123456789abcdef" for ch in value)
                    for value in hashes.values()
                )
            ):
                item["status"] = "CAPABILITY_REBIND_BLOCKED"
                item["reason"] = "durable operation capability hashes are missing or malformed"
                continue
            # Per-run quarantine: admission remains denied until a future
            # reconnect protocol authenticates a fresh SO_PEERPIDFD and
            # durably rotates the capability epoch before issuing new tokens.
            item["status"] = "CAPABILITY_REBIND_PENDING"
            item["reason"] = (
                "fresh authenticated SO_PEERPIDFD reconnect and durable capability "
                "epoch rotation are unavailable; TCB must autonomously stop and "
                "quarantine this run; saved-PID restoration is disabled"
            )

    def _reap_pending_recoveries(self) -> None:
        """Autonomously terminate recovered runs whose bearer capabilities cannot be rebound.

        A daemon restart invalidates the old process-local pidfd and all bearer
        tokens. Until a durable reconnect/epoch protocol exists, only the TCB
        may perform cleanup; the backend is not asked to authorize its own abort.
        This is deliberately destructive to in-flight work but preserves the
        security invariant that no unproven peer regains run authority.
        """
        now = time.monotonic()
        retry_schedule = getattr(self, "_pending_reap_retry_at", None)
        if type(retry_schedule) is not dict:
            retry_schedule = {}
            self._pending_reap_retry_at = retry_schedule
        recovery_items = getattr(self, "startup_recovery", ())
        for item in recovery_items:
            if type(item) is not dict or item.get("status") != "CAPABILITY_REBIND_PENDING":
                continue
            run_id = item.get("run_id")
            if type(run_id) is not str:
                item["status"] = "CAPABILITY_REBIND_BLOCKED"
                item["reason"] = "pending recovery omitted a canonical run ID"
                continue
            retry_at = retry_schedule.get(run_id, 0.0)
            if now < retry_at:
                continue
            handle = self.controller._runs.get(run_id)
            if handle is None:
                item["status"] = "CAPABILITY_REBIND_BLOCKED"
                item["reason"] = "pending recovery has no identity-bearing TCB handle"
                retry_schedule.pop(run_id, None)
                continue
            try:
                self.controller.stop_exact_invocation(handle.identity, 8.0)
                observation = self.controller.observe_after_stop(handle.identity)
                bundle = self.controller.attest_after_stop(handle.identity, observation)
                verdict = evaluate_run_envelope(
                    handle.identity,
                    observation,
                    enrollment_signature=bundle.enrollment_signature,
                    observation_signature=bundle.observation_signature,
                    attestation_public_key=bundle.public_key,
                    expected_key_id=bundle.key_id,
                    expected_public_key_fingerprint=(
                        self.controller.expected_public_key_fingerprint
                    ),
                )
                self.controller.close_run(handle)
                self._revoke_operation_capabilities(run_id)
                item["status"] = (
                    "TERMINATED_ORPHAN_VERIFIED"
                    if verdict.verified
                    else "TERMINATED_ORPHAN_INCOMPLETE"
                )
                item["reason"] = (
                    "TCB autonomously stopped the recovered run after daemon restart; "
                    f"trust_verdict={verdict.status}:{verdict.code}"
                )
                retry_schedule.pop(run_id, None)
                self.controller.configure_startup_admission(self.startup_recovery)
            except Exception as exc:
                # Keep the identity-bearing handle and UnitPin. The selector
                # loop retries this idempotent WAL recovery; no peer token is
                # restored and the affected run remains admission-blocked.
                item["reason"] = (
                    "TCB autonomous cleanup is pending retry: "
                    f"{type(exc).__name__}: {str(exc)[:256]}"
                )
                retry_schedule[run_id] = now + 1.0

    def _revoke_operation_capabilities(self, run_id: str) -> None:
        record = self._operation_capabilities.pop(run_id, None)
        if record is None:
            return
        pidfd = record.get("pidfd")
        if type(pidfd) is int and pidfd >= 0:
            try:
                os.close(pidfd)
            except OSError:
                pass

    def _is_registered_capability_peer(
        self, peer_credentials: tuple[int, int, int]
    ) -> bool:
        """Only a process that already owns a run capability can use reserve slots."""
        for record in self._operation_capabilities.values():
            if record.get("peer_credentials") != tuple(peer_credentials):
                continue
            pidfd = record.get("pidfd")
            if type(pidfd) is int and pidfd >= 0 and self._pidfd_alive(pidfd):
                return True
        return False

    def _authorize_run_operation(
        self,
        peer_credentials: tuple[int, int, int],
        run_id: str,
        operation: str,
        request: dict,
    ) -> bool:
        record = self._operation_capabilities.get(run_id)
        if not isinstance(record, dict) or operation not in _TCB_OPERATIONS:
            return False
        if tuple(peer_credentials) != record.get("peer_credentials"):
            return False
        pid, _uid, _gid = peer_credentials
        pidfd = record.get("pidfd")
        if type(pidfd) is not int or pidfd < 0:
            return False
        try:
            if not self._pidfd_alive(pidfd):
                return False
            if self._process_start_time(pid) != record.get("process_start_time"):
                return False
        except (OSError, RuntimeError, ValueError):
            return False
        token = request.get("capability")
        if (
            type(token) is not str
            or len(token) != 64
            or any(ch not in "0123456789abcdef" for ch in token)
        ):
            return False
        expected = record.get("capability_hashes", {}).get(operation)
        if type(expected) is not bytes:
            return False
        observed = hashlib.sha256(token.encode("ascii")).digest()
        return hmac.compare_digest(observed, expected)

    def _enrollment_admission_blockers(self, run_id: str) -> tuple[str, ...]:
        """Delegate admission decisions to the controller's side-effect guard."""
        return self.controller.startup_admission_blockers(run_id)

    def _handle_packet(
        self,
        conn: socket.socket,
        peer_credentials: tuple[int, int, int],
        packet: bytes,
        received_fds: list[int],
    ) -> None:
        """Handle exactly one authenticated record on the serial TCB loop."""
        peer_pid, peer_uid, peer_gid = peer_credentials
        if peer_uid not in self.allowed_client_uids or peer_gid != self.backend_gid:
            _send(conn, {"ok": False, "error": "CLIENT_CREDENTIALS_NOT_AUTHORIZED"})
            return
        if not packet:
            # Empty SOCK_SEQPACKET records are terminal, just like peer EOF.
            return
        request = json.loads(packet.decode("utf-8", "strict"))
        if type(request) is not dict:
            raise ValueError("TCB request must be a JSON object")
        op = request.get("op")
        if op == "ping":
            if received_fds:
                raise ValueError("ping request must not carry file descriptors")
            # Do not disclose run IDs, quarantine reasons, WAL state, policy
            # bindings, or capability-holder inventory over the health probe.
            _send(conn, {
                "ok": True,
                "tcb_authority_present": self.controller.tcb_authority_present,
                "startup_recovery_complete": True,
                "public_key_fingerprint": self.controller.expected_public_key_fingerprint,
            })
            return
        if op == "policy_binding":
            if received_fds:
                raise ValueError("policy_binding request must not carry file descriptors")
            _send(conn, {"ok": True, "policy_binding": self.controller.policy_binding()})
            return
        if op == "enroll":
            run_id = request.get("run_id")
            blockers = self._enrollment_admission_blockers(run_id)
            if blockers:
                _send(conn, {
                    "ok": False,
                    "error": "TCB_ENROLLMENT_ADMISSION_BLOCKED",
                })
                return
            if len(received_fds) != 1:
                raise ValueError("enroll requires exactly one sealed payload memfd")
            pidfd, process_start_time, pidfd_source = self._pin_peer_pidfd(
                conn, peer_credentials
            )
            capability_tokens = {
                name: secrets.token_hex(32) for name in _TCB_OPERATIONS
            }
            capability_hashes_hex = {
                name: hashlib.sha256(token.encode("ascii")).hexdigest()
                for name, token in capability_tokens.items()
            }
            try:
                handle = self.controller.begin_run(
                    run_id=request["run_id"],
                    policy_manifest=request["policy_manifest"],
                    payload_fd=received_fds[0],
                    peer_pid=peer_pid,
                    peer_uid=peer_uid,
                    peer_gid=peer_gid,
                    operation_capability_hashes=capability_hashes_hex,
                )
            except BaseException:
                os.close(pidfd)
                raise
            try:
                capabilities = self._register_operation_capabilities(
                    handle.identity.run_id,
                    peer_credentials,
                    pidfd,
                    process_start_time,
                    pidfd_source,
                    tokens=capability_tokens,
                    capability_hashes_hex=capability_hashes_hex,
                )
                pidfd = -1  # Capability registry owns this descriptor now.
                _send(
                    conn,
                    {
                        "ok": True,
                        "identity": asdict(handle.identity),
                        "enrollment_signature": asdict(handle.enrollment_signature),
                        "leaf_path": str(handle.leaf_path),
                        "public_key_fingerprint": self.controller.expected_public_key_fingerprint,
                        "worker_uid": self.controller.worker_uid,
                        "worker_gid": self.controller.worker_gid,
                        "operation_capabilities": capabilities,
                        "peer_identity_binding": pidfd_source,
                    },
                    fd=handle.leaf_fd,
                )
            except Exception:
                self._revoke_operation_capabilities(handle.identity.run_id)
                try:
                    self.controller.stop_exact_invocation(handle.identity, 5.0)
                finally:
                    self.controller.close_run(handle)
                raise
            finally:
                if pidfd >= 0:
                    os.close(pidfd)
            return
        if received_fds:
            raise ValueError(f"{op!r} request must not carry file descriptors")
        if op == "verify_prelaunch":
            run_id = request["run_id"]
            if not self._authorize_run_operation(
                peer_credentials, run_id, "verify_prelaunch", request
            ):
                _send(conn, {"ok": False, "error": "TCB_OPERATION_CAPABILITY_DENIED"})
                return
            handle = self.controller._runs.get(run_id)
            if handle is None:
                _send(conn, {"ok": False, "error": "RUN_NOT_ENROLLED"})
                return
            result = self.controller.verify_prelaunch_policy(handle)
            _send(conn, {"ok": True, "result": result})
            return
        if op == "finalize":
            run_id = request["run_id"]
            if not self._authorize_run_operation(
                peer_credentials, run_id, "finalize", request
            ):
                _send(conn, {"ok": False, "error": "TCB_OPERATION_CAPABILITY_DENIED"})
                return
            handle = self.controller._runs.get(run_id)
            if handle is None:
                _send(conn, {"ok": False, "error": "RUN_NOT_ENROLLED"})
                return
            try:
                self.controller.stop_exact_invocation(
                    handle.identity, float(request.get("timeout_seconds", 5.0))
                )
                observation = self.controller.observe_after_stop(handle.identity)
                bundle = self.controller.attest_after_stop(handle.identity, observation)
                verdict = evaluate_run_envelope(
                    handle.identity,
                    observation,
                    enrollment_signature=bundle.enrollment_signature,
                    observation_signature=bundle.observation_signature,
                    attestation_public_key=bundle.public_key,
                    expected_key_id=bundle.key_id,
                    expected_public_key_fingerprint=self.controller.expected_public_key_fingerprint,
                )
                _send(conn, {
                    "ok": True,
                    "verdict": asdict(verdict),
                    "observation": asdict(observation),
                    "attestation_bundle": asdict(bundle),
                })
            finally:
                self.controller.close_run(handle)
                self._revoke_operation_capabilities(run_id)
            return
        if op == "abort":
            run_id = request["run_id"]
            if not self._authorize_run_operation(
                peer_credentials, run_id, "abort", request
            ):
                _send(conn, {"ok": False, "error": "TCB_OPERATION_CAPABILITY_DENIED"})
                return
            handle = self.controller._runs.get(run_id)
            if handle is None:
                _send(conn, {"ok": True, "already_closed": True})
                return
            try:
                self.controller.stop_exact_invocation(
                    handle.identity, float(request.get("timeout_seconds", 5.0))
                )
                _send(conn, {"ok": True, "aborted": True})
            finally:
                self.controller.close_run(handle)
                self._revoke_operation_capabilities(run_id)
            return
        _send(conn, {"ok": False, "error": "UNKNOWN_OPERATION"})

    def _handle(self, conn: socket.socket) -> None:
        """Compatibility wrapper for one blocking request; production uses the selector loop."""
        peer_credentials = self._peer_credentials(conn)
        _peer_pid, peer_uid, peer_gid = peer_credentials
        if peer_uid not in self.allowed_client_uids or peer_gid != self.backend_gid:
            _send(conn, {"ok": False, "error": "CLIENT_CREDENTIALS_NOT_AUTHORIZED"})
            return
        packet, received_fds = _receive_request_packet(
            conn,
            expected_peer_credentials=peer_credentials,
            timeout_seconds=self.request_timeout_seconds,
            max_packet_bytes=self.max_request_bytes,
        )
        try:
            self._handle_packet(conn, peer_credentials, packet, received_fds)
        finally:
            close_fds(received_fds)

    def _serve_connections(
        self,
        server: socket.socket,
        *,
        stop_event=None,
    ) -> None:
        """Dispatch only readable one-record clients with bounded active ingress.

        This is intentionally a single-threaded state machine: all enroll,
        finalize, abort, WAL, UnitPin and recovery mutations remain serialized.
        Idle peers consume one bounded slot until their absolute accept deadline,
        but never block reads or dispatch for another peer.
        """
        if not hasattr(socket, "SO_PASSCRED") or not hasattr(socket, "SCM_CREDENTIALS"):
            raise RuntimeError("Linux per-message AF_UNIX credentials are required")
        if server.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) != 1:
            raise RuntimeError("TCB listener must enable SO_PASSCRED before listen")
        server.setblocking(False)

        selector = selectors.DefaultSelector()
        selector.register(server, selectors.EVENT_READ, data=None)
        clients: dict[socket.socket, tuple[tuple[int, int, int], float, bool]] = {}

        def close_client(conn: socket.socket) -> None:
            clients.pop(conn, None)
            try:
                selector.unregister(conn)
            except (KeyError, ValueError):
                pass
            try:
                conn.close()
            except OSError:
                pass

        try:
            while stop_event is None or not stop_event.is_set():
                self._reap_pending_recoveries()
                now = time.monotonic()
                for conn, (_peer, deadline, _reserved) in list(clients.items()):
                    if now >= deadline:
                        close_client(conn)

                deadlines = [deadline for _peer, deadline, _reserved in clients.values()]
                timeout = max(0.0, min(deadlines) - time.monotonic()) if deadlines else None
                if getattr(self, "_pending_reap_retry_at", None):
                    timeout = 1.0 if timeout is None else min(timeout, 1.0)
                if stop_event is not None:
                    timeout = 0.05 if timeout is None else min(timeout, 0.05)
                events = selector.select(timeout)

                for key, _mask in events:
                    if key.fileobj is server:
                        while True:
                            try:
                                conn, _address = server.accept()
                            except BlockingIOError:
                                break
                            except InterruptedError:
                                continue
                            except OSError:
                                break

                            try:
                                peer_credentials = self._peer_credentials(conn)
                                peer_pid, peer_uid, peer_gid = peer_credentials
                                if (
                                    peer_uid not in self.allowed_client_uids
                                    or peer_gid != self.backend_gid
                                ):
                                    conn.close()
                                    continue
                                # Limit idle admission by process identity, not
                                # UID. One PID cannot fill the listener with
                                # many idle socket descriptors.
                                same_pid_pending = sum(
                                    1 for active_peer, _deadline, _reserved
                                    in clients.values() if active_peer[0] == peer_pid
                                )
                                if same_pid_pending >= self.max_pending_connections_per_pid:
                                    conn.close()
                                    continue
                                reserved = False
                                if len(clients) >= self.max_active_connections:
                                    if not self._is_registered_capability_peer(peer_credentials):
                                        conn.close()
                                        continue
                                    reserved_count = sum(
                                        1 for _active_peer, _deadline, active_reserved
                                        in clients.values() if active_reserved
                                    )
                                    if reserved_count >= self.max_reserved_authenticated_connections:
                                        conn.close()
                                        continue
                                    reserved = True
                                # Linux AF_UNIX accepted sockets inherit this
                                # listener option. Fail closed rather than
                                # enabling it late after a record may be queued.
                                if conn.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) != 1:
                                    conn.close()
                                    continue
                                deadline = time.monotonic() + self.first_record_timeout_seconds
                                selector.register(
                                    conn,
                                    selectors.EVENT_READ,
                                    data=(peer_credentials, deadline, reserved),
                                )
                                clients[conn] = (peer_credentials, deadline, reserved)
                            except Exception:
                                try:
                                    conn.close()
                                except OSError:
                                    pass
                                continue
                        continue

                    conn = key.fileobj
                    state = clients.get(conn)
                    if state is None:
                        continue
                    peer_credentials, deadline, _reserved = state
                    if time.monotonic() >= deadline:
                        close_client(conn)
                        continue

                    received_fds: list[int] = []
                    try:
                        packet, received_fds = _receive_request_packet(
                            conn,
                            expected_peer_credentials=peer_credentials,
                            max_packet_bytes=self.max_request_bytes,
                            nonblocking=True,
                        )
                    except BlockingIOError:
                        # Readiness may become stale; keep the bounded client
                        # registered and let its original absolute deadline win.
                        continue
                    except Exception as exc:
                        try:
                            _send(conn, {
                                "ok": False,
                                "error": "TCB_REQUEST_FAILED",
                                "detail": f"{type(exc).__name__}: {exc}",
                            })
                        except Exception:
                            pass
                        close_client(conn)
                        continue

                    try:
                        if packet:
                            self._handle_packet(
                                conn, peer_credentials, packet, received_fds
                            )
                        # Empty records and EOF are both terminal for this
                        # one-request-per-connection protocol.
                    except Exception as exc:
                        try:
                            _send(conn, {
                                "ok": False,
                                "error": "TCB_REQUEST_FAILED",
                                "detail": f"{type(exc).__name__}: {exc}",
                            })
                        except Exception:
                            pass
                    finally:
                        close_fds(received_fds)
                        close_client(conn)
        finally:
            for conn in list(clients):
                close_client(conn)
            selector.unregister(server)
            selector.close()

    def serve_forever(self) -> None:
        # The TCB process holds signing/monotonic-anchor authority. Never allow
        # same-UID peers to inspect its memory through procfs or ptrace.
        from sandbox.process_hardening import set_dumpable
        set_dumpable(0)
        self.socket_path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
        parent_fd = os.open(
            self.socket_path.parent,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            parent_st = os.fstat(parent_fd)
            if not stat.S_ISDIR(parent_st.st_mode) or parent_st.st_uid != os.getuid():
                raise RuntimeError("TCB runtime directory must be a real directory owned by TCB UID")
            # Backend needs pathname traversal, but not directory listing or
            # mutation. The socket itself is group-backend 0660; other users
            # receive execute-only traversal and still cannot connect.
            os.fchmod(parent_fd, 0o711)
            secured_st = os.fstat(parent_fd)
            if stat.S_IMODE(secured_st.st_mode) != 0o711:
                raise RuntimeError("TCB runtime directory could not be restricted to 0711")
        finally:
            os.close(parent_fd)
        try:
            self.socket_path.unlink()
        except FileNotFoundError:
            pass
        if not hasattr(socket, "SO_PASSCRED") or not hasattr(socket, "SCM_CREDENTIALS"):
            raise RuntimeError("Linux per-message AF_UNIX credentials are required")
        server = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            # Set this before bind/listen so credentials are attached even when
            # a client sends immediately after connect, before accept() runs.
            server.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            if server.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) != 1:
                raise RuntimeError("TCB listener failed to enable SO_PASSCRED")
            server.bind(str(self.socket_path))
            os.chown(self.socket_path, os.getuid(), self.backend_gid)
            os.chmod(self.socket_path, 0o660)
            socket_st = self.socket_path.lstat()
            if (
                not stat.S_ISSOCK(socket_st.st_mode)
                or socket_st.st_uid != os.getuid()
                or socket_st.st_gid != self.backend_gid
                or stat.S_IMODE(socket_st.st_mode) != 0o660
            ):
                raise RuntimeError("TCB control socket ownership/mode did not match backend-only policy")
            server.listen(self.max_active_connections)
            self._serve_connections(server)
        finally:
            server.close()
            try:
                self.socket_path.unlink()
            except FileNotFoundError:
                pass
            self.controller.close()


def main() -> int:
    from sandbox.process_hardening import set_dumpable
    set_dumpable(0)
    config_path = Path(os.environ.get("FRONTIER_TCB_CONFIG", "/etc/frontier-tcb/config.json"))
    config = _read_config(config_path)
    daemon = SystemdTcbDaemon(config)
    daemon.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())