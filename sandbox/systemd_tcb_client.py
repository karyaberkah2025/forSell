"""Unprivileged backend client for the separate FRONTIER systemd TCB daemon."""
from __future__ import annotations

import array
import fcntl
import json
import os
import socket
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from sandbox.run_envelope import RunEnvelopeIdentity
from sandbox.fd_hygiene import close_fds, cmsg_cloexec_flag, extract_scm_rights_fds


class TcbClientError(RuntimeError):
    pass


def _validate_operation_capability(value: Any, operation: str) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(ch not in "0123456789abcdef" for ch in value)
    ):
        raise TcbClientError(f"TCB {operation} capability is missing or malformed")
    return value


def _decode_single_fd_response(
    raw: bytes,
    ancillary,
    flags: int,
) -> tuple[dict[str, Any], int]:
    """Decode one successful TCB response and transfer exactly one safe FD.

    Any parse, truncation, result, count, or CLOEXEC failure closes every
    descriptor received through SCM_RIGHTS before propagating the error.
    """
    received_fds = extract_scm_rights_fds(ancillary)
    transfer_fd = -1
    try:
        truncation_flags = (
            getattr(socket, "MSG_CTRUNC", 0) | getattr(socket, "MSG_TRUNC", 0)
        )
        if flags & truncation_flags:
            raise TcbClientError("TCB response packet or ancillary data was truncated")

        result = json.loads(raw.decode("utf-8", "strict"))
        if not isinstance(result, dict):
            raise TcbClientError("TCB response must be a JSON object")
        if result.get("ok") is not True:
            detail = result.get("detail") or result.get("error") or "TCB enrollment failed"
            raise TcbClientError(str(detail))
        if len(received_fds) != 1:
            raise TcbClientError(
                f"TCB must return exactly one cgroup FD; received {len(received_fds)}"
            )

        transfer_fd = received_fds.pop()
        if os.get_inheritable(transfer_fd):
            raise TcbClientError("received cgroup FD is unexpectedly inheritable")
        # FD 3 is reserved by the native clone3 launcher's control protocol.
        # SCM_RIGHTS allocates the lowest available descriptor, so move a
        # received cgroup FD out of that reserved slot before returning it.
        if transfer_fd < 4:
            safe_fd = fcntl.fcntl(transfer_fd, fcntl.F_DUPFD_CLOEXEC, 4)
            original_fd = transfer_fd
            transfer_fd = safe_fd
            os.close(original_fd)
        return result, transfer_fd
    except BaseException:
        close_fds(received_fds)
        if transfer_fd >= 0:
            close_fds((transfer_fd,))
        raise


@dataclass
class RemoteTcbRun:
    identity: RunEnvelopeIdentity
    enrollment_signature: Mapping[str, Any]
    leaf_fd: int
    leaf_path: Path
    public_key_fingerprint: str
    worker_uid: int
    worker_gid: int
    verify_prelaunch_capability: str = field(default="", repr=False)
    finalize_capability: str = field(default="", repr=False)
    abort_capability: str = field(default="", repr=False)

    def close(self) -> None:
        if self.leaf_fd >= 0:
            import os
            os.close(self.leaf_fd)
            self.leaf_fd = -1


class SystemdTcbClient:
    def __init__(
        self,
        socket_path: str | Path,
        *,
        expected_tcb_uid: int,
        expected_public_key_fingerprint: str,
    ):
        if len(expected_public_key_fingerprint) != 64:
            raise ValueError("expected TCB public-key fingerprint must be SHA-256 hex")
        self.socket_path = str(socket_path)
        self.expected_tcb_uid = expected_tcb_uid
        self.expected_public_key_fingerprint = expected_public_key_fingerprint

    def _connect(self) -> socket.socket:
        sock_type = socket.SOCK_SEQPACKET | getattr(socket, "SOCK_CLOEXEC", 0)
        conn = socket.socket(socket.AF_UNIX, sock_type)
        try:
            # PEP 446 already defaults new descriptors to non-inheritable; set
            # and read back CLOEXEC explicitly because this socket is a control
            # plane credential and must never cross an exec boundary.
            conn.set_inheritable(False)
            if conn.get_inheritable():
                raise TcbClientError("TCB control socket unexpectedly became inheritable")
            conn.connect(self.socket_path)
            raw = conn.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
            )
            _pid, uid, _gid = struct.unpack("3i", raw)
            if uid != self.expected_tcb_uid:
                raise TcbClientError(
                    f"TCB peer UID mismatch: expected {self.expected_tcb_uid}, observed {uid}"
                )
            return conn
        except BaseException:
            conn.close()
            raise

    def _request(
        self, payload: Mapping[str, Any], *, expect_fd: bool = False,
        send_fd: int | None = None,
    ):
        conn = self._connect()
        try:
            raw_request = json.dumps(
                payload, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
            if send_fd is None:
                conn.sendall(raw_request)
            else:
                if type(send_fd) is not int or send_fd < 0:
                    raise ValueError("send_fd must be a non-negative exact descriptor")
                if os.get_inheritable(send_fd):
                    raise TcbClientError("sealed payload FD must be non-inheritable before SCM_RIGHTS transfer")
                rights = array.array("i", [send_fd])
                sent = conn.sendmsg(
                    [raw_request],
                    [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)],
                )
                if sent != len(raw_request):
                    raise TcbClientError("short send of TCB request and sealed payload FD")
            if not expect_fd:
                raw = conn.recv(1024 * 1024)
                result = json.loads(raw.decode("utf-8", "strict"))
                if not result.get("ok"):
                    raise TcbClientError(result.get("detail") or result.get("error", "TCB request failed"))
                return result
            raw, ancillary, flags, _address = conn.recvmsg(
                1024 * 1024,
                socket.CMSG_SPACE(4 * struct.calcsize("i")),
                cmsg_cloexec_flag(),
            )
            return _decode_single_fd_response(raw, ancillary, flags)
        finally:
            conn.close()

    def ping(self) -> Mapping[str, Any]:
        result = self._request({"op": "ping"})
        if result.get("public_key_fingerprint") != self.expected_public_key_fingerprint:
            raise TcbClientError("TCB public-key fingerprint differs from out-of-band pin")
        if result.get("tcb_authority_present") is not True:
            raise TcbClientError("TCB authority self-check failed")
        if result.get("startup_recovery_complete") is not True:
            raise TcbClientError("TCB startup orphan recovery is not complete")
        # Run inventory and quarantine details are intentionally not exposed
        # by the health endpoint.
        return result

    def policy_binding(self) -> Mapping[str, Any]:
        return self._request({"op": "policy_binding"})["policy_binding"]

    def enroll(
        self, *, run_id: str, policy_manifest: Mapping[str, Any],
        payload_fd: int,
    ) -> RemoteTcbRun:
        if type(payload_fd) is not int or payload_fd < 0:
            raise ValueError("enroll requires a valid sealed payload FD")
        result, leaf_fd = self._request(
            {"op": "enroll", "run_id": run_id, "policy_manifest": dict(policy_manifest)},
            expect_fd=True,
            send_fd=payload_fd,
        )
        try:
            if result.get("public_key_fingerprint") != self.expected_public_key_fingerprint:
                try:
                    self.abort(
                        RemoteTcbRun(
                            identity=RunEnvelopeIdentity(**result["identity"]),
                            enrollment_signature=result["enrollment_signature"],
                            leaf_fd=-1,
                            leaf_path=Path(result["leaf_path"]),
                            public_key_fingerprint=result.get("public_key_fingerprint", ""),
                            worker_uid=int(result["worker_uid"]),
                            worker_gid=int(result["worker_gid"]),
                            abort_capability=_validate_operation_capability(
                                result.get("operation_capabilities", {}).get("abort"), "abort"
                            ),
                        )
                    )
                except Exception:
                    pass
                raise TcbClientError("enrollment returned a public key outside the pinned trust set")
            run = RemoteTcbRun(
                identity=RunEnvelopeIdentity(**result["identity"]),
                enrollment_signature=result["enrollment_signature"],
                leaf_fd=leaf_fd,
                leaf_path=Path(result["leaf_path"]),
                public_key_fingerprint=result["public_key_fingerprint"],
                worker_uid=int(result["worker_uid"]),
                worker_gid=int(result["worker_gid"]),
                verify_prelaunch_capability=_validate_operation_capability(
                    result.get("operation_capabilities", {}).get("verify_prelaunch"),
                    "verify_prelaunch",
                ),
                finalize_capability=_validate_operation_capability(
                    result.get("operation_capabilities", {}).get("finalize"), "finalize"
                ),
                abort_capability=_validate_operation_capability(
                    result.get("operation_capabilities", {}).get("abort"), "abort"
                ),
            )
            leaf_fd = -1  # Ownership transferred to RemoteTcbRun.
            return run
        except BaseException:
            if leaf_fd >= 0:
                close_fds((leaf_fd,))
            raise

    def verify_prelaunch(self, run: RemoteTcbRun) -> Mapping[str, Any]:
        return self._request({
            "op": "verify_prelaunch",
            "run_id": run.identity.run_id,
            "capability": run.verify_prelaunch_capability,
        })["result"]

    def finalize(self, run: RemoteTcbRun, *, timeout_seconds: float = 5.0) -> Mapping[str, Any]:
        return self._request({
            "op": "finalize",
            "run_id": run.identity.run_id,
            "capability": run.finalize_capability,
            "timeout_seconds": timeout_seconds,
        })

    def abort(self, run: RemoteTcbRun, *, timeout_seconds: float = 5.0) -> Mapping[str, Any]:
        return self._request({
            "op": "abort",
            "run_id": run.identity.run_id,
            "capability": run.abort_capability,
            "timeout_seconds": timeout_seconds,
        })
