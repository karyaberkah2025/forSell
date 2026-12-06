"""Root-owned monotonic WAL anchor broker for the FRONTIER TCB.

This service stores only per-run high-water sequence/digest pairs. It does not
interpret workload state and does not authorize a StopUnit. Its trust purpose
is narrower: a process running as the TCB UID cannot roll back or truncate the
WAL head stored in this root-owned directory.
"""
from __future__ import annotations

import errno
import fcntl
import json
import math
import os
import re
import socket
import stat
import select
import struct
from pathlib import Path
from typing import Any

_RUN_ID_RE = re.compile(r"run-[0-9a-f]{24}\Z", re.ASCII)
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_ZERO = "0" * 64
_SCHEMA = "frontier-monotonic-anchor-v1"
_MAX_PACKET = 4096
_SO_PEERPIDFD = 77  # Linux UAPI: kernel-pinned pidfd for the connecting peer.


class AnchorBrokerError(RuntimeError):
    pass


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8", "strict")


class AnchorStore:
    """Atomic root-owned anchor store. Locking is serialized across processes."""

    def __init__(
        self,
        state_dir: str | os.PathLike[str],
        *,
        owner_uid: int = 0,
        owner_gid: int = 0,
    ) -> None:
        self.state_dir = os.fspath(state_dir)
        self.owner_uid = owner_uid
        self.owner_gid = owner_gid
        if type(owner_uid) is not int or owner_uid < 0 or type(owner_gid) is not int or owner_gid < 0:
            raise ValueError("anchor directory owner IDs are invalid")
        self._verify_directory()

    def _verify_directory(self) -> None:
        fd = os.open(
            self.state_dir,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            st = os.fstat(fd)
            if (
                not stat.S_ISDIR(st.st_mode)
                or st.st_uid != self.owner_uid
                or st.st_gid != self.owner_gid
                or stat.S_IMODE(st.st_mode) != 0o700
            ):
                raise AnchorBrokerError("anchor state directory owner/mode is not trusted")
        finally:
            os.close(fd)

    @staticmethod
    def _validate_run_id(run_id: object) -> str:
        if type(run_id) is not str or _RUN_ID_RE.fullmatch(run_id) is None:
            raise ValueError("run_id is malformed")
        return run_id

    @staticmethod
    def _validate_head(sequence: object, digest: object) -> tuple[int, str]:
        if type(sequence) is not int or sequence < 0:
            raise ValueError("anchor sequence must be a non-negative exact integer")
        if type(digest) is not str or _SHA256_RE.fullmatch(digest) is None:
            raise ValueError("anchor digest must be lowercase SHA-256 hex")
        if sequence == 0 and digest != _ZERO:
            raise ValueError("empty anchor must use the zero digest")
        return sequence, digest

    def _open_dir(self) -> int:
        fd = os.open(
            self.state_dir,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        st = os.fstat(fd)
        if (
            not stat.S_ISDIR(st.st_mode)
            or st.st_uid != self.owner_uid
            or st.st_gid != self.owner_gid
            or stat.S_IMODE(st.st_mode) != 0o700
        ):
            os.close(fd)
            raise AnchorBrokerError("anchor state directory changed after startup")
        return fd

    def _read_unlocked(self, dir_fd: int, run_id: str) -> tuple[int, str]:
        name = run_id + ".json"
        try:
            fd = os.open(
                name,
                os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=dir_fd,
            )
        except FileNotFoundError:
            return 0, _ZERO
        except OSError as exc:
            raise AnchorBrokerError("anchor record cannot be opened safely") from exc
        try:
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_uid != self.owner_uid
                or st.st_gid != self.owner_gid
                or stat.S_IMODE(st.st_mode) != 0o600
                or st.st_nlink != 1
                or st.st_size <= 0
                or st.st_size > 1024
            ):
                raise AnchorBrokerError("anchor record metadata is not trusted")
            raw = os.pread(fd, st.st_size, 0)
            if len(raw) != st.st_size:
                raise AnchorBrokerError("anchor record read was incomplete")
        finally:
            os.close(fd)
        try:
            record = json.loads(raw.decode("utf-8", "strict"))
            if type(record) is not dict or set(record) != {
                "schema", "run_id", "sequence", "digest"
            }:
                raise ValueError("unexpected anchor record shape")
            # The high-water record is an independent trust anchor. Reject
            # duplicate JSON keys and alternate encodings even if they decode
            # to the same Python mapping as the anchored value.
            if raw != _canonical(record):
                raise ValueError("anchor record is not canonical JSON")
            if record["schema"] != _SCHEMA or record["run_id"] != run_id:
                raise ValueError("anchor identity mismatch")
            return self._validate_head(record["sequence"], record["digest"])
        except (UnicodeError, ValueError, TypeError, KeyError) as exc:
            raise AnchorBrokerError("anchor record is malformed or tampered") from exc

    def read_head(self, run_id: str) -> tuple[int, str]:
        run_id = self._validate_run_id(run_id)
        dir_fd = self._open_dir()
        try:
            return self._read_unlocked(dir_fd, run_id)
        finally:
            os.close(dir_fd)

    def compare_and_swap(
        self,
        run_id: str,
        expected_sequence: int,
        expected_digest: str,
        replacement_sequence: int,
        replacement_digest: str,
    ) -> bool:
        run_id = self._validate_run_id(run_id)
        expected = self._validate_head(expected_sequence, expected_digest)
        replacement = self._validate_head(replacement_sequence, replacement_digest)
        if replacement[0] != expected[0] + 1:
            raise ValueError("anchor replacement must advance exactly one sequence")
        dir_fd = self._open_dir()
        lock_fd = -1
        temp_name = None
        try:
            lock_fd = os.open(
                ".anchor.lock",
                os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NOFOLLOW", 0),
                0o600,
                dir_fd=dir_fd,
            )
            lock_st = os.fstat(lock_fd)
            if (
                not stat.S_ISREG(lock_st.st_mode)
                or lock_st.st_uid != self.owner_uid
                or lock_st.st_gid != self.owner_gid
                or stat.S_IMODE(lock_st.st_mode) != 0o600
                or lock_st.st_nlink != 1
            ):
                raise AnchorBrokerError("anchor lock metadata is not trusted")
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            current = self._read_unlocked(dir_fd, run_id)
            if current != expected:
                return False

            record = {
                "schema": _SCHEMA,
                "run_id": run_id,
                "sequence": replacement[0],
                "digest": replacement[1],
            }
            payload = _canonical(record)
            temp_name = f".{run_id}.{os.getpid()}.{os.urandom(8).hex()}.tmp"
            fd = os.open(
                temp_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL
                | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
                0o600,
                dir_fd=dir_fd,
            )
            try:
                os.fchown(fd, self.owner_uid, self.owner_gid)
                os.fchmod(fd, 0o600)
                view = memoryview(payload)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError("short write to anchor record")
                    view = view[written:]
                os.fsync(fd)
                st = os.fstat(fd)
                if (
                    not stat.S_ISREG(st.st_mode)
                    or st.st_uid != self.owner_uid
                    or st.st_gid != self.owner_gid
                    or stat.S_IMODE(st.st_mode) != 0o600
                    or st.st_nlink != 1
                ):
                    raise AnchorBrokerError("new anchor record metadata is not trusted")
            finally:
                os.close(fd)
            os.rename(temp_name, run_id + ".json", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            temp_name = None
            os.fsync(dir_fd)
            return True
        except OSError as exc:
            raise AnchorBrokerError("could not atomically update anchor head") from exc
        finally:
            if temp_name is not None:
                try:
                    os.unlink(temp_name, dir_fd=dir_fd)
                except OSError:
                    pass
            if lock_fd >= 0:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                finally:
                    os.close(lock_fd)
            os.close(dir_fd)


class AnchorBroker:
    def __init__(self, config: dict[str, Any], *, store: AnchorStore | None = None) -> None:
        self.socket_path = Path(config.get("socket_path", "/run/frontier-wal-anchor/anchor.sock"))
        self.tcb_uid = config.get("tcb_uid")
        self.tcb_gid = config.get("tcb_gid")
        self.tcb_cgroup = config.get("tcb_cgroup")
        self.timeout_seconds = config.get("request_timeout_seconds", 2.0)
        if type(self.tcb_uid) is not int or self.tcb_uid <= 0:
            raise ValueError("tcb_uid must be a positive exact integer")
        if type(self.tcb_gid) is not int or self.tcb_gid <= 0:
            raise ValueError("tcb_gid must be a positive exact integer")
        if (
            type(self.tcb_cgroup) is not str
            or not self.tcb_cgroup.startswith("/")
            or self.tcb_cgroup != os.path.normpath(self.tcb_cgroup)
            or self.tcb_cgroup == "/"
        ):
            raise ValueError("tcb_cgroup must be an absolute canonical cgroup path")
        if (
            type(self.timeout_seconds) not in (int, float)
            or not math.isfinite(self.timeout_seconds)
            or self.timeout_seconds <= 0
            or self.timeout_seconds > 10
        ):
            raise ValueError("request_timeout_seconds must be in (0, 10]")
        state_dir = config.get("state_dir", "/var/lib/frontier-wal-anchor")
        self.store = store or AnchorStore(state_dir)

    def _dispatch(self, request: object) -> dict[str, object]:
        if type(request) is not dict:
            raise ValueError("request must be a JSON object")
        op = request.get("op")
        run_id = AnchorStore._validate_run_id(request.get("run_id"))
        if op == "read" and set(request) == {"op", "run_id"}:
            sequence, digest = self.store.read_head(run_id)
            return {"ok": True, "sequence": sequence, "digest": digest}
        if op == "cas" and set(request) == {"op", "run_id", "expected", "replacement"}:
            expected = request["expected"]
            replacement = request["replacement"]
            if type(expected) is not dict or set(expected) != {"sequence", "digest"}:
                raise ValueError("expected anchor head is malformed")
            if type(replacement) is not dict or set(replacement) != {"sequence", "digest"}:
                raise ValueError("replacement anchor head is malformed")
            advanced = self.store.compare_and_swap(
                run_id,
                expected["sequence"], expected["digest"],
                replacement["sequence"], replacement["digest"],
            )
            return {"ok": True, "advanced": advanced}
        raise ValueError("unknown or malformed anchor operation")

    @staticmethod
    def _process_start_time(pid: int) -> str | None:
        try:
            raw = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        except (OSError, UnicodeError):
            return None
        close = raw.rfind(")")
        if close < 0:
            return None
        fields = raw[close + 2:].split()
        return fields[19] if len(fields) > 19 and fields[19].isdecimal() else None

    def _peer_is_authorized(self, pid: int, peer_uid: int, peer_gid: int) -> tuple[bool, str | None]:
        if (
            type(pid) is not int or pid <= 0
            or peer_uid != self.tcb_uid or peer_gid != self.tcb_gid
        ):
            return False, None
        try:
            status = Path(f"/proc/{pid}/status").read_text(encoding="ascii")
            cgroup = Path(f"/proc/{pid}/cgroup").read_text(encoding="ascii")
        except (OSError, UnicodeError):
            return False, None
        values: dict[str, list[int]] = {}
        for line in status.splitlines():
            if line.startswith("Uid:") or line.startswith("Gid:"):
                fields = line.split()
                try:
                    values[fields[0][:-1]] = [int(item, 10) for item in fields[1:]]
                except (ValueError, IndexError):
                    return False, None
        if (
            values.get("Uid") != [self.tcb_uid] * 4
            or values.get("Gid") != [self.tcb_gid] * 4
        ):
            return False, None
        unified = [
            line.split(":", 2)[2]
            for line in cgroup.splitlines()
            if line.startswith("0::")
        ]
        if unified != [self.tcb_cgroup]:
            return False, None
        start_time = self._process_start_time(pid)
        return (start_time is not None), start_time

    @staticmethod
    def _pidfd_alive(pidfd: int) -> bool:
        poller = select.poll()
        poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
        return not bool(poller.poll(0))

    @staticmethod
    def _close_received_rights(ancillary: list[tuple[int, int, bytes]]) -> bool:
        """Close every FD installed by recvmsg and report SCM_RIGHTS presence.

        A rejected packet can still install descriptors in this process. In
        particular, MSG_CTRUNC does not relieve the receiver of closing the
        descriptors that did fit in the ancillary buffer.
        """
        if not hasattr(socket, "SCM_RIGHTS"):
            return False
        received = False
        item_size = struct.calcsize("i")
        for level, kind, data in ancillary:
            if level != socket.SOL_SOCKET or kind != socket.SCM_RIGHTS:
                continue
            received = True
            usable_size = len(data) - (len(data) % item_size)
            if usable_size <= 0:
                continue
            descriptors = struct.unpack(
                f"{usable_size // item_size}i", data[:usable_size]
            )
            for descriptor in descriptors:
                try:
                    os.close(descriptor)
                except OSError:
                    # Continue closing the remaining descriptors even if a
                    # malformed/duplicate descriptor was already closed.
                    pass
        return received

    @staticmethod
    def _message_credentials(ancillary: list[tuple[int, int, bytes]]) -> tuple[int, int, int] | None:
        """Return exactly one per-message SCM_CREDENTIALS tuple.

        SO_PEERCRED authenticates the process that established a connection.
        It does not identify a different process after the connected socket FD
        is passed. SO_PASSCRED binds each received packet to its actual sender.
        """
        if not hasattr(socket, "SCM_CREDENTIALS"):
            return None
        credentials = []
        for level, kind, data in ancillary:
            if (
                level == socket.SOL_SOCKET
                and kind == socket.SCM_CREDENTIALS
                and len(data) == struct.calcsize("3i")
            ):
                credentials.append(struct.unpack("3i", data))
            else:
                return None
        if len(credentials) != 1:
            return None
        return credentials[0]

    @staticmethod
    def _pidfd_target_pid(pidfd: int) -> str:
        """Read the exact PID bound to a kernel-issued pidfd."""
        try:
            raw = Path(f"/proc/self/fdinfo/{pidfd}").read_text(encoding="ascii")
        except (OSError, UnicodeError) as exc:
            raise AnchorBrokerError("PEER_PIDFD_FDINFO_UNAVAILABLE") from exc
        rows = []
        for line in raw.splitlines():
            if line.startswith("Pid:"):
                fields = line.split()
                if len(fields) != 2 or not fields[1].isascii() or not fields[1].isdecimal():
                    raise AnchorBrokerError("PEER_PIDFD_FDINFO_MALFORMED")
                rows.append(fields[1])
        if len(rows) != 1:
            raise AnchorBrokerError("PEER_PIDFD_FDINFO_MALFORMED")
        return rows[0]

    def _pin_peer_pidfd(self, conn: socket.socket, peer_pid: int) -> int:
        """Obtain a pidfd atomically bound by AF_UNIX, never by reopening a PID."""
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
                raise AnchorBrokerError("SO_PEERPIDFD_UNSUPPORTED") from exc
            if exc.errno == errno.EINVAL:
                raise AnchorBrokerError("SO_PEERPIDFD_INVALID_OPTION_OR_ABI") from exc
            if exc.errno == errno.ESRCH:
                raise AnchorBrokerError("SO_PEER_ALREADY_EXITED") from exc
            raise
        if len(raw) != struct.calcsize("i"):
            raise AnchorBrokerError("SO_PEERPIDFD_INVALID_LENGTH")
        pidfd = struct.unpack("i", raw)[0]
        if pidfd < 0:
            raise AnchorBrokerError("SO_PEERPIDFD_INVALID_FD")
        try:
            os.set_inheritable(pidfd, False)
            if os.get_inheritable(pidfd):
                raise AnchorBrokerError("SO_PEERPIDFD_INHERITABLE")
            if self._pidfd_target_pid(pidfd) != str(peer_pid):
                raise AnchorBrokerError("SO_PEERPIDFD_PEER_PID_MISMATCH")
            if not self._pidfd_alive(pidfd):
                raise AnchorBrokerError("SO_PEER_ALREADY_EXITED")
            return pidfd
        except BaseException:
            try:
                os.close(pidfd)
            except OSError:
                pass
            raise

    def _handle(self, conn: socket.socket) -> None:
        raw = conn.getsockopt(
            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
        )
        if len(raw) != struct.calcsize("3i"):
            raise AnchorBrokerError("SO_PEERCRED_INVALID_LENGTH")
        peer_pid, peer_uid, peer_gid = struct.unpack("3i", raw)
        pidfd = -1
        try:
            try:
                pidfd = self._pin_peer_pidfd(conn, peer_pid)
            except AnchorBrokerError as exc:
                response = {"ok": False, "error": str(exc)}
                conn.send(_canonical(response))
                return
            authorized, start_time = self._peer_is_authorized(
                peer_pid, peer_uid, peer_gid
            )
            if not authorized or start_time is None or not self._pidfd_alive(pidfd):
                conn.send(_canonical({"ok": False, "error": "UNAUTHORIZED_PEER"}))
                return

            if not hasattr(socket, "SO_PASSCRED") or not hasattr(socket, "SCM_CREDENTIALS"):
                conn.send(_canonical({"ok": False, "error": "PER_MESSAGE_CREDENTIALS_UNAVAILABLE"}))
                return
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            conn.settimeout(float(self.timeout_seconds))
            ancillary_space = (
                socket.CMSG_SPACE(struct.calcsize("3i"))
                + socket.CMSG_SPACE(4 * struct.calcsize("i"))
            )
            # The broker closes every received descriptor below. CLOEXEC
            # additionally prevents a concurrent exec path from inheriting a
            # descriptor during the short interval between recvmsg and close.
            if not hasattr(socket, "MSG_CMSG_CLOEXEC"):
                raise AnchorBrokerError(
                    "MSG_CMSG_CLOEXEC is required to receive ancillary FDs safely"
                )
            recv_flags = socket.MSG_CMSG_CLOEXEC
            packet, ancillary, flags, _address = conn.recvmsg(
                _MAX_PACKET + 1,
                ancillary_space,
                recv_flags,
            )
            rights_received = self._close_received_rights(ancillary)
            message_credentials = self._message_credentials(ancillary)
            if (
                flags & getattr(socket, "MSG_CTRUNC", 0)
                or flags & getattr(socket, "MSG_TRUNC", 0)
            ):
                response = {"ok": False, "error": "ANCILLARY_DATA_REJECTED"}
            elif rights_received:
                response = {"ok": False, "error": "UNEXPECTED_SCM_RIGHTS"}
            elif message_credentials != (peer_pid, peer_uid, peer_gid):
                response = {"ok": False, "error": "MESSAGE_SENDER_IDENTITY_MISMATCH"}
            elif not packet or len(packet) > _MAX_PACKET:
                response = {"ok": False, "error": "INVALID_PACKET_SIZE"}
            else:
                try:
                    request = json.loads(packet.decode("utf-8", "strict"))
                    response = self._dispatch(request)
                except Exception as exc:
                    response = {
                        "ok": False,
                        "error": "ANCHOR_REQUEST_REJECTED",
                        "detail": type(exc).__name__,
                    }

            # Revalidate the same connected process after request receipt.
            # pidfd prevents PID reuse; starttime + cgroup + credentials
            # prevent another process sharing the UID from using this service.
            authorized_after, start_after = self._peer_is_authorized(
                peer_pid, peer_uid, peer_gid
            )
            if (
                not authorized_after
                or start_after != start_time
                or not self._pidfd_alive(pidfd)
                or self._pidfd_target_pid(pidfd) != str(peer_pid)
            ):
                response = {"ok": False, "error": "PEER_IDENTITY_CHANGED"}
            reply = _canonical(response)
            if conn.send(reply) != len(reply):
                raise AnchorBrokerError("anchor response packet was not sent atomically")
        finally:
            if pidfd >= 0:
                os.close(pidfd)

    def serve_forever(self) -> None:
        if os.geteuid() != 0:
            raise RuntimeError("WAL anchor broker must run as root")
        self.socket_path.parent.mkdir(mode=0o710, parents=True, exist_ok=True)
        parent_fd = os.open(
            self.socket_path.parent,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            parent_st = os.fstat(parent_fd)
            if not stat.S_ISDIR(parent_st.st_mode) or parent_st.st_uid != 0:
                raise RuntimeError("anchor socket directory must be root-owned")
            os.fchown(parent_fd, 0, self.tcb_gid)
            os.fchmod(parent_fd, 0o710)
        finally:
            os.close(parent_fd)

        try:
            socket_st = self.socket_path.lstat()
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISSOCK(socket_st.st_mode) or socket_st.st_uid != 0:
                raise RuntimeError("refusing to replace non-owned anchor socket path")
            self.socket_path.unlink()

        if (
            not hasattr(socket, "SO_PASSCRED")
            or not hasattr(socket, "SCM_CREDENTIALS")
            or not hasattr(socket, "MSG_CMSG_CLOEXEC")
        ):
            raise RuntimeError(
                "Linux per-message credentials and MSG_CMSG_CLOEXEC are required"
            )
        server = socket.socket(
            socket.AF_UNIX, socket.SOCK_SEQPACKET | getattr(socket, "SOCK_CLOEXEC", 0)
        )
        # Configure the listener too, so a first packet cannot race the
        # SO_PASSCRED setup on the accepted socket.
        server.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        server.bind(str(self.socket_path))
        os.chown(self.socket_path, 0, self.tcb_gid)
        os.chmod(self.socket_path, 0o660)
        server.listen(16)
        try:
            while True:
                conn, _ = server.accept()
                with conn:
                    try:
                        self._handle(conn)
                    except (OSError, ValueError):
                        pass
        finally:
            server.close()
            try:
                self.socket_path.unlink()
            except FileNotFoundError:
                pass

def _read_config(path: Path) -> dict[str, Any]:
    fd = os.open(
        path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) not in (0o400, 0o600):
            raise RuntimeError("anchor broker config must be root-owned regular mode 0400/0600")
        raw = os.read(fd, 65536)
        if os.read(fd, 1):
            raise RuntimeError("anchor broker config exceeds 64 KiB")
        return json.loads(raw.decode("utf-8", "strict"))
    finally:
        os.close(fd)


def main() -> int:
    path = Path(os.environ.get("FRONTIER_WAL_ANCHOR_CONFIG", "/etc/frontier-wal-anchor/config.json"))
    AnchorBroker(_read_config(path)).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
