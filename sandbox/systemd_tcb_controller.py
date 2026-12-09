"""Dedicated-UID systemd TCB for run-envelope enrollment and finalization.

This module is intended to run only inside the separately deployed
frontier-tcb.service. It never runs inside a worker unit. The TCB owns the
systemd transient unit and cgroup directory; the worker is created by the
native C clone3 launcher and runs under a distinct UID.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import time
import secrets
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Sequence


from sandbox.run_envelope import (
    CgroupDirectoryPin,
    RunEnvelopeAttestationBundle,
    RunEnvelopeIdentity,
    RunEnvelopeObservation,
    build_enrollment_record_digest,
)
from sandbox.payload_binding import inspect_sealed_payload_fd
from sandbox.policy_manifest import build_policy_digest
from sandbox.tcb_state_wal import JournalIntegrityError, MonotonicAnchor, StopRecoveryJournal
from sandbox.tcb_stop_recovery import StopRecoveryBlocked, StopRecoveryCoordinator

from sandbox.tcb_ed25519 import (
    Ed25519Attestation,
    create_enrollment_signature,
    create_observation_signature,
    export_ed25519_public_key,
    public_key_fingerprint,
    read_ed25519_private_key_fd,
    verify_enrollment_signature,
)


_RUN_ID_RE = re.compile(r"run-[0-9a-f]{24}", re.ASCII)
_INVOCATION_ID_RE = re.compile(r"[0-9a-f]{32}", re.ASCII)
_SHA256_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)


def _normalize_invocation_id(value: object) -> str | None:
    """Normalize systemd Unit.InvocationID (D-Bus ay) to canonical hex."""
    if type(value) is str:
        return (
            value
            if _INVOCATION_ID_RE.fullmatch(value) and value != "0" * 32
            else None
        )
    if type(value) is bytes and len(value) == 16 and value != bytes(16):
        return value.hex()
    if (
        type(value) in (list, tuple)
        and len(value) == 16
        and all(type(item) is int and 0 <= item <= 255 for item in value)
        and any(item != 0 for item in value)
    ):
        return bytes(value).hex()
    return None


class TcbBlocked(RuntimeError):
    """TCB admission or finalization failed closed."""


@dataclass(frozen=True)
class SystemdTcbLimits:
    # Align fixed unit ceilings with the backend's default cgroup contract.
    tasks_max: int = 16
    memory_max_bytes: int = 268435456
    cpu_quota_percent: int = 100
    runtime_max_seconds: int = 120

    def validate(self) -> None:
        for name, value, minimum in (
            ("tasks_max", self.tasks_max, 1),
            ("memory_max_bytes", self.memory_max_bytes, 16 * 1024 * 1024),
            ("cpu_quota_percent", self.cpu_quota_percent, 1),
            ("runtime_max_seconds", self.runtime_max_seconds, 1),
        ):
            if type(value) is not int or value < minimum:
                raise ValueError(f"{name} must be an exact integer >= {minimum}")


@dataclass
class TcbRunHandle:
    identity: RunEnvelopeIdentity
    enrollment_signature: object
    root_pin: CgroupDirectoryPin
    parent_pin: CgroupDirectoryPin
    leaf_fd: int
    leaf_path: Path
    root_path: Path
    unit_policy: Mapping[str, str]
    enrollment_record_path: Path
    resource_policy_verified: bool
    leaf_policy_verified: bool
    policy_manifest: Mapping[str, Any]
    closure_premise_verified: bool
    post_invocation_id: str = ""
    restart_policy: str = ""
    n_restarts: int | None = None
    unit_result: str = ""
    oom_kill_count: int | None = None
    finalizer_kill_attributed: bool = False
    start_intent_record_path: Path | None = None
    controller_nonce: str = ""
    start_intent_sha256: str = ""
    operation_capability_hashes: Mapping[str, str] = field(default_factory=dict)
    systemd_job_result: str = ""
    systemd_pin: object | None = None
    cgroup_proof_fds: dict[str, tuple[int, int, int]] = field(default_factory=dict)
    termination_mode: str = ""
    stop_wal_sequence: int = 0
    stop_wal_digest: str = ""
    pre_stop_n_restarts: int | None = None
    post_active_state: str = ""
    post_sub_state: str = ""
    post_control_group: str = ""
    cgroup_kill_requested: bool = False


class SystemdTcbController:
    @staticmethod
    def _proc_start_time(pid: int) -> str | None:
        try:
            raw = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        except FileNotFoundError:
            return None
        except (OSError, UnicodeError) as exc:
            raise TcbBlocked("cannot inspect enrolled backend process identity") from exc
        close = raw.rfind(")")
        if close < 0:
            raise TcbBlocked("backend /proc stat record is malformed")
        fields = raw[close + 2:].split()
        return fields[19] if len(fields) > 19 else None

    @staticmethod
    def _current_boot_id() -> str:
        try:
            value = Path("/proc/sys/kernel/random/boot_id").read_text(
                encoding="ascii"
            ).strip()
        except (OSError, UnicodeError) as exc:
            raise TcbBlocked("Linux boot identity is unavailable") from exc
        return value

    @staticmethod
    def _mode_allows_worker_write(st: os.stat_result, worker_uid: int, worker_gid: int) -> bool:
        mode = stat.S_IMODE(st.st_mode)
        if worker_uid == st.st_uid:
            return bool(mode & stat.S_IWUSR)
        if worker_gid == st.st_gid:
            return bool(mode & stat.S_IWGRP)
        return bool(mode & stat.S_IWOTH)

    def _verify_worker_dac_containment(
        self,
        parent_path: Path,
        root_path: Path | None = None,
        leaf_path: Path | None = None,
    ) -> bool:
        """Prove worker DAC cannot mutate cgroup topology or termination controls.

        The clone3 launcher clears supplementary groups before setting the
        worker UID/GID. Scan the mounted cgroup-v2 tree and fail closed if the
        worker could write a cgroup directory, cgroup.procs, or any present
        cgroup.kill control. The enrolled run root must expose cgroup.kill.
        """
        if (
            self.worker_uid <= 0
            or self.worker_uid == self.backend_uid
            or self.worker_gid == self.backend_gid
        ):
            return False
        try:
            cgroup_root = self.cgroup_root.resolve(strict=True)
            parent = parent_path.resolve(strict=True)
            if parent != cgroup_root and cgroup_root not in parent.parents:
                return False
            root = None
            if root_path is not None and leaf_path is not None:
                root = root_path.resolve(strict=True)
                leaf = leaf_path.resolve(strict=True)
                if root.parent != parent or leaf.parent != root:
                    return False

            stack = [cgroup_root]
            visited: set[tuple[int, int]] = set()
            while stack:
                directory = stack.pop()
                directory_st = directory.stat(follow_symlinks=False)
                if not stat.S_ISDIR(directory_st.st_mode):
                    return False
                inode_key = (directory_st.st_dev, directory_st.st_ino)
                if inode_key in visited:
                    return False
                visited.add(inode_key)
                if self._mode_allows_worker_write(
                    directory_st, self.worker_uid, self.worker_gid
                ):
                    return False

                control_st = (directory / "cgroup.procs").stat(follow_symlinks=False)
                if (
                    not stat.S_ISREG(control_st.st_mode)
                    or self._mode_allows_worker_write(
                        control_st, self.worker_uid, self.worker_gid
                    )
                ):
                    return False

                # The TCB finalizer uses cgroup.kill through its pinned run
                # directory FD. The delegated backend group may write this
                # one control file; the worker's cleared credentials may not.
                try:
                    kill_st = (directory / "cgroup.kill").stat(follow_symlinks=False)
                except FileNotFoundError:
                    # Some mounted cgroup-v2 roots do not expose cgroup.kill.
                    # Missing termination control is fatal only for the exact
                    # enrolled run root that the TCB must later terminate.
                    if root is not None and directory == root:
                        return False
                else:
                    if (
                        not stat.S_ISREG(kill_st.st_mode)
                        or self._mode_allows_worker_write(
                            kill_st, self.worker_uid, self.worker_gid
                        )
                    ):
                        return False

                for entry in os.scandir(directory):
                    if entry.is_symlink():
                        return False
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(Path(entry.path))
            return True
        except (OSError, ValueError):
            return False

    @staticmethod
    def _read_oom_kill_count(handle: TcbRunHandle) -> int:
        """Read OOM provenance from the enrollment-pinned memory.events FD.

        Reopening by name would add a second pathname resolution and could
        observe a different object. Missing, stale, malformed, or unreadable
        pinned evidence is a hard pre-stop failure, never a guessed zero.
        """
        try:
            descriptor = handle.cgroup_proof_fds["memory.events"]
            if type(descriptor) is not tuple or len(descriptor) != 3:
                raise ValueError("pinned memory.events descriptor record is malformed")
            raw = SystemdTcbController._read_pinned_file(
                *descriptor, "memory.events"
            ).decode("ascii", "strict")
            values: dict[str, int] = {}
            for line in raw.splitlines():
                fields = line.split()
                if (
                    len(fields) != 2 or not fields[0]
                    or not fields[1].isdecimal() or fields[0] in values
                ):
                    raise ValueError("memory.events contains a malformed or duplicate entry")
                values[fields[0]] = int(fields[1], 10)
            value = values.get("oom_kill")
            if type(value) is not int or value < 0:
                raise ValueError("memory.events omitted a valid oom_kill counter")
            return value
        except (KeyError, OSError, UnicodeError, ValueError, TypeError) as exc:
            raise TcbBlocked(
                "pinned memory.events OOM provenance is unavailable or invalid"
            ) from exc

    def _backend_owner_is_live(self, identity: RunEnvelopeIdentity) -> bool:
        if identity.backend_boot_id != self._current_boot_id():
            return False
        start_time = self._proc_start_time(identity.backend_pid)
        if start_time is None or start_time != identity.backend_start_time:
            return False
        try:
            status = Path(f"/proc/{identity.backend_pid}/status").read_text(
                encoding="ascii"
            )
        except FileNotFoundError:
            return False
        except (OSError, UnicodeError) as exc:
            raise TcbBlocked("cannot verify enrolled backend owner credentials") from exc
        values = {}
        for line in status.splitlines():
            if (
                line.startswith("Uid:")
                or line.startswith("Gid:")
                or line.startswith("State:")
            ):
                fields = line.split()
                if len(fields) >= 2:
                    values[fields[0][:-1]] = fields[1]
        if (
            values.get("Uid") != str(identity.backend_uid)
            or values.get("Gid") != str(identity.backend_gid)
            or values.get("State") in (None, "Z", "X")
        ):
            return False
        return True

    """Systemd/cgroup authority hosted by a dedicated, non-root TCB service."""

    def __init__(
        self,
        *,
        tcb_uid: int,
        tcb_gid: int,
        worker_uid: int,
        worker_gid: int,
        backend_uid: int,
        backend_gid: int,
        private_key_path: str | Path,
        key_id: str,
        expected_public_key_fingerprint: str,
        state_dir: str | Path,
        launcher_path: str | Path,
        launcher_sha256: str,
        cgroup_root: str | Path = "/sys/fs/cgroup",
        systemd_run: str = "/usr/bin/systemd-run",
        systemctl: str = "/usr/bin/systemctl",
        limits: SystemdTcbLimits | None = None,
        command_runner=None,
        wal_anchor: MonotonicAnchor | None = None,
    ):
        if os.getuid() != tcb_uid or os.getgid() != tcb_gid:
            raise TcbBlocked(
                f"TCB process identity mismatch: expected uid/gid {tcb_uid}/{tcb_gid}, "
                f"observed {os.getuid()}/{os.getgid()}"
            )
        if worker_uid == tcb_uid or worker_gid == tcb_gid:
            raise ValueError("worker and TCB must use distinct UID and GID")
        if backend_uid in (tcb_uid, worker_uid) or backend_gid in (tcb_gid, worker_gid):
            raise ValueError("backend, TCB and worker must use distinct UID and GID")
        if not _SHA256_RE.fullmatch(expected_public_key_fingerprint):
            raise ValueError("expected public-key fingerprint must be SHA-256 hex")
        if not _SHA256_RE.fullmatch(launcher_sha256):
            raise ValueError("native launcher SHA-256 pin is malformed")
        self.tcb_uid = tcb_uid
        self.tcb_gid = tcb_gid
        self.worker_uid = worker_uid
        self.worker_gid = worker_gid
        self.backend_uid = backend_uid
        self.backend_gid = backend_gid
        self.key_id = key_id
        self.expected_public_key_fingerprint = expected_public_key_fingerprint
        self.state_dir = Path(state_dir)
        self.cgroup_root = Path(cgroup_root)
        self.systemd_run = systemd_run
        self.systemctl = systemctl
        self.limits = limits or SystemdTcbLimits()
        self.limits.validate()
        self._runner = command_runner or subprocess.run
        self.wal_anchor = wal_anchor
        self._runs: dict[str, TcbRunHandle] = {}
        self._pending_unit_pins: dict[str, object] = {}
        self._self_cgroup_path = self._read_self_cgroup_path()

        self._validate_private_state_dir()
        self.private_key_fd = os.open(
            private_key_path,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        self.private_key = read_ed25519_private_key_fd(
            self.private_key_fd, expected_uid=tcb_uid
        )
        public_key = self.private_key.public_key()
        self.public_key_raw = export_ed25519_public_key(self.private_key)
        if public_key_fingerprint(public_key) != expected_public_key_fingerprint:
            os.close(self.private_key_fd)
            raise TcbBlocked("private key does not match the out-of-band pinned public-key fingerprint")

        self.launcher_path = Path(launcher_path)
        self.launcher_fd = self._open_verified_launcher(self.launcher_path, launcher_sha256)
        self.launcher_sha256 = launcher_sha256

    def _validate_private_state_dir(self) -> None:
        st = self.state_dir.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != self.tcb_uid:
            raise TcbBlocked("TCB state directory must be a directory owned by the TCB UID")
        if stat.S_IMODE(st.st_mode) != 0o700:
            raise TcbBlocked("TCB state directory mode must be exactly 0700")

    @staticmethod
    def _hash_fd(fd: int) -> str:
        digest = hashlib.sha256()
        offset = 0
        while True:
            block = os.pread(fd, 1024 * 1024, offset)
            if not block:
                break
            digest.update(block)
            offset += len(block)
        return digest.hexdigest()

    def _open_verified_launcher(self, path: Path, expected_sha256: str) -> int:
        fd = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != 0:
                raise TcbBlocked("native clone3 launcher must be a root-owned regular file")
            if stat.S_IMODE(st.st_mode) & 0o022:
                raise TcbBlocked("native clone3 launcher must not be group/other writable")
            if self._hash_fd(fd) != expected_sha256:
                raise TcbBlocked("native clone3 launcher SHA-256 pin mismatch")
            return fd
        except Exception:
            os.close(fd)
            raise

    def _run(self, argv: Sequence[str], *, check: bool = True, timeout: float = 10.0):
        result = self._runner(
            list(argv),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            timeout=timeout,
            check=False,
        )
        if check and result.returncode != 0:
            raise TcbBlocked(
                f"systemd command failed ({result.returncode}): "
                f"{' '.join(argv)}: {result.stderr.strip()}"
            )
        return result

    def _show(self, unit: str, property_name: str, *, check: bool = True) -> str:
        result = self._run(
            [self.systemctl, "show", "--property", property_name, "--value", unit],
            check=check,
        )
        return result.stdout.strip()

    @staticmethod
    def _read_self_cgroup_path() -> str:
        rows = [
            line.split(":", 2)[2]
            for line in Path("/proc/self/cgroup").read_text(encoding="ascii").splitlines()
            if line.startswith("0::")
        ]
        if len(rows) != 1 or not rows[0].startswith("/"):
            raise TcbBlocked("TCB cannot establish its own unified cgroup membership")
        return rows[0]

    @property
    def tcb_authority_present(self) -> bool:
        if os.getuid() != self.tcb_uid or os.getgid() != self.tcb_gid:
            return False
        if any(
            self._self_cgroup_path == handle.identity.control_group
            or self._self_cgroup_path.startswith(handle.identity.control_group.rstrip("/") + "/")
            for handle in self._runs.values()
        ):
            return False
        try:
            return Path(self.systemctl).is_file()
        except OSError:
            return False

    def _unit_name(self, run_id: str) -> str:
        if type(run_id) is not str or _RUN_ID_RE.fullmatch(run_id) is None:
            raise ValueError("run_id must be run- followed by 24 lowercase hex characters")
        return f"frontier-run@{run_id}.service"

    def policy_binding(self) -> dict[str, Any]:
        """Return the exact TCB-controlled policy fields the backend must bind."""
        return {
            "systemd_unit_policy": {
                "Type": "exec",
                "Restart": "no",
                "User": "frontier-backend",
                "Slice": "system.slice",
                "Group": "frontier-backend",
                "Delegate": "yes",
                "DelegateSubgroup": "init",
                "KillMode": "control-group",
                "TimeoutStopUSec": "5s",
                "TasksMax": str(self.limits.tasks_max),
                "MemoryMax": str(self.limits.memory_max_bytes),
                "RuntimeMaxUSec": "2min",
                "OOMPolicy": "kill",
            },
            "tcb_execution": {
                "worker_uid": self.worker_uid,
                "worker_gid": self.worker_gid,
                "backend_uid": self.backend_uid,
                "backend_gid": self.backend_gid,
                "launcher_path": str(self.launcher_path),
                "launcher_sha256": self.launcher_sha256,
            },
        }

    def _canonical_policy_digest(self, policy_manifest: Mapping[str, Any]) -> tuple[str, dict[str, str]]:
        if not isinstance(policy_manifest, Mapping):
            raise ValueError("policy_manifest must be a mapping")
        binding = self.policy_binding()
        for key, expected in binding.items():
            if policy_manifest.get(key) != expected:
                raise TcbBlocked(f"backend policy manifest does not match TCB-controlled {key}")
        payload_binding = policy_manifest.get("payload_binding")
        if not isinstance(payload_binding, Mapping) or payload_binding.get("schema") != "frontier-payload-binding-v1":
            raise TcbBlocked("policy manifest omitted the sealed payload binding")
        for name in ("source_sha256", "input_sha256", "payload_sha256"):
            if type(payload_binding.get(name)) is not str or not _SHA256_RE.fullmatch(payload_binding[name]):
                raise TcbBlocked(f"payload binding {name} is malformed")
        for name in ("source_size", "input_size", "payload_size"):
            if type(payload_binding.get(name)) is not int or payload_binding[name] < 0:
                raise TcbBlocked(f"payload binding {name} is malformed")
        owner = policy_manifest.get("backend_owner")
        if not isinstance(owner, Mapping) or set(owner) != {
            "pid", "uid", "gid", "process_start_time", "boot_id"
        }:
            raise TcbBlocked("policy manifest omitted the backend owner binding")
        return build_policy_digest(policy_manifest), dict(binding["systemd_unit_policy"])


    def _persist_enrollment(
        self, identity: RunEnvelopeIdentity, signature: object,
        policy_manifest: Mapping[str, Any], *,
        start_intent_sha256: str, controller_nonce: str,
    ) -> Path:
        if type(start_intent_sha256) is not str or _SHA256_RE.fullmatch(start_intent_sha256) is None:
            raise TcbBlocked("enrollment requires the durable start-intent digest")
        if type(controller_nonce) is not str or re.fullmatch(r"[0-9a-f]{64}", controller_nonce, re.ASCII) is None:
            raise TcbBlocked("enrollment requires the controller nonce")
        target = self.state_dir / f"{identity.run_id}.enrollment.json"
        payload = json.dumps(
            {
                "schema": "frontier-tcb-enrollment-v1",
                "identity": asdict(identity),
                "signature": asdict(signature),
                "public_key_fingerprint": self.expected_public_key_fingerprint,
                "policy_manifest": dict(policy_manifest),
                "start_intent_sha256": start_intent_sha256,
                "controller_nonce": controller_nonce,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
        fd = os.open(
            target,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            0o400,
        )
        try:
            os.fchown(fd, self.tcb_uid, self.tcb_gid)
            if os.write(fd, payload) != len(payload):
                raise OSError("short write persisting TCB enrollment")
            os.fsync(fd)
        finally:
            os.close(fd)
        dir_fd = os.open(self.state_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        return target

    def _persist_start_intent(
        self,
        *,
        run_id: str,
        unit_name: str,
        policy_digest: str,
        payload_digest: str,
        peer_pid: int,
        peer_uid: int,
        peer_gid: int,
        backend_start_time: str,
        backend_boot_id: str,
        operation_capability_hashes: Mapping[str, str],
    ) -> tuple[Path, str, str]:
        """Durably reserve one single-use unit name before systemd side effects.

        This intent is controller-owned provenance, not a signed enrollment.
        An orphan without a matching completed enrollment remains quarantined.
        """
        unit = self._unit_name(run_id)
        if type(unit_name) is not str or unit_name != unit:
            raise TcbBlocked("start intent unit name does not match canonical run ID")
        if type(policy_digest) is not str or not _SHA256_RE.fullmatch(policy_digest):
            raise TcbBlocked("start intent policy digest is malformed")
        if type(payload_digest) is not str or not _SHA256_RE.fullmatch(payload_digest):
            raise TcbBlocked("start intent payload digest is malformed")
        if type(peer_pid) is not int or peer_pid <= 0:
            raise TcbBlocked("start intent backend PID is malformed")
        for name, value in (("peer_uid", peer_uid), ("peer_gid", peer_gid)):
            if type(value) is not int or value < 0:
                raise TcbBlocked(f"start intent {name} is malformed")
        if type(backend_start_time) is not str or not backend_start_time.isdecimal():
            raise TcbBlocked("start intent backend start time is malformed")
        if type(backend_boot_id) is not str or not backend_boot_id:
            raise TcbBlocked("start intent backend boot identity is malformed")
        capability_names = {"verify_prelaunch", "finalize", "abort"}
        if (
            type(operation_capability_hashes) is not dict
            or set(operation_capability_hashes) != capability_names
            or any(
                type(value) is not str
                or _SHA256_RE.fullmatch(value) is None
                for value in operation_capability_hashes.values()
            )
        ):
            raise TcbBlocked("start intent operation capability hashes are malformed")

        nonce = secrets.token_hex(32)
        target = self.state_dir / f"{run_id}.start-intent.json"
        record = {
            "schema": "frontier-tcb-start-intent-v1",
            "sequence": 1,
            "run_id": run_id,
            "unit_name": unit,
            "controller_nonce": nonce,
            "boot_id": self._current_boot_id(),
            "created_unix_ns": time.time_ns(),
            "policy_digest": policy_digest,
            "payload_digest": payload_digest,
            "operation_capability_hashes": dict(operation_capability_hashes),
            "backend_owner": {
                "pid": peer_pid,
                "uid": peer_uid,
                "gid": peer_gid,
                "process_start_time": backend_start_time,
                "boot_id": backend_boot_id,
            },
        }
        payload = json.dumps(
            record,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest()
        flags = (
            os.O_WRONLY | os.O_CREAT | os.O_EXCL
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        )
        fd = os.open(target, flags, 0o400)
        try:
            os.fchown(fd, self.tcb_uid, self.tcb_gid)
            os.fchmod(fd, 0o400)
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short write persisting TCB start intent")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)

        dir_fd = os.open(
            self.state_dir,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            dir_st = os.fstat(dir_fd)
            if (
                not stat.S_ISDIR(dir_st.st_mode)
                or dir_st.st_uid != self.tcb_uid
                or stat.S_IMODE(dir_st.st_mode) != 0o700
            ):
                raise TcbBlocked("TCB start intent directory identity/mode changed")
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        return target, nonce, digest


    @staticmethod
    def _stop_oom_kill_count_before(
        entries: tuple[object, ...] | list[object],
        current_value: int | None,
    ) -> int | None:
        """Reuse the anchored pre-stop OOM snapshot during recovery/retry.

        A retry must not replace the historical STOP_INTENT value with a
        later cgroup counter read. Missing/malformed provenance is BLOCKED.
        """
        stop_intents = [entry for entry in entries if entry.event == "STOP_INTENT"]
        if not stop_intents:
            return current_value
        if len(stop_intents) != 1:
            raise TcbBlocked("WAL contains multiple STOP_INTENT records")
        body = stop_intents[0].body
        if not isinstance(body, Mapping) or "oom_kill_count_before" not in body:
            raise TcbBlocked("STOP_INTENT omitted its pre-stop OOM counter provenance")
        value = body["oom_kill_count_before"]
        if value is not None and (type(value) is not int or value < 0):
            raise TcbBlocked("STOP_INTENT pre-stop OOM counter is malformed")
        return value

    def _stop_journal(self, run_id: str) -> StopRecoveryJournal:
        try:
            return StopRecoveryJournal(
                self.state_dir,
                run_id,
                uid=self.tcb_uid,
                gid=self.tcb_gid,
                anchor=self.wal_anchor,
            )
        except JournalIntegrityError as exc:
            raise TcbBlocked(f"independent stop WAL anchor is unavailable: {exc}") from exc

    def _read_start_intent_record(self, run_id: str) -> tuple[dict[str, Any], str]:
        if type(run_id) is not str or _RUN_ID_RE.fullmatch(run_id) is None:
            raise TcbBlocked("start-intent run ID is malformed")
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            dir_fd = os.open(self.state_dir, flags)
        except OSError as exc:
            raise TcbBlocked("TCB start-intent directory cannot be opened safely") from exc
        try:
            dir_st = os.fstat(dir_fd)
            if (
                not stat.S_ISDIR(dir_st.st_mode)
                or dir_st.st_uid != self.tcb_uid
                or dir_st.st_gid != self.tcb_gid
                or stat.S_IMODE(dir_st.st_mode) != 0o700
            ):
                raise TcbBlocked("TCB start-intent directory owner/mode is not trusted")
            try:
                fd = os.open(
                    f"{run_id}.start-intent.json",
                    os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
                    | getattr(os, "O_NOFOLLOW", 0),
                    dir_fd=dir_fd,
                )
            except OSError as exc:
                raise TcbBlocked("durable TCB start-intent record is missing or unsafe") from exc
            try:
                st = os.fstat(fd)
                if (
                    not stat.S_ISREG(st.st_mode)
                    or st.st_uid != self.tcb_uid
                    or st.st_gid != self.tcb_gid
                    or stat.S_IMODE(st.st_mode) != 0o400
                    or st.st_nlink != 1
                    or st.st_size <= 0
                    or st.st_size > 32768
                ):
                    raise TcbBlocked("durable TCB start-intent metadata is not trusted")
                raw = os.pread(fd, st.st_size, 0)
                if len(raw) != st.st_size:
                    raise TcbBlocked("durable TCB start-intent read was incomplete")
            finally:
                os.close(fd)
        finally:
            os.close(dir_fd)

        try:
            record = json.loads(raw.decode("utf-8", "strict"))
            if type(record) is not dict or set(record) != {
                "schema", "sequence", "run_id", "unit_name", "controller_nonce",
                "boot_id", "created_unix_ns", "policy_digest", "payload_digest",
                "operation_capability_hashes", "backend_owner",
            }:
                raise ValueError("start-intent record shape is invalid")
            canonical = StopRecoveryJournal.canonical_bytes(record)
            if raw != canonical:
                raise ValueError("start-intent record is not canonical JSON")
            if (
                record["schema"] != "frontier-tcb-start-intent-v1"
                or type(record["sequence"]) is not int or record["sequence"] != 1
                or record["run_id"] != run_id
                or record["unit_name"] != self._unit_name(run_id)
                or type(record["controller_nonce"]) is not str
                or re.fullmatch(r"[0-9a-f]{64}", record["controller_nonce"], re.ASCII) is None
                or type(record["boot_id"]) is not str
                or re.fullmatch(
                    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                    record["boot_id"], re.ASCII,
                ) is None
                or type(record["created_unix_ns"]) is not int or record["created_unix_ns"] <= 0
                or type(record["policy_digest"]) is not str
                or _SHA256_RE.fullmatch(record["policy_digest"]) is None
                or type(record["payload_digest"]) is not str
                or _SHA256_RE.fullmatch(record["payload_digest"]) is None
                or type(record["operation_capability_hashes"]) is not dict
                or set(record["operation_capability_hashes"]) != {
                    "verify_prelaunch", "finalize", "abort"
                }
                or any(
                    type(value) is not str or _SHA256_RE.fullmatch(value) is None
                    for value in record["operation_capability_hashes"].values()
                )
                or type(record["backend_owner"]) is not dict
                or set(record["backend_owner"]) != {
                    "pid", "uid", "gid", "process_start_time", "boot_id"
                }
            ):
                raise ValueError("start-intent record values are invalid")
            owner = record["backend_owner"]
            if (
                type(owner["pid"]) is not int or owner["pid"] <= 0
                or type(owner["uid"]) is not int or owner["uid"] < 0
                or type(owner["gid"]) is not int or owner["gid"] < 0
                or type(owner["process_start_time"]) is not str
                or not owner["process_start_time"].isascii()
                or not owner["process_start_time"].isdecimal()
                or type(owner["boot_id"]) is not str
                or not owner["boot_id"]
            ):
                raise ValueError("start-intent backend owner is invalid")
            digest = hashlib.sha256(raw).hexdigest()
            return record, digest
        except (UnicodeError, ValueError, TypeError, KeyError, JournalIntegrityError) as exc:
            raise TcbBlocked("durable TCB start-intent record is malformed or tampered") from exc

    @staticmethod
    def _run_start_intent_body(record: Mapping[str, Any], digest: str) -> dict[str, object]:
        return {
            "schema": "frontier-tcb-run-start-intent-v1",
            "run_id": record["run_id"],
            "unit_name": record["unit_name"],
            "start_intent_sha256": digest,
            "controller_nonce": record["controller_nonce"],
            "boot_id": record["boot_id"],
            "policy_digest": record["policy_digest"],
            "payload_digest": record["payload_digest"],
            "operation_capability_hashes": dict(record["operation_capability_hashes"]),
            "backend_owner": dict(record["backend_owner"]),
        }

    def _verify_start_intent_for_identity(
        self,
        identity: RunEnvelopeIdentity,
        expected_digest: str,
        expected_nonce: str,
    ) -> tuple[dict[str, Any], dict[str, object]]:
        record, digest = self._read_start_intent_record(identity.run_id)
        owner = record["backend_owner"]
        if (
            digest != expected_digest
            or record["controller_nonce"] != expected_nonce
            or record["unit_name"] != identity.unit_name
            or record["policy_digest"] != identity.policy_digest
            or record["payload_digest"] != identity.payload_digest
            or owner["pid"] != identity.backend_pid
            or owner["uid"] != identity.backend_uid
            or owner["gid"] != identity.backend_gid
            or owner["process_start_time"] != identity.backend_start_time
            or owner["boot_id"] != identity.backend_boot_id
        ):
            raise TcbBlocked("durable start-intent does not bind the enrolled run identity")
        body = self._run_start_intent_body(record, digest)
        journal = self._stop_journal(identity.run_id)
        start_entry = journal.run_start_intent()
        if dict(start_entry.body) != body:
            raise TcbBlocked("external WAL anchor does not bind the durable start-intent record")
        return record, body

    @staticmethod
    def _pin_cgroup_proof_files(handle: TcbRunHandle) -> None:
        if handle.cgroup_proof_fds:
            raise TcbBlocked("cgroup proof descriptors were already pinned")
        opened: dict[str, tuple[int, int, int]] = {}
        try:
            for name in ("cgroup.events", "cgroup.procs", "pids.current", "memory.events"):
                fd = handle.root_pin.open_child(name, os.O_RDONLY)
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    os.close(fd)
                    raise TcbBlocked(f"cgroup proof file is not regular: {name}")
                opened[name] = (fd, st.st_dev, st.st_ino)
            handle.cgroup_proof_fds = opened
        except Exception:
            for fd, _dev, _ino in opened.values():
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise

    @staticmethod
    def _close_cgroup_proof_files(handle: TcbRunHandle) -> tuple[str, ...]:
        """Invalidate and attempt every pinned proof FD exactly once."""
        proof_fds = getattr(handle, "cgroup_proof_fds", None)
        if not isinstance(proof_fds, dict):
            return ("cgroup proof descriptor registry is malformed",)
        descriptors = tuple(proof_fds.values())
        proof_fds.clear()
        errors: list[str] = []
        attempted: set[int] = set()
        for descriptor in descriptors:
            try:
                fd = descriptor[0]
            except (IndexError, KeyError, TypeError) as exc:
                errors.append(f"malformed proof-FD registry entry: {type(exc).__name__}")
                continue
            if type(fd) is not int or fd < 0 or fd in attempted:
                continue
            attempted.add(fd)
            try:
                os.close(fd)
            except OSError as exc:
                errors.append(f"proof fd {fd}: {type(exc).__name__}: {exc}")
        return tuple(errors)

    @staticmethod
    def _read_pinned_file(fd: int, expected_dev: int, expected_ino: int, name: str) -> bytes:
        st = os.fstat(fd)
        if (
            (st.st_dev, st.st_ino) != (expected_dev, expected_ino)
            or not stat.S_ISREG(st.st_mode)
        ):
            raise OSError(getattr(os, "ESTALE", 116), f"pinned cgroup proof identity changed: {name}")
        chunks = []
        offset = 0
        while True:
            chunk = os.pread(fd, 4096, offset)
            if not chunk:
                break
            chunks.append(chunk)
            offset += len(chunk)
        return b"".join(chunks)

    def _terminate_delegated_cgroup(self, handle: TcbRunHandle) -> None:
        """Kill only the enrolled delegated subtree through its pinned cgroup root.

        Delegate=yes transfers descendant lifecycle management away from
        systemd. The TCB has no capabilities; its frontier-backend supplementary
        group grants DAC access to this delegated cgroup. The write is performed
        relative to the signed-enrollment directory FD, never a reconstructed
        pathname, and only after StopUnit plus the anchored post-stop snapshot.
        """
        if handle.cgroup_kill_requested:
            return

        root_st = os.fstat(handle.root_pin.fd)
        parent_st = os.fstat(handle.parent_pin.fd)
        if (
            (root_st.st_dev, root_st.st_ino) != (
                handle.identity.cgroup_dev, handle.identity.cgroup_ino
            )
            or (parent_st.st_dev, parent_st.st_ino) != (
                handle.identity.parent_dev, handle.identity.parent_ino
            )
            or not handle.parent_pin.matches_current_path()
        ):
            raise TcbBlocked("pinned cgroup/parent identity changed before delegated termination")

        path_state = self._cgroup_path_state(handle)
        if path_state == "absent":
            # systemd may already have garbage-collected the exact enrolled root.
            # The following recovery path still requires the anchored cleanup WAL.
            return
        if path_state != "same" or not handle.root_pin.matches_current_path():
            raise TcbBlocked("delegated cgroup path is not the enrolled pinned directory")

        type_fd = handle.root_pin.open_child("cgroup.type", os.O_RDONLY)
        try:
            cgroup_type = os.read(type_fd, 64).decode("ascii", "strict").strip()
        finally:
            os.close(type_fd)
        if cgroup_type != "domain":
            raise TcbBlocked("refusing delegated subtree termination for non-domain cgroup")

        kill_fd = handle.root_pin.open_child("cgroup.kill", os.O_WRONLY)
        try:
            kill_st = os.fstat(kill_fd)
            if not stat.S_ISREG(kill_st.st_mode):
                raise TcbBlocked("cgroup.kill control is not a regular cgroup file")
            written = os.write(kill_fd, b"1\n")
            if written != 2:
                raise TcbBlocked("short write to enrollment-pinned cgroup.kill")
        finally:
            os.close(kill_fd)
        handle.cgroup_kill_requested = True

    def _read_cgroup_proof_snapshot(self, handle: TcbRunHandle) -> dict[str, object]:
        root_st = os.fstat(handle.root_pin.fd)
        parent_st = os.fstat(handle.parent_pin.fd)
        identity_ok = (
            root_st.st_dev == handle.identity.cgroup_dev
            and root_st.st_ino == handle.identity.cgroup_ino
            and parent_st.st_dev == handle.identity.parent_dev
            and parent_st.st_ino == handle.identity.parent_ino
        )
        if not identity_ok:
            return {
                "state": "unknown", "populated": None, "procs_empty": None,
                "pids_current": None, "root_dev": root_st.st_dev,
                "root_ino": root_st.st_ino, "parent_dev": parent_st.st_dev,
                "parent_ino": parent_st.st_ino,
            }
        try:
            reads = {
                name: self._read_pinned_file(*handle.cgroup_proof_fds[name], name)
                for name in (
                    "cgroup.events", "cgroup.procs", "pids.current", "memory.events"
                )
            }
            events: dict[str, int] = {}
            for line in reads["cgroup.events"].decode("ascii", "strict").splitlines():
                fields = line.split()
                if len(fields) != 2 or not fields[1].isdecimal():
                    raise ValueError("malformed cgroup.events entry")
                if fields[0] in events:
                    raise ValueError("duplicate cgroup.events key")
                events[fields[0]] = int(fields[1], 10)
            memory_events: dict[str, int] = {}
            for line in reads["memory.events"].decode("ascii", "strict").splitlines():
                fields = line.split()
                if len(fields) != 2 or not fields[1].isdecimal():
                    raise ValueError("malformed memory.events entry")
                if fields[0] in memory_events:
                    raise ValueError("duplicate memory.events key")
                memory_events[fields[0]] = int(fields[1], 10)
            oom_kill_count = memory_events.get("oom_kill")
            if type(oom_kill_count) is not int or oom_kill_count < 0:
                raise ValueError("memory.events omitted a valid oom_kill counter")
            populated = events.get("populated")
            pids_raw = reads["pids.current"].decode("ascii", "strict").strip()
            if not pids_raw.isdecimal():
                raise ValueError("malformed pids.current value")
            pids_current = int(pids_raw, 10)
            procs_empty = not reads["cgroup.procs"].strip()
            if populated == 0 and procs_empty and pids_current == 0:
                state = "empty"
            elif populated == 1 or not procs_empty or pids_current > 0:
                state = "populated"
            else:
                state = "unknown"
            return {
                "state": state, "populated": populated, "procs_empty": procs_empty,
                "pids_current": pids_current, "oom_kill_count": oom_kill_count,
                "root_dev": root_st.st_dev, "root_ino": root_st.st_ino, "parent_dev": parent_st.st_dev,
                "parent_ino": parent_st.st_ino,
            }
        except OSError as exc:
            # EBADF is a local descriptor-lifetime error, not kernel proof
            # that the cgroup was removed. ESTALE is likewise ambiguous.
            if exc.errno in {
                getattr(os, "ENOENT", 2), getattr(os, "ENODEV", 19),
            }:
                state = "dead"
            else:
                state = "unknown"
            return {
                "state": state, "populated": None, "procs_empty": None,
                "pids_current": None, "root_dev": root_st.st_dev,
                "root_ino": root_st.st_ino, "parent_dev": parent_st.st_dev,
                "parent_ino": parent_st.st_ino,
            }
        except (UnicodeError, ValueError):
            return {
                "state": "unknown", "populated": None, "procs_empty": None,
                "pids_current": None, "root_dev": root_st.st_dev,
                "root_ino": root_st.st_ino, "parent_dev": parent_st.st_dev,
                "parent_ino": parent_st.st_ino,
            }

    @staticmethod
    def _cgroup_path_state(handle: TcbRunHandle) -> str:
        try:
            parent_st = os.fstat(handle.parent_pin.fd)
            if (
                parent_st.st_dev != handle.identity.parent_dev
                or parent_st.st_ino != handle.identity.parent_ino
            ):
                return "unknown"
            current = os.stat(
                handle.root_path.name,
                dir_fd=handle.parent_pin.fd,
                follow_symlinks=False,
            )
        except FileNotFoundError:
            return "absent"
        except OSError:
            return "unknown"
        if not stat.S_ISDIR(current.st_mode):
            return "other"
        if (current.st_dev, current.st_ino) != (
            handle.identity.cgroup_dev, handle.identity.cgroup_ino
        ):
            return "other"
        return "same"

    def _verify_enrollment_record(self, handle: TcbRunHandle) -> bool:
        try:
            fd = os.open(
                handle.enrollment_record_path,
                os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            )
        except OSError:
            return False
        try:
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_uid != self.tcb_uid
                or st.st_gid != self.tcb_gid
                or stat.S_IMODE(st.st_mode) != 0o400
                or st.st_nlink != 1
                or st.st_size > 65536
            ):
                return False
            raw = os.pread(fd, st.st_size, 0)
            if len(raw) != st.st_size:
                return False
        finally:
            os.close(fd)
        try:
            record = json.loads(raw.decode("utf-8", "strict"))
            if record.get("schema") != "frontier-tcb-enrollment-v1":
                return False
            if record.get("identity") != asdict(handle.identity):
                return False
            if record.get("public_key_fingerprint") != self.expected_public_key_fingerprint:
                return False
            if record.get("start_intent_sha256") != handle.start_intent_sha256:
                return False
            if record.get("controller_nonce") != handle.controller_nonce:
                return False
            self._verify_start_intent_for_identity(
                handle.identity, handle.start_intent_sha256, handle.controller_nonce
            )
            policy_manifest = record.get("policy_manifest")
            if not isinstance(policy_manifest, Mapping):
                return False
            if build_policy_digest(policy_manifest) != handle.identity.policy_digest:
                return False
            signature_data = record.get("signature", {})
            signature = Ed25519Attestation(
                algorithm=signature_data["algorithm"],
                key_id=signature_data["key_id"],
                signature_b64=signature_data["signature_b64"],
            )
            return verify_enrollment_signature(
                handle.identity,
                signature,
                public_key=self.private_key.public_key(),
                expected_key_id=self.key_id,
            )
        except (ValueError, TypeError, KeyError, UnicodeError):
            return False

    def recover_orphaned_runs(self) -> tuple[str, ...]:
        """Compatibility wrapper for identity-checked startup recovery."""
        return tuple(
            item["unit_name"] for item in self.recover_startup_orphans()
        )

    @staticmethod
    def _validated_start_job_event(unit_pin: object, unit_name: str) -> dict[str, str]:
        event = getattr(unit_pin, "last_job_removed", None)
        owner = getattr(unit_pin, "systemd_owner", None)
        path = getattr(unit_pin, "last_job_path", None)
        if not isinstance(event, Mapping):
            raise TcbBlocked("StartUnit omitted its correlated JobRemoved event")
        sender = event.get("sender")
        job_path = event.get("job_path")
        event_unit = event.get("unit_name")
        result = event.get("result")
        if (
            type(sender) is not str or sender != owner or re.fullmatch(r":[0-9]+\.[0-9]+", sender) is None
            or type(job_path) is not str
            or re.fullmatch(r"/org/freedesktop/systemd1/job/[1-9][0-9]*", job_path) is None
            or job_path != path
            or event_unit != unit_name
            or result != "done"
        ):
            raise TcbBlocked("StartUnit JobRemoved does not bind systemd owner/job/unit/result")
        return {"sender": sender, "job_path": job_path, "unit_name": event_unit, "result": result}

    _STARTUP_SAFE_STATUSES = frozenset({
        "ADOPTED_LIVE_OWNER",
        "PRESERVED_PENDING_LIVE_OWNER",
        "RECOVERED_VERIFIED_GC",
        "TERMINATED_ORPHAN_VERIFIED",
    })
    _STARTUP_QUARANTINE_STATUSES = frozenset({
        "CAPABILITY_REBIND_PENDING",
        "QUARANTINED",
        "QUARANTINED_NO_ENROLLMENT",
        "QUARANTINED_START_JOB_NO_ENROLLMENT",
        "QUARANTINED_START_JOB_NO_CGROUP",
        "QUARANTINED_START_INTENT_NO_ENROLLMENT",
        "QUARANTINED_UNTRUSTED_START_CHAIN",
        "TERMINATED_ORPHAN_INCOMPLETE",
        "TERMINATED_ORPHAN_CLEANUP_INCOMPLETE",
        "ORPHAN_RESOURCE_CLOSE_INCOMPLETE",
        "CAPABILITY_REBIND_BLOCKED",
    })

    def configure_startup_admission(self, recovery: object) -> None:
        """Install immutable startup reconciliation outcomes before serving requests.

        Known unresolved outcomes quarantine only their own run_id. Malformed
        recovery data or an unknown status globally blocks admission because
        the controller cannot establish the scope of the unsafe state.
        """
        global_blockers: list[str] = []
        run_blockers: dict[str, str] = {}
        if type(recovery) is not list:
            global_blockers.append("STARTUP_RECOVERY_UNTRUSTED")
        else:
            for item in recovery:
                if type(item) is not dict:
                    global_blockers.append("STARTUP_RECOVERY_UNTRUSTED")
                    continue
                run_id = item.get("run_id")
                status = item.get("status")
                if (
                    type(run_id) is not str
                    or re.fullmatch(r"run-[0-9a-f]{24}", run_id, re.ASCII) is None
                    or type(status) is not str
                ):
                    global_blockers.append("STARTUP_RECOVERY_UNTRUSTED")
                    continue
                if status in self._STARTUP_SAFE_STATUSES:
                    continue
                if status in self._STARTUP_QUARANTINE_STATUSES:
                    run_blockers[run_id] = status
                    continue
                global_blockers.append("STARTUP_RECOVERY_UNKNOWN_STATUS")
        self._startup_admission_global_blockers = tuple(sorted(set(global_blockers)))
        self._startup_admission_run_blockers = dict(run_blockers)

    def startup_admission_blockers(self, run_id: object) -> tuple[str, ...]:
        global_blockers = getattr(
            self, "_startup_admission_global_blockers",
            ("STARTUP_RECOVERY_NOT_CONFIGURED",),
        )
        if global_blockers:
            return tuple(global_blockers)
        if (
            type(run_id) is not str
            or re.fullmatch(r"run-[0-9a-f]{24}", run_id, re.ASCII) is None
        ):
            return ("RUN_ID_INVALID",)
        status = getattr(self, "_startup_admission_run_blockers", {}).get(run_id)
        return (status,) if status is not None else ()

    def _assert_startup_admission(self, run_id: str) -> None:
        blockers = self.startup_admission_blockers(run_id)
        if blockers:
            raise TcbBlocked(
                "startup reconciliation blocks this enrollment: " + ",".join(blockers)
            )

    def begin_run(
        self, *, run_id: str, policy_manifest: Mapping[str, Any],
        payload_fd: int, peer_pid: int, peer_uid: int, peer_gid: int,
        operation_capability_hashes: Mapping[str, str],
    ) -> TcbRunHandle:
        # Recheck at the controller boundary immediately before any WAL or systemd side effect.
        self._assert_startup_admission(run_id)
        if not self.tcb_authority_present:
            raise TcbBlocked("external TCB authority is absent")
        if run_id in self._runs or run_id in self._pending_unit_pins:
            raise TcbBlocked("run_id is already active or awaiting recovery")
        unit = self._unit_name(run_id)

        # Fail before creating an intent or contacting systemd if the independent
        # monotonic anchor is not reachable or this run ID has already been used.
        journal = self._stop_journal(run_id)
        anchor_head, anchor_entries = journal.verify()
        if anchor_head.sequence != 0 or anchor_entries:
            raise TcbBlocked("run ID already has an anchored WAL; unit names are single-use")

        policy_digest, unit_policy = self._canonical_policy_digest(policy_manifest)
        owner = policy_manifest["backend_owner"]
        if (
            type(peer_pid) is not int or peer_pid <= 0
            or peer_uid != self.backend_uid or peer_gid != self.backend_gid
            or owner.get("pid") != peer_pid
            or owner.get("uid") != peer_uid
            or owner.get("gid") != peer_gid
            or owner.get("boot_id") != self._current_boot_id()
            or owner.get("process_start_time") != self._proc_start_time(peer_pid)
        ):
            raise TcbBlocked(
                "backend owner binding does not match authenticated SO_PEERCRED/process identity"
            )
        try:
            payload = inspect_sealed_payload_fd(
                payload_fd, policy_manifest["payload_binding"]
            )
        except (OSError, ValueError, TypeError) as exc:
            raise TcbBlocked(f"sealed payload verification failed: {exc}") from exc

        # Persist and independently re-read the single-use start intent, then
        # anchor its digest/nonce BEFORE any systemd side effect.
        start_intent_path, controller_nonce, start_intent_digest = self._persist_start_intent(
            run_id=run_id,
            unit_name=unit,
            policy_digest=policy_digest,
            payload_digest=payload["payload_digest"],
            peer_pid=peer_pid,
            peer_uid=peer_uid,
            peer_gid=peer_gid,
            backend_start_time=str(owner["process_start_time"]),
            backend_boot_id=str(owner["boot_id"]),
            operation_capability_hashes=operation_capability_hashes,
        )
        intent_record, observed_digest = self._read_start_intent_record(run_id)
        if (
            observed_digest != start_intent_digest
            or intent_record["controller_nonce"] != controller_nonce
            or intent_record["policy_digest"] != policy_digest
            or intent_record["payload_digest"] != payload["payload_digest"]
        ):
            raise TcbBlocked("start-intent readback did not match the newly persisted intent")
        run_start_body = self._run_start_intent_body(intent_record, observed_digest)
        journal.append("RUN_START_INTENT", run_start_body)

        root_path: Path | None = None
        parent_path: Path | None = None
        root_pin = None
        parent_pin = None
        leaf_fd = -1
        unit_pin = None
        handle: TcbRunHandle | None = None
        try:
            # LoadUnit + Ref pins the exact Unit object before StartUnit. The
            # signal match and Subscribe are installed before the start job.
            try:
                from sandbox.systemd_unit_pin import SystemdUnitPin, SERVICE_IFACE
            except Exception as exc:
                raise TcbBlocked("real Jeepney/SystemdUnitPin is required before systemd start") from exc
            unit_pin = SystemdUnitPin(
                unit, timeout=15.0, load_from_disk=True, hold_ref=True
            )
            start_result = unit_pin.start_and_wait(timeout=15.0)
            if start_result != "done":
                raise TcbBlocked(f"systemd StartUnit result is not done: {start_result!r}")
            journal.append(
                "START_JOB_DONE",
                self._validated_start_job_event(unit_pin, unit),
            )
            start_properties = unit_pin.read_properties(
                ("InvocationID", "ControlGroup", "ActiveState"),
                interfaces={"ControlGroup": SERVICE_IFACE},
            )
            invocation_id = _normalize_invocation_id(
                start_properties.get("InvocationID")
            )
            control_group = start_properties.get("ControlGroup")
            active_state = start_properties.get("ActiveState")
            if (
                type(invocation_id) is not str
                or _INVOCATION_ID_RE.fullmatch(invocation_id) is None
                or type(control_group) is not str
                or not control_group.startswith("/")
                or active_state != "active"
            ):
                raise TcbBlocked(
                    "pinned Unit properties do not establish an active exact invocation: "
                    f"InvocationID={invocation_id!r}, ControlGroup={control_group!r}, "
                    f"ActiveState={active_state!r}, expected_unit={unit!r}"
                )

            control_path = PurePosixPath(control_group)
            if (
                control_path.name != unit
                or control_path.parent.as_posix() != "/system.slice"
                or control_path.as_posix() != control_group
            ):
                raise TcbBlocked(f"unexpected systemd ControlGroup path: {control_group!r}")
            root_path = self.cgroup_root / control_group.lstrip("/")
            parent_path = root_path.parent
            root_pin = CgroupDirectoryPin.open(root_path)
            parent_pin = CgroupDirectoryPin.open(parent_path)
            leaf_path = root_path / "init"
            leaf_fd = os.open(
                leaf_path,
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NOFOLLOW", 0),
            )
            leaf_st = os.fstat(leaf_fd)
            procs_st = os.stat("cgroup.procs", dir_fd=leaf_fd, follow_symlinks=False)
            if (
                leaf_st.st_uid != self.backend_uid
                or leaf_st.st_gid != self.backend_gid
                or procs_st.st_uid != self.backend_uid
                or procs_st.st_gid != self.backend_gid
                or not (stat.S_IMODE(procs_st.st_mode) & stat.S_IWUSR)
                or (stat.S_IMODE(procs_st.st_mode) & (stat.S_IWGRP | stat.S_IWOTH))
            ):
                raise TcbBlocked(
                    "systemd cgroup leaf must be writable only by the trusted backend UID"
                )
            from sandbox.clone3_enrollment import validate_clone3_target
            validate_clone3_target(leaf_fd)
            root_type = (root_path / "cgroup.type").read_text(encoding="ascii").strip()
            if root_type != "domain":
                raise TcbBlocked(f"systemd unit root is not a domain cgroup: {root_type!r}")

            observed_properties = {
                name: self._show(unit, name, check=False)
                for name in unit_policy
            }
            resource_policy_verified = all(
                observed_properties[name] == expected
                for name, expected in unit_policy.items()
            )

            root_st = os.fstat(root_pin.fd)
            parent_st = os.fstat(parent_pin.fd)
            identity0 = RunEnvelopeIdentity(
                run_id=run_id,
                unit_name=unit,
                invocation_id=invocation_id,
                control_group=control_group,
                cgroup_dev=root_st.st_dev,
                cgroup_ino=root_st.st_ino,
                delegated_parent=control_path.parent.as_posix(),
                parent_dev=parent_st.st_dev,
                parent_ino=parent_st.st_ino,
                cgroup_type=root_type,
                policy_digest=policy_digest,
                payload_digest=payload["payload_digest"],
                backend_pid=peer_pid,
                backend_uid=peer_uid,
                backend_gid=peer_gid,
                backend_start_time=str(owner["process_start_time"]),
                backend_boot_id=str(owner["boot_id"]),
                enrollment_record_digest="0" * 64,
            )
            identity = replace(
                identity0,
                enrollment_record_digest=build_enrollment_record_digest(identity0),
            )
            signature = create_enrollment_signature(
                identity,
                private_key=self.private_key,
                key_id=self.key_id,
            )
            record_path = self._persist_enrollment(
                identity,
                signature,
                policy_manifest,
                start_intent_sha256=observed_digest,
                controller_nonce=controller_nonce,
            )
            handle = TcbRunHandle(
                identity=identity,
                enrollment_signature=signature,
                root_pin=root_pin,
                parent_pin=parent_pin,
                leaf_fd=leaf_fd,
                leaf_path=leaf_path,
                root_path=root_path,
                unit_policy=unit_policy,
                enrollment_record_path=record_path,
                resource_policy_verified=resource_policy_verified,
                leaf_policy_verified=False,
                policy_manifest=dict(policy_manifest),
                closure_premise_verified=self._verify_worker_dac_containment(
                    parent_path, root_path, leaf_path
                ),
                start_intent_record_path=start_intent_path,
                controller_nonce=controller_nonce,
                start_intent_sha256=observed_digest,
                operation_capability_hashes=dict(operation_capability_hashes),
                systemd_job_result="done",
                systemd_pin=unit_pin,
            )
            # Register the exact signed identity before any further fallible
            # admission checks. A failure below can then use the anchored Stop
            # coordinator rather than a direct, unjournaled compensating stop.
            self._runs[run_id] = handle
            if not handle.closure_premise_verified:
                raise TcbBlocked(
                    "worker DAC containment closure premise could not be verified"
                )
            self._pin_cgroup_proof_files(handle)
            self._verify_start_intent_for_identity(
                identity, handle.start_intent_sha256, handle.controller_nonce
            )
            return handle
        except Exception as exc:
            # If a complete signed identity exists, compensate only through the
            # same anchored Stop WAL used by normal finalization. This writes
            # STOP_INTENT before StopUnit, validates JobRemoved, captures the
            # post-stop snapshot and requires cgroup/Unit-GC cleanup proof.
            # Never issue a direct StopUnit here.
            keep_handle = False
            if handle is not None:
                self._runs[run_id] = handle
                try:
                    self.stop_exact_invocation(handle.identity, 15.0)
                    self.close_run(handle)
                    handle = None
                    root_pin = None
                    parent_pin = None
                    leaf_fd = -1
                    unit_pin = None
                except Exception:
                    # The WAL or one of the cleanup proofs is incomplete.
                    # Retain the identity-bearing handle and exact UnitPin for
                    # same-daemon retry; startup recovery will verify the
                    # durable enrollment and anchored WAL after daemon restart.
                    keep_handle = True
                    if handle.systemd_pin is not None and not getattr(
                        handle.systemd_pin, "_closed", False
                    ):
                        self._pending_unit_pins[run_id] = handle.systemd_pin
            elif unit_pin is not None and not getattr(unit_pin, "_closed", False):
                # Start may have taken effect, but no signed cgroup identity
                # exists yet. The only safe action is to retain the Unit.Ref
                # and quarantine the durable start intent. A later recovery
                # pass must not kill/adopt from the unit name alone.
                self._pending_unit_pins[run_id] = unit_pin

            if not keep_handle:
                cleanup_errors: list[str] = []
                if handle is not None:
                    cleanup_errors.extend(self._close_cgroup_proof_files(handle))
                if leaf_fd >= 0:
                    fd = leaf_fd
                    leaf_fd = -1
                    try:
                        os.close(fd)
                    except OSError as cleanup_exc:
                        cleanup_errors.append(
                            f"leaf fd: {type(cleanup_exc).__name__}: {cleanup_exc}"
                        )
                for label, pin in (("cgroup root", root_pin), ("cgroup parent", parent_pin)):
                    if pin is None:
                        continue
                    try:
                        pin.close()
                    except Exception as cleanup_exc:
                        cleanup_errors.append(
                            f"{label}: {type(cleanup_exc).__name__}: {cleanup_exc}"
                        )
                if cleanup_errors and hasattr(exc, "add_note"):
                    exc.add_note(
                        "partial begin_run cleanup was incomplete: "
                        + "; ".join(cleanup_errors)
                    )
            raise

    def _verify_pending_handle_start_chain(
        self, handle: TcbRunHandle
    ) -> tuple[StopRecoveryJournal, tuple[object, ...]]:
        """Revalidate durable start attribution before reusing an in-memory handle."""
        identity = handle.identity
        _intent_record, start_body = self._verify_start_intent_for_identity(
            identity, handle.start_intent_sha256, handle.controller_nonce
        )
        journal = self._stop_journal(identity.run_id)
        _head, entries = journal.verify()
        start_jobs = [entry for entry in entries if entry.event == "START_JOB_DONE"]
        if (
            not entries
            or entries[0].event != "RUN_START_INTENT"
            or dict(entries[0].body) != start_body
            or len(start_jobs) != 1
            or start_jobs[0].body.get("unit_name") != identity.unit_name
            or start_jobs[0].body.get("result") != "done"
        ):
            raise TcbBlocked(
                "in-memory pending handle is not bound to the anchored start-intent/StartUnit chain"
            )
        return journal, entries

    def recover_startup_orphans(self, *, timeout_seconds: float = 10.0) -> list[dict[str, str]]:
        """Recover only runs whose full start-intent/enrollment/WAL chain verifies.

        Unknown units, missing records, invalid anchors, property ambiguity, and
        inode mismatches are quarantined. This method never kills a unit on a
        name-prefix or pathname match alone.
        """
        if (
            type(timeout_seconds) not in (int, float)
            or timeout_seconds <= 0
            or not float(timeout_seconds) < float("inf")
        ):
            raise ValueError("startup recovery timeout must be finite and positive")

        system_slice = self.cgroup_root / "system.slice"
        try:
            system_slice_st = system_slice.lstat()
        except OSError as exc:
            raise TcbBlocked("system.slice cgroup directory is unavailable") from exc
        if not stat.S_ISDIR(system_slice_st.st_mode) or stat.S_ISLNK(system_slice_st.st_mode):
            raise TcbBlocked("system.slice cgroup path is not a real directory")

        recovered: list[dict[str, str]] = []
        systemd_roots: dict[str, Path] = {}
        for path in sorted(system_slice.iterdir()):
            match = re.fullmatch(
                r"frontier-run@(run-[0-9a-f]{24})\.service", path.name, re.ASCII
            )
            if match is not None:
                systemd_roots[match.group(1)] = path

        enrollment_ids: set[str] = set()
        start_intent_ids: set[str] = set()
        for path in sorted(self.state_dir.iterdir()):
            enrollment_match = re.fullmatch(
                r"(run-[0-9a-f]{24})\.enrollment\.json", path.name, re.ASCII
            )
            if enrollment_match is not None:
                enrollment_ids.add(enrollment_match.group(1))
            start_intent_match = re.fullmatch(
                r"(run-[0-9a-f]{24})\.start-intent\.json", path.name, re.ASCII
            )
            if start_intent_match is not None:
                start_intent_ids.add(start_intent_match.group(1))

        # Reconcile the union of three independent inventories. A durable
        # start intent without an enrollment can represent a crash before
        # enrollment, after StartUnit, or after a fast-exit/GC race. A matching
        # unit-shaped cgroup without a start intent may be foreign. Neither is
        # safe to adopt or stop from a name prefix, so record it explicitly as
        # quarantined instead of silently omitting it from recovery.
        un_enrolled_ids = (
            set(systemd_roots) | start_intent_ids
        ) - enrollment_ids
        for run_id in sorted(un_enrolled_ids):
            unit_name = self._unit_name(run_id)
            cgroup_present = run_id in systemd_roots
            if run_id not in start_intent_ids:
                recovered.append({
                    "run_id": run_id,
                    "unit_name": unit_name,
                    "status": "QUARANTINED_NO_ENROLLMENT",
                    "reason": "matching cgroup exists without controller start-intent",
                })
                continue

            try:
                intent_record, intent_digest = self._read_start_intent_record(run_id)
                journal = self._stop_journal(run_id)
                _head, wal_entries = journal.verify()
                expected_start = self._run_start_intent_body(
                    intent_record, intent_digest
                )
                if (
                    not wal_entries
                    or wal_entries[0].event != "RUN_START_INTENT"
                    or dict(wal_entries[0].body) != expected_start
                ):
                    raise TcbBlocked(
                        "anchored RUN_START_INTENT does not match the durable start-intent file"
                    )
                start_job_done = any(
                    entry.event == "START_JOB_DONE" for entry in wal_entries
                )
                if start_job_done and cgroup_present:
                    status = "QUARANTINED_START_JOB_NO_ENROLLMENT"
                    reason = "StartUnit completion is anchored but signed enrollment is absent"
                elif start_job_done:
                    status = "QUARANTINED_START_JOB_NO_CGROUP"
                    reason = "StartUnit completion is anchored but cgroup/enrollment evidence is absent"
                else:
                    status = "QUARANTINED_START_INTENT_NO_ENROLLMENT"
                    reason = "start side-effect outcome is ambiguous; no Stop/NoSuchUnit inference"
            except Exception as exc:
                status = "QUARANTINED_UNTRUSTED_START_CHAIN"
                reason = f"{type(exc).__name__}: {str(exc)[:200]}"

            recovered.append({
                "run_id": run_id,
                "unit_name": unit_name,
                "status": status,
                "reason": reason,
                "systemd_cgroup_present": "true" if cgroup_present else "false",
            })

        for run_id in sorted(enrollment_ids):
            unit_name = self._unit_name(run_id)
            record_path = self.state_dir / f"{run_id}.enrollment.json"
            root_path = systemd_roots.get(run_id)
            root_pin = None
            parent_pin = None
            leaf_fd = -1
            unit_pin = None
            handle = None
            keep_handle = False

            # A previous begin_run/finalize attempt in this same daemon may
            # have retained an identity-bearing handle and UnitPin after an
            # ambiguous Stop result. Reuse that exact object; never replace it
            # with a fresh GetUnit reference before the anchored retry resolves.
            existing_handle = self._runs.get(run_id)
            if existing_handle is not None:
                try:
                    _journal, existing_entries = self._verify_pending_handle_start_chain(
                        existing_handle
                    )
                    stop_intent_pending = any(
                        entry.event == "STOP_INTENT" for entry in existing_entries
                    )
                    if (
                        not stop_intent_pending
                        and self._backend_owner_is_live(existing_handle.identity)
                    ):
                        recovered.append({
                            "run_id": run_id,
                            "unit_name": unit_name,
                            "status": "PRESERVED_PENDING_LIVE_OWNER",
                        })
                        continue
                    self.stop_exact_invocation(
                        existing_handle.identity, float(timeout_seconds)
                    )
                    observation = self.observe_after_stop(existing_handle.identity)
                    bundle = self.attest_after_stop(
                        existing_handle.identity, observation
                    )
                    from sandbox.run_envelope import evaluate_run_envelope
                    verdict = evaluate_run_envelope(
                        existing_handle.identity,
                        observation,
                        enrollment_signature=bundle.enrollment_signature,
                        observation_signature=bundle.observation_signature,
                        attestation_public_key=bundle.public_key,
                        expected_key_id=bundle.key_id,
                        expected_public_key_fingerprint=self.expected_public_key_fingerprint,
                    )
                    self.close_run(existing_handle)
                    recovered.append({
                        "run_id": run_id,
                        "unit_name": unit_name,
                        "status": (
                            "TERMINATED_ORPHAN_VERIFIED"
                            if verdict.verified else "TERMINATED_ORPHAN_INCOMPLETE"
                        ),
                    })
                except Exception as exc:
                    pending_pin = getattr(existing_handle, "systemd_pin", None)
                    if pending_pin is not None and not getattr(pending_pin, "_closed", False):
                        self._pending_unit_pins[run_id] = pending_pin
                    recovered.append({
                        "run_id": run_id,
                        "unit_name": unit_name,
                        "status": "QUARANTINED",
                        "reason": f"{type(exc).__name__}: {str(exc)[:240]}",
                    })
                continue

            try:
                # Read the enrollment through a non-following descriptor and
                # require a private immutable record before parsing it.
                flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(record_path, flags)
                try:
                    st = os.fstat(fd)
                    if (
                        not stat.S_ISREG(st.st_mode)
                        or st.st_uid != self.tcb_uid
                        or st.st_gid != self.tcb_gid
                        or stat.S_IMODE(st.st_mode) != 0o400
                        or st.st_nlink != 1
                        or st.st_size <= 0
                        or st.st_size > 1024 * 1024
                    ):
                        raise TcbBlocked("startup enrollment record metadata is not trusted")
                    raw = os.pread(fd, st.st_size, 0)
                    if len(raw) != st.st_size:
                        raise TcbBlocked("startup enrollment record read was incomplete")
                finally:
                    os.close(fd)

                try:
                    record = json.loads(raw.decode("utf-8", "strict"))
                    if type(record) is not dict:
                        raise ValueError("enrollment must be a JSON object")
                    identity = RunEnvelopeIdentity(**record["identity"])
                    signature_data = record["signature"]
                    signature = Ed25519Attestation(
                        algorithm=signature_data["algorithm"],
                        key_id=signature_data["key_id"],
                        signature_b64=signature_data["signature_b64"],
                    )
                    policy_manifest = record["policy_manifest"]
                    start_intent_digest = record["start_intent_sha256"]
                    controller_nonce = record["controller_nonce"]
                except (ValueError, TypeError, KeyError, UnicodeError) as exc:
                    raise TcbBlocked("startup enrollment record is malformed") from exc

                identity.validate()
                if (
                    record.get("schema") != "frontier-tcb-enrollment-v1"
                    or record.get("public_key_fingerprint") != self.expected_public_key_fingerprint
                    or identity.run_id != run_id
                    or identity.unit_name != unit_name
                    or identity.delegated_parent != "/system.slice"
                    or not isinstance(policy_manifest, Mapping)
                    or build_policy_digest(policy_manifest) != identity.policy_digest
                    or not isinstance(policy_manifest.get("payload_binding"), Mapping)
                    or policy_manifest["payload_binding"].get("payload_sha256") != identity.payload_digest
                    or not isinstance(policy_manifest.get("backend_owner"), Mapping)
                    or policy_manifest["backend_owner"].get("pid") != identity.backend_pid
                    or policy_manifest["backend_owner"].get("uid") != identity.backend_uid
                    or policy_manifest["backend_owner"].get("gid") != identity.backend_gid
                    or policy_manifest["backend_owner"].get("process_start_time") != identity.backend_start_time
                    or policy_manifest["backend_owner"].get("boot_id") != identity.backend_boot_id
                    or type(start_intent_digest) is not str
                    or _SHA256_RE.fullmatch(start_intent_digest) is None
                    or type(controller_nonce) is not str
                    or re.fullmatch(r"[0-9a-f]{64}", controller_nonce, re.ASCII) is None
                    or not verify_enrollment_signature(
                        identity,
                        signature,
                        public_key=self.private_key.public_key(),
                        expected_key_id=self.key_id,
                    )
                ):
                    raise TcbBlocked("startup enrollment signature/policy/owner binding mismatch")

                # The start-intent file, random nonce, backend process identity,
                # and external monotonic WAL head must all describe this exact
                # enrollment before the systemd object is touched.
                self._verify_start_intent_for_identity(
                    identity, start_intent_digest, controller_nonce
                )
                journal = self._stop_journal(run_id)
                wal_head, wal_entries = journal.verify()
                if not wal_entries or wal_entries[0].event != "RUN_START_INTENT":
                    raise TcbBlocked("startup anchored RUN_START_INTENT is missing")

                parent_pin = CgroupDirectoryPin.open(system_slice)
                if (parent_pin.device, parent_pin.inode) != (
                    identity.parent_dev, identity.parent_ino
                ):
                    raise TcbBlocked("startup delegated-parent inode differs from signed enrollment")

                # If the root path is gone, recovery is possible only from a
                # complete anchored StopUnit + post-stop + cleanup record and
                # exact NoSuchUnit. Missing properties, timeout or AccessDenied
                # are not Unit GC.
                if root_path is None:
                    try:
                        from sandbox.systemd_unit_pin import SystemdUnitPin
                        loaded = SystemdUnitPin.is_loaded(unit_name)
                    except Exception as exc:
                        raise TcbBlocked("Unit GC observation is unavailable") from exc
                    stop_events = [entry for entry in wal_entries if entry.event == "STOP_JOB_DONE"]
                    props_events = [entry for entry in wal_entries if entry.event == "POST_STOP_PROPERTIES"]
                    cleanup_events = [entry for entry in wal_entries if entry.event == "CLEANUP_VERIFIED"]
                    if loaded is not False or not stop_events or not props_events or not cleanup_events:
                        raise TcbBlocked(
                            "enrollment has no cgroup path and no complete anchored Unit GC proof"
                        )
                    stop_intents = [entry for entry in wal_entries if entry.event == "STOP_INTENT"]
                    if not stop_intents:
                        raise TcbBlocked("Unit GC recovery omitted STOP_INTENT")
                    recorded_oom_before = self._stop_oom_kill_count_before(
                        tuple(wal_entries), None
                    )
                    stop_coordinator = StopRecoveryCoordinator(
                        identity=identity,
                        journal=journal,
                        unit_pin_factory=lambda *_args, **_kwargs: None,
                        cgroup_reader=lambda: {},
                        path_reader=lambda: "absent",
                        unit_is_loaded=lambda _name: False,
                        pre_stop_provenance={
                            "run_start_intent": dict(wal_entries[0].body),
                            "start_intent_sha256": start_intent_digest,
                            "controller_nonce": controller_nonce,
                            "oom_kill_count_before": recorded_oom_before,
                        },
                        timeout_seconds=float(timeout_seconds),
                    )
                    n_restarts = stop_coordinator._verify_wal_identity(tuple(wal_entries))
                    job, props = stop_coordinator._stored_stop_and_properties(
                        tuple(wal_entries), n_restarts
                    )
                    cleanup = dict(cleanup_events[-1].body)
                    cleanup_state = cleanup.get("cgroup_state")
                    direct_cleanup = (
                        cleanup_state == "empty"
                        and cleanup.get("populated") == 0
                        and cleanup.get("procs_empty") is True
                        and cleanup.get("pids_current") == 0
                    )
                    gc_cleanup = cleanup_state == "dead"
                    oom_cleanup = cleanup.get("oom_kill_count")
                    if (
                        cleanup.get("root_dev") != identity.cgroup_dev
                        or cleanup.get("root_ino") != identity.cgroup_ino
                        or cleanup.get("parent_dev") != identity.parent_dev
                        or cleanup.get("parent_ino") != identity.parent_ino
                        or cleanup.get("path_state") != "absent"
                        or cleanup.get("job_path") != job["job_path"]
                        or cleanup.get("mode") not in {
                            "DIRECT", "VERIFIED_GC", "DIRECT_GC_RECOVERY"
                        }
                        or not (direct_cleanup or gc_cleanup)
                        or type(oom_cleanup) is not int
                        or oom_cleanup < 0
                    ):
                        raise TcbBlocked(
                            "anchored Unit GC cleanup does not bind the signed cgroup/parent identity and counters"
                        )
                    parent_st = os.fstat(parent_pin.fd)
                    if (parent_st.st_dev, parent_st.st_ino) != (
                        identity.parent_dev, identity.parent_ino
                    ):
                        raise TcbBlocked("Unit GC delegated-parent identity changed")
                    if wal_entries[-1].event != "UNIT_GC_VERIFIED":
                        journal.append(
                            "UNIT_GC_VERIFIED",
                            {
                                "unit_name": unit_name,
                                "nosuchunit": True,
                                "job_path": job["job_path"],
                            },
                        )
                    recovered.append({
                        "run_id": run_id,
                        "unit_name": unit_name,
                        "status": "RECOVERED_VERIFIED_GC",
                    })
                    continue

                # A live cgroup root must match the signed inode before a D-Bus
                # Unit reference can be used. Path equality is not identity.
                root_pin = CgroupDirectoryPin.open(root_path)
                if (root_pin.device, root_pin.inode) != (
                    identity.cgroup_dev, identity.cgroup_ino
                ):
                    raise TcbBlocked("startup unit cgroup inode differs from signed enrollment")
                leaf_path = root_path / "init"
                leaf_fd = os.open(
                    leaf_path,
                    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                    | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
                )

                from sandbox.systemd_unit_pin import SystemdUnitPin, SERVICE_IFACE
                unit_pin = SystemdUnitPin(
                    unit_name, timeout=float(timeout_seconds) + 5.0, hold_ref=True
                )
                live_properties = unit_pin.read_properties(
                    ("InvocationID", "ControlGroup", "ActiveState"),
                    interfaces={"ControlGroup": SERVICE_IFACE},
                )
                if (
                    _normalize_invocation_id(
                        live_properties.get("InvocationID")
                    ) != identity.invocation_id
                    or live_properties.get("ControlGroup") != identity.control_group
                    or live_properties.get("ActiveState") != "active"
                ):
                    raise TcbBlocked(
                        "startup live Unit properties do not match the signed enrollment"
                    )

                unit_policy = policy_manifest.get("systemd_unit_policy")
                if not isinstance(unit_policy, Mapping):
                    raise TcbBlocked("persisted policy omitted systemd unit properties")
                unit_policy = {str(k): str(v) for k, v in unit_policy.items()}
                systemd_policy_ok = all(
                    self._show(unit_name, name, check=False) == expected
                    for name, expected in unit_policy.items()
                )
                handle = TcbRunHandle(
                    identity=identity,
                    enrollment_signature=signature,
                    root_pin=root_pin,
                    parent_pin=parent_pin,
                    leaf_fd=leaf_fd,
                    leaf_path=leaf_path,
                    root_path=root_path,
                    unit_policy=unit_policy,
                    enrollment_record_path=record_path,
                    resource_policy_verified=systemd_policy_ok,
                    leaf_policy_verified=False,
                    policy_manifest=dict(policy_manifest),
                    closure_premise_verified=False,
                    start_intent_record_path=self.state_dir / f"{run_id}.start-intent.json",
                    controller_nonce=controller_nonce,
                    start_intent_sha256=start_intent_digest,
                    operation_capability_hashes=dict(
                        self._read_start_intent_record(run_id)[0]["operation_capability_hashes"]
                    ),
                    systemd_pin=unit_pin,
                )
                self._pin_cgroup_proof_files(handle)
                handle.closure_premise_verified = self._verify_worker_dac_containment(
                    parent_pin.path, root_path, leaf_path
                )
                self._runs[run_id] = handle
                prelaunch = self.verify_prelaunch_policy(handle)
                if (
                    systemd_policy_ok is not True
                    or prelaunch.get("verified") is not True
                    or handle.closure_premise_verified is not True
                ):
                    raise TcbBlocked("recovered run no longer satisfies signed resource/DAC policy")

                if self._backend_owner_is_live(identity):
                    keep_handle = True
                    recovered.append({
                        "run_id": run_id,
                        "unit_name": unit_name,
                        "status": "ADOPTED_LIVE_OWNER",
                    })
                    continue

                # Only the exact verified enrollment with matching intent/WAL,
                # signed cgroup inode and a proven-dead backend can be stopped.
                self.stop_exact_invocation(identity, float(timeout_seconds))
                observation = self.observe_after_stop(identity)
                bundle = self.attest_after_stop(identity, observation)
                from sandbox.run_envelope import evaluate_run_envelope
                verdict = evaluate_run_envelope(
                    identity,
                    observation,
                    enrollment_signature=bundle.enrollment_signature,
                    observation_signature=bundle.observation_signature,
                    attestation_public_key=bundle.public_key,
                    expected_key_id=bundle.key_id,
                    expected_public_key_fingerprint=self.expected_public_key_fingerprint,
                )
                recovered.append({
                    "run_id": run_id,
                    "unit_name": unit_name,
                    "status": (
                        "TERMINATED_ORPHAN_VERIFIED"
                        if verdict.verified else "TERMINATED_ORPHAN_INCOMPLETE"
                    ),
                })
            except Exception as exc:
                recovered.append({
                    "run_id": run_id,
                    "unit_name": unit_name,
                    "status": "QUARANTINED",
                    "reason": f"{type(exc).__name__}: {str(exc)[:240]}",
                })
                # Retain a fully constructed handle (and its live Unit.Ref) so
                # a retry can reconcile an ambiguous Stop response. Do not
                # discard authority-bearing descriptors while its state is
                # unresolved.
                if handle is not None:
                    keep_handle = True
                    self._runs[run_id] = handle
                    if unit_pin is not None:
                        self._pending_unit_pins[run_id] = unit_pin
            finally:
                if not keep_handle:
                    cleanup_errors: list[str] = []
                    if handle is not None:
                        cleanup_errors.extend(self._close_cgroup_proof_files(handle))
                    if leaf_fd >= 0:
                        fd = leaf_fd
                        leaf_fd = -1
                        try:
                            os.close(fd)
                        except OSError as cleanup_exc:
                            cleanup_errors.append(
                                f"leaf fd: {type(cleanup_exc).__name__}: {cleanup_exc}"
                            )
                    for label, pin in (("cgroup root", root_pin), ("cgroup parent", parent_pin)):
                        if pin is None:
                            continue
                        try:
                            pin.close()
                        except Exception as cleanup_exc:
                            cleanup_errors.append(
                                f"{label}: {type(cleanup_exc).__name__}: {cleanup_exc}"
                            )
                    if unit_pin is not None:
                        try:
                            unit_pin.close()
                        except Exception as cleanup_exc:
                            cleanup_errors.append(
                                f"systemd UnitPin: {type(cleanup_exc).__name__}: {cleanup_exc}"
                            )
                        if getattr(unit_pin, "_closed", None) is not True:
                            self._pending_unit_pins[run_id] = unit_pin
                    if cleanup_errors:
                        for result in reversed(recovered):
                            if result.get("run_id") == run_id:
                                previous_status = result.get("status", "UNKNOWN")
                                result["status"] = (
                                    "TERMINATED_ORPHAN_CLEANUP_INCOMPLETE"
                                    if previous_status == "TERMINATED_ORPHAN_VERIFIED"
                                    else "ORPHAN_RESOURCE_CLOSE_INCOMPLETE"
                                )
                                result["cleanup_errors"] = "; ".join(cleanup_errors)
                                break
        return recovered

    def verify_prelaunch_policy(self, handle: TcbRunHandle) -> Mapping[str, Any]:
        """Revalidate signed systemd policy and unit-root cgroup limits.

        The delegated init subgroup is only a clone3 placement target. Resource
        controls are owned by the systemd unit root and are never written by
        the backend. This check is repeated before admission, after daemon
        recovery, and immediately before stopping the run.
        """
        if self._runs.get(handle.identity.run_id) is not handle:
            raise TcbBlocked("run handle is not owned by this TCB process")
        if not handle.root_pin.matches_current_path():
            raise TcbBlocked("unit cgroup root changed before policy verification")

        leaf_stat = os.fstat(handle.leaf_fd)
        leaf_path_stat = os.stat(handle.leaf_path, follow_symlinks=False)
        if (leaf_stat.st_dev, leaf_stat.st_ino) != (leaf_path_stat.st_dev, leaf_path_stat.st_ino):
            raise TcbBlocked("delegated cgroup leaf FD no longer matches its path")

        expected_unit_policy = handle.unit_policy
        if not isinstance(expected_unit_policy, Mapping) or not expected_unit_policy:
            raise TcbBlocked("enrolled run omitted the signed systemd unit policy")
        observed_unit_policy = {
            name: self._show(handle.identity.unit_name, name, check=False)
            for name in expected_unit_policy
        }
        unit_policy_verified = all(
            observed_unit_policy[name] == expected
            for name, expected in expected_unit_policy.items()
        )

        controls = handle.policy_manifest.get("cgroup_controllers")
        if not isinstance(controls, Mapping):
            raise TcbBlocked("policy manifest omitted cgroup controller contract")
        cpu = controls.get("cpu.max")
        if not isinstance(cpu, Mapping):
            raise TcbBlocked("policy manifest cpu.max contract is malformed")
        integer_values = (
            controls.get("memory.max"),
            controls.get("pids.max"),
            cpu.get("quota_us"),
            cpu.get("period_us"),
        )
        if any(type(value) is not int or value <= 0 for value in integer_values):
            raise TcbBlocked("policy manifest contains malformed or non-positive cgroup limits")
        if controls.get("memory.oom.group") is not True:
            raise TcbBlocked("policy manifest requires memory.oom.group")

        requested = {
            "memory.max": integer_values[0],
            "pids.max": integer_values[1],
            "cpu_quota_us": integer_values[2],
            "cpu_period_us": integer_values[3],
        }
        observed: dict[str, str] = {}
        for name in ("memory.max", "pids.max", "cpu.max", "memory.oom.group"):
            fd = os.open(
                name,
                os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=handle.root_pin.fd,
            )
            try:
                observed[name] = os.read(fd, 4096).decode("ascii", "strict").strip()
            finally:
                os.close(fd)

        try:
            memory_value = int(observed["memory.max"], 10)
            pids_value = int(observed["pids.max"], 10)
            quota_value, period_value = (int(v, 10) for v in observed["cpu.max"].split())
            controls_verified = (
                0 < memory_value <= self.limits.memory_max_bytes
                and 0 < pids_value <= self.limits.tasks_max
                and quota_value > 0
                and period_value > 0
                and quota_value * 100 <= period_value * self.limits.cpu_quota_percent
                and observed["memory.oom.group"] == "1"
                and memory_value <= requested["memory.max"]
                and pids_value <= requested["pids.max"]
                and quota_value * requested["cpu_period_us"]
                <= requested["cpu_quota_us"] * period_value
            )
        except (ValueError, TypeError):
            controls_verified = False

        # Verification is cumulative: a later good read cannot retroactively
        # certify a run after an earlier policy drift was observed.
        handle.leaf_policy_verified = controls_verified
        handle.resource_policy_verified = (
            handle.resource_policy_verified and unit_policy_verified and controls_verified
        )
        return {
            "verified": handle.resource_policy_verified,
            "systemd_unit_policy_verified": unit_policy_verified,
            "cgroup_controls_verified": controls_verified,
            "within_tcb_ceiling": controls_verified,
            "no_more_permissive_than_requested": controls_verified,
            "authority": "systemd-unit-cgroup-root",
            "expected_unit_policy": dict(expected_unit_policy),
            "observed_unit_policy": observed_unit_policy,
            "expected": {
                "memory.max_at_most": requested["memory.max"],
                "pids.max_at_most": requested["pids.max"],
                "cpu.max_at_most": (requested["cpu_quota_us"], requested["cpu_period_us"]),
                "memory.oom.group": "1",
            },
            "observed": observed,
        }

    def stop_exact_invocation(self, identity: RunEnvelopeIdentity, timeout_seconds: float) -> None:
        handle = self._runs.get(identity.run_id)
        if handle is None or handle.identity != identity:
            raise TcbBlocked("run identity is not owned by this TCB process")
        if (
            type(timeout_seconds) not in (int, float)
            or timeout_seconds <= 0
            or not float(timeout_seconds) < float("inf")
        ):
            raise ValueError("stop timeout must be finite and positive")

        # The durable file and independent anchor must agree before any StopUnit.
        verify_start_intent = getattr(self, "_verify_start_intent_for_identity", None)
        start_intent_sha256 = getattr(handle, "start_intent_sha256", None)
        controller_nonce = getattr(handle, "controller_nonce", None)
        if (
            not callable(verify_start_intent)
            or type(start_intent_sha256) is not str
            or _SHA256_RE.fullmatch(start_intent_sha256) is None
            or type(controller_nonce) is not str
            or _SHA256_RE.fullmatch(controller_nonce) is None
        ):
            raise TcbBlocked(
                "durable start-intent proof is unavailable for final observation"
            )
        _intent_record, run_start_body = verify_start_intent(
            identity, start_intent_sha256, controller_nonce
        )
        journal = self._stop_journal(identity.run_id)
        head, entries = journal.verify()
        if not entries or entries[0].event != "RUN_START_INTENT":
            raise TcbBlocked("anchored RUN_START_INTENT is missing before StopUnit")
        has_done = any(entry.event == "STOP_JOB_DONE" for entry in entries)
        if not has_done and not handle.root_pin.matches_current_path():
            raise TcbBlocked("pinned unit cgroup root no longer matches its enrolled path")
        if has_done:
            root_path_state = self._cgroup_path_state(handle)
            if root_path_state in {"other", "unknown"}:
                raise TcbBlocked("recovered cgroup path identity is ambiguous after StopUnit")
        else:
            try:
                pre_stop_policy = self.verify_prelaunch_policy(handle)
                if pre_stop_policy.get("verified") is not True:
                    handle.resource_policy_verified = False
            except Exception:
                handle.resource_policy_verified = False
                handle.leaf_policy_verified = False

        if not handle.cgroup_proof_fds and handle.root_pin.matches_current_path():
            self._pin_cgroup_proof_files(handle)
        if not handle.cgroup_proof_fds:
            raise TcbBlocked("pinned cgroup proof descriptors are unavailable")

        oom_before = self._stop_oom_kill_count_before(
            tuple(entries), self._read_oom_kill_count(handle)
        )
        restart_before = self._show(identity.unit_name, "Restart", check=False)
        if not has_done and restart_before != "no":
            handle.resource_policy_verified = False

        try:
            from sandbox.systemd_unit_pin import SystemdUnitPin
        except Exception as exc:
            raise TcbBlocked("real Jeepney/SystemdUnitPin is required for StopUnit") from exc

        def unit_pin_factory(unit_name: str, *, timeout: float):
            current = handle.systemd_pin
            if current is not None and getattr(current, "_closed", False) is False:
                return current
            pending = self._pending_unit_pins.pop(identity.run_id, None)
            if pending is not None and getattr(pending, "_closed", False) is False:
                handle.systemd_pin = pending
                return pending
            pin = SystemdUnitPin(
                unit_name, timeout=timeout, hold_ref=True
            )
            handle.systemd_pin = pin
            return pin

        coordinator = StopRecoveryCoordinator(
            identity=identity,
            journal=journal,
            unit_pin_factory=unit_pin_factory,
            cgroup_reader=lambda: self._read_cgroup_proof_snapshot(handle),
            path_reader=lambda: self._cgroup_path_state(handle),
            cgroup_terminator=lambda: self._terminate_delegated_cgroup(handle),
            unit_is_loaded=SystemdUnitPin.is_loaded,
            pre_stop_provenance={
                "run_start_intent": run_start_body,
                "start_intent_sha256": handle.start_intent_sha256,
                "controller_nonce": handle.controller_nonce,
                "oom_kill_count_before": oom_before,
            },
            timeout_seconds=float(timeout_seconds),
        )
        try:
            result = coordinator.execute()
        except StopRecoveryBlocked as exc:
            # The coordinator returns ownership of its still-live UnitPin on
            # every blocked exit. Prefer that explicit handoff and retain it
            # until retry succeeds or the run is deliberately quarantined.
            preserved_pin = getattr(exc, "unit_pin", None)
            if preserved_pin is not None:
                handle.systemd_pin = preserved_pin
            if (
                handle.systemd_pin is not None
                and getattr(handle.systemd_pin, "_closed", False) is False
            ):
                self._pending_unit_pins[identity.run_id] = handle.systemd_pin
            raise TcbBlocked(f"StopUnit recovery is blocked: {exc}") from exc
        except JournalIntegrityError as exc:
            raise TcbBlocked(f"stop WAL verification failed: {exc}") from exc

        handle.systemd_pin = result.unit_pin
        handle.systemd_job_result = result.job_result
        handle.termination_mode = result.mode
        handle.stop_wal_sequence = result.wal_sequence
        handle.stop_wal_digest = result.wal_digest
        handle.post_invocation_id = str(result.post_properties.get("InvocationID") or "")
        handle.post_control_group = str(result.post_properties.get("ControlGroup") or "")
        handle.post_active_state = str(result.post_properties.get("ActiveState") or "")
        handle.post_sub_state = str(result.post_properties.get("SubState") or "")
        handle.restart_policy = str(result.post_properties.get("Restart") or "")
        handle.n_restarts = StopRecoveryCoordinator._restart_count(
            result.post_properties.get("NRestarts")
        )
        handle.pre_stop_n_restarts = result.pre_stop_n_restarts
        handle.unit_result = str(result.post_properties.get("Result") or "")

        observed_oom = result.cgroup_snapshot.get("oom_kill_count")
        handle.oom_kill_count = (
            observed_oom if type(observed_oom) is int and observed_oom >= 0 else None
        )
        # Result=signal is not provenance: it may represent seccomp, an
        # external kill, or another termination path. Until the TCB records
        # an independently authenticated finalizer action, never attribute it.
        handle.finalizer_kill_attributed = False
        if (
            handle.restart_policy != "no"
            or handle.n_restarts is None
            or (
                handle.pre_stop_n_restarts is not None
                and handle.n_restarts != handle.pre_stop_n_restarts
            )
        ):
            handle.resource_policy_verified = False

    def observe_after_stop(self, identity: RunEnvelopeIdentity) -> RunEnvelopeObservation:
        handle = self._runs.get(identity.run_id)
        if handle is None or handle.identity != identity:
            raise TcbBlocked("run identity is not owned by this TCB process")

        # Re-verify all independent and durable sources; no live property alone
        # is permitted to substitute for the Stop job and cleanup evidence.
        verify_start_intent = getattr(self, "_verify_start_intent_for_identity", None)
        start_intent_sha256 = getattr(handle, "start_intent_sha256", None)
        controller_nonce = getattr(handle, "controller_nonce", None)
        if (
            not callable(verify_start_intent)
            or type(start_intent_sha256) is not str
            or _SHA256_RE.fullmatch(start_intent_sha256) is None
            or type(controller_nonce) is not str
            or _SHA256_RE.fullmatch(controller_nonce) is None
        ):
            raise TcbBlocked(
                "durable start-intent proof is unavailable for final observation"
            )
        _intent_record, run_start_body = verify_start_intent(
            identity, start_intent_sha256, controller_nonce
        )
        journal = self._stop_journal(identity.run_id)
        head, entries = journal.verify()
        if not entries or entries[0].event != "RUN_START_INTENT":
            raise TcbBlocked("anchored RUN_START_INTENT is missing during final observation")
        if dict(entries[0].body) != run_start_body:
            raise TcbBlocked("WAL start-intent body differs from the durable start-intent")
        stop_entries = entries[1:]
        start_job_entries = [entry for entry in entries if entry.event == "START_JOB_DONE"]
        start_job_done = bool(
            len(start_job_entries) == 1
            and start_job_entries[0].body.get("unit_name") == identity.unit_name
            and start_job_entries[0].body.get("result") == "done"
            and isinstance(start_job_entries[0].body.get("sender"), str)
            and start_job_entries[0].body.get("sender", "").startswith(":")
            and isinstance(start_job_entries[0].body.get("job_path"), str)
            and re.fullmatch(
                r"/org/freedesktop/systemd1/job/[1-9][0-9]*",
                start_job_entries[0].body.get("job_path", ""),
                re.ASCII,
            ) is not None
        )
        stop_intents = [entry for entry in stop_entries if entry.event == "STOP_INTENT"]
        job_entries = [entry for entry in stop_entries if entry.event == "STOP_JOB_DONE"]
        property_entries = [
            entry for entry in stop_entries if entry.event == "POST_STOP_PROPERTIES"
        ]
        cleanup_entries = [
            entry for entry in stop_entries if entry.event == "CLEANUP_VERIFIED"
        ]
        gc_entries = [entry for entry in stop_entries if entry.event == "UNIT_GC_VERIFIED"]
        stop_wal_verified = bool(
            start_job_done and stop_intents and job_entries and property_entries and cleanup_entries
        )

        root_st = os.fstat(handle.root_pin.fd)
        parent_st = os.fstat(handle.parent_pin.fd)
        identity_ok = all((
            root_st.st_dev == identity.cgroup_dev,
            root_st.st_ino == identity.cgroup_ino,
            parent_st.st_dev == identity.parent_dev,
            parent_st.st_ino == identity.parent_ino,
        ))
        snapshot = self._read_cgroup_proof_snapshot(handle)
        path_state = self._cgroup_path_state(handle)
        direct_empty = all((
            snapshot.get("state") == "empty",
            snapshot.get("populated") == 0,
            snapshot.get("procs_empty") is True,
            snapshot.get("pids_current") == 0,
            path_state in {"same", "absent"},
        ))
        gc_candidate = all((
            snapshot.get("state") == "dead",
            path_state == "absent",
        ))

        post_properties: Mapping[str, object] = {}
        post_properties_verified = False
        pre_stop_n_restarts = None
        if stop_intents:
            pre_stop_n_restarts = StopRecoveryCoordinator._restart_count(
                stop_intents[0].body.get("n_restarts")
            )
        if property_entries and job_entries and pre_stop_n_restarts is not None:
            property_body = dict(property_entries[-1].body)
            properties = property_body.get("properties")
            job_body = dict(job_entries[-1].body)
            post_properties_verified = (
                property_body.get("stable") is True
                and property_body.get("job_path") == job_body.get("job_path")
                and property_body.get("pre_stop_n_restarts") == pre_stop_n_restarts
                and isinstance(properties, Mapping)
                and StopRecoveryCoordinator._post_properties_are_stable(
                    identity, properties, pre_stop_n_restarts
                )
            )
            if isinstance(properties, Mapping):
                post_properties = dict(properties)

        unit_gc_verified = False
        if gc_entries and gc_candidate and identity_ok and stop_wal_verified:
            try:
                from sandbox.systemd_unit_pin import SystemdUnitPin
                unit_gc_verified = SystemdUnitPin.is_loaded(identity.unit_name) is False
            except Exception:
                unit_gc_verified = False

        direct_cleanup_entry = bool(
            cleanup_entries
            and cleanup_entries[-1].body.get("mode") == "DIRECT"
            and direct_empty
            and identity_ok
        )
        gc_cleanup_entry = bool(
            cleanup_entries
            and cleanup_entries[-1].body.get("mode") in {
                "VERIFIED_GC", "VERIFIED_GC_RECOVERY"
            }
            and gc_candidate
            and identity_ok
        )
        termination_mode = (
            "VERIFIED_GC" if unit_gc_verified and gc_cleanup_entry
            else "DIRECT" if direct_cleanup_entry
            else ""
        )
        cgroup_snapshot_verified = bool(
            direct_empty and identity_ok
            or unit_gc_verified and gc_candidate and identity_ok
        )
        stop_job_done = bool(
            job_entries
            and job_entries[-1].body.get("result") == "done"
            and job_entries[-1].body.get("unit_name") == identity.unit_name
            and isinstance(job_entries[-1].body.get("sender"), str)
            and job_entries[-1].body.get("sender", "").startswith(":")
            and isinstance(job_entries[-1].body.get("job_path"), str)
            and re.fullmatch(
                r"/org/freedesktop/systemd1/job/[1-9][0-9]*",
                job_entries[-1].body.get("job_path", ""),
                re.ASCII,
            ) is not None
        )
        stop_wal_verified = bool(
            start_job_done
            and stop_wal_verified
            and stop_job_done
            and post_properties_verified
            and cleanup_entries
            and termination_mode in {"DIRECT", "VERIFIED_GC"}
            and head.sequence >= 6
        )

        enrollment_verified = self._verify_enrollment_record(handle)
        resource_policy_verified = bool(handle.resource_policy_verified)
        restart_policy = str(post_properties.get("Restart") or "")
        n_restarts = StopRecoveryCoordinator._restart_count(
            post_properties.get("NRestarts")
        )
        unit_result = str(post_properties.get("Result") or "")
        invocation_current = str(post_properties.get("InvocationID") or "")
        control_group_current = str(post_properties.get("ControlGroup") or "")
        oom_kill_count = snapshot.get("oom_kill_count")
        if termination_mode == "VERIFIED_GC":
            # A legacy WAL integer can predate Unit-GC and is not a final
            # cgroup OOM snapshot. Never promote it into trust evidence.
            oom_kill_count = None
        elif type(oom_kill_count) is not int or oom_kill_count < 0:
            cleanup_oom = cleanup_entries[-1].body.get("oom_kill_count") if cleanup_entries else None
            oom_kill_count = (
                cleanup_oom if type(cleanup_oom) is int and cleanup_oom >= 0 else None
            )

        inactive = post_properties.get("ActiveState") == "inactive"
        dead = post_properties.get("SubState") == "dead"
        process_empty = bool(
            direct_empty
            or unit_gc_verified
        )
        removed = path_state == "absent"
        # Direct recursive-empty evidence is accepted without requiring a
        # subsequent systemd GC. Blank InvocationID/ControlGroup are accepted
        # only when this independently anchored proof chain is complete.
        post_identity_ok = bool(
            invocation_current == identity.invocation_id
            and control_group_current == identity.control_group
        ) or bool(
            stop_wal_verified
            and invocation_current in ("", identity.invocation_id)
            and control_group_current in ("", identity.control_group)
            and termination_mode in {"DIRECT", "VERIFIED_GC"}
        )
        confinement_policy_preserved = all((
            resource_policy_verified is True,
            handle.leaf_policy_verified is True,
            enrollment_verified is True,
            identity_ok is True,
            post_identity_ok is True,
            inactive is True,
            dead is True,
            restart_policy == "no",
            n_restarts == 0,
            unit_result == "success",
            handle.finalizer_kill_attributed is False,
            stop_wal_verified is True,
            cgroup_snapshot_verified is True,
        ))
        return RunEnvelopeObservation(
            unit_name=identity.unit_name,
            invocation_id=identity.invocation_id,
            control_group=identity.control_group,
            cgroup_dev=identity.cgroup_dev,
            cgroup_ino=identity.cgroup_ino,
            cgroup_type=identity.cgroup_type,
            delegated_parent=identity.delegated_parent,
            parent_dev=identity.parent_dev,
            parent_ino=identity.parent_ino,
            policy_digest=identity.policy_digest,
            enrollment_record_digest=identity.enrollment_record_digest,
            cgroup_dirfd_pinned=(
                handle.root_pin is not None
                and handle.parent_pin is not None
                and bool(handle.cgroup_proof_fds)
            ),
            enrollment_record_verified=enrollment_verified,
            tcb_authority_present=self.tcb_authority_present,
            active_state="inactive" if inactive else str(post_properties.get("ActiveState") or ""),
            sub_state="dead" if dead else str(post_properties.get("SubState") or ""),
            populated=False if direct_empty else None,
            process_enumeration_complete=process_empty,
            process_set_empty=process_empty,
            resource_policy_verified=resource_policy_verified,
            confinement_policy_preserved=confinement_policy_preserved,
            observer_authoritative=self.tcb_authority_present,
            dac_containment_verified=(
                handle.closure_premise_verified
                and self._verify_worker_dac_containment(handle.parent_pin.path)
            ),
            invocation_id_current=invocation_current,
            restart_policy=restart_policy,
            n_restarts=n_restarts,
            unit_result=unit_result,
            oom_kill_count=oom_kill_count if type(oom_kill_count) is int else None,
            finalizer_kill_attributed=handle.finalizer_kill_attributed,
            subtree_kill_requested=stop_job_done,
            cgroup_root_removed=removed,
            cgroup_root_identity_verified=identity_ok,
            subtree_removal_evidence_verified=(
                direct_empty or (unit_gc_verified and gc_candidate)
            ),
            control_group_current=control_group_current,
            stop_wal_verified=stop_wal_verified,
            stop_job_done=stop_job_done,
            post_stop_properties_verified=post_properties_verified,
            cgroup_snapshot_verified=cgroup_snapshot_verified,
            unit_gc_verified=unit_gc_verified,
            termination_mode=termination_mode,
        )

    def attest_after_stop(
        self, identity: RunEnvelopeIdentity, observation: RunEnvelopeObservation
    ) -> RunEnvelopeAttestationBundle:
        handle = self._runs.get(identity.run_id)
        if handle is None or handle.identity != identity:
            raise TcbBlocked("cannot attest an identity not enrolled by this TCB")
        enrollment = handle.enrollment_signature
        observation_signature = create_observation_signature(
            identity,
            observation,
            private_key=self.private_key,
            key_id=self.key_id,
        )
        return RunEnvelopeAttestationBundle(
            enrollment_signature=enrollment,
            observation_signature=observation_signature,
            public_key=self.public_key_raw,
            key_id=self.key_id,
        )

    def finalize(self, handle: TcbRunHandle, *, expected_public_key_fingerprint: str):
        from sandbox.run_envelope import finalize_run_envelope
        return finalize_run_envelope(
            self,
            handle.identity,
            expected_public_key_fingerprint=expected_public_key_fingerprint,
        )

    def close_run(self, handle: TcbRunHandle) -> None:
        """Attempt every daemon-local close exactly once, then report failures.

        A close failure for one descriptor must never skip release of the
        remaining cgroup pins or the systemd Unit reference. CgroupDirectoryPin
        invalidates its local FD before close(2); this method follows the same
        ownership rule for the leaf and proof descriptors.
        """
        run_id = handle.identity.run_id
        errors: list[str] = []

        try:
            errors.extend(self._close_cgroup_proof_files(handle))
        except Exception as exc:
            errors.append(f"cgroup proof files: {type(exc).__name__}: {exc}")

        leaf_fd = handle.leaf_fd
        handle.leaf_fd = -1
        if type(leaf_fd) is int and leaf_fd >= 0:
            try:
                os.close(leaf_fd)
            except OSError as exc:
                errors.append(f"leaf fd: {type(exc).__name__}: {exc}")

        for label, pin in (
            ("cgroup root", handle.root_pin),
            ("cgroup parent", handle.parent_pin),
        ):
            try:
                pin.close()
            except Exception as exc:
                errors.append(f"{label}: {type(exc).__name__}: {exc}")

        # Remove the run handle only after every resource has had a close
        # attempt. The UnitPin is separately retained when close did not
        # establish that its connection was closed.
        self._runs.pop(run_id, None)
        unit_pin = handle.systemd_pin
        if unit_pin is not None:
            try:
                unit_pin.close()
            except Exception as exc:
                errors.append(f"systemd UnitPin: {type(exc).__name__}: {exc}")
            if getattr(unit_pin, "_closed", None) is not True:
                # Unknown close state is not success. Retain the exact object
                # so a later shutdown/recovery owner can make another attempt.
                self._pending_unit_pins[run_id] = unit_pin
            elif self._pending_unit_pins.get(run_id) is unit_pin:
                self._pending_unit_pins.pop(run_id, None)
            handle.systemd_pin = None

        if errors:
            raise RuntimeError("run resource cleanup was incomplete: " + "; ".join(errors))

    def close(self) -> None:
        """Close daemon-local resources without treating daemon shutdown as cancellation.

        Every descriptor and UnitPin receives a close attempt even when another
        close fails. Pins whose connection state remains uncertain are retained
        in the pending map rather than silently discarded.
        """
        errors: list[str] = []
        for handle in list(self._runs.values()):
            try:
                self.close_run(handle)
            except Exception as exc:
                errors.append(f"run {handle.identity.run_id}: {type(exc).__name__}: {exc}")

        pending_unit_pins = getattr(self, "_pending_unit_pins", {})
        retained_pins: dict[str, object] = {}
        for run_id, unit_pin in list(pending_unit_pins.items()):
            try:
                unit_pin.close()
            except Exception as exc:
                errors.append(f"pending UnitPin {run_id}: {type(exc).__name__}: {exc}")
            if getattr(unit_pin, "_closed", None) is not True:
                retained_pins[run_id] = unit_pin
        if hasattr(self, "_pending_unit_pins"):
            self._pending_unit_pins.clear()
            self._pending_unit_pins.update(retained_pins)

        for name in ("launcher_fd", "private_key_fd"):
            fd = getattr(self, name, -1)
            if type(fd) is int and fd >= 0:
                # Invalidate before close(2), because a late close error can
                # still mean the numeric FD was released and reused.
                setattr(self, name, -1)
                try:
                    os.close(fd)
                except OSError as exc:
                    errors.append(f"{name}: {type(exc).__name__}: {exc}")

        if errors:
            raise RuntimeError(
                "TCB shutdown resource cleanup was incomplete: " + "; ".join(errors)
            )
