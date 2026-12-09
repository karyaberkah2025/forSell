"""Fail-closed Linux sandbox execution backend for FRONTIER.

Execution is permitted only through bubblewrap + delegated cgroup v2 + seccomp.
There is deliberately no subprocess/plain-host fallback. Worker inputs and source
are addressed by immutable Artifact Store IDs, then exposed read-only in a minimal
mount namespace. The backend is a prototype integration boundary; it does not by
itself provide a cryptographically authenticated isolation certificate.
"""
from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import platform
import re
import resource
import selectors
import stat
import select
import signal
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from engine.artifact_store import canonicalize_to_bytes
from sandbox.seccomp_policy import (
    build_bwrap_filter_fd,
    build_worker_filter_fd,
    verify_sealed_bpf_fd,
)
from sandbox.policy_manifest import build_policy_digest
from sandbox.clone3_enrollment import launch_with_native_clone3
from sandbox.worker_process_identity import open_worker_pidfd
from sandbox.process_hardening import set_dumpable
from sandbox.systemd_tcb_client import RemoteTcbRun, SystemdTcbClient
from sandbox.run_envelope import CgroupDirectoryPin, classify_envelope_termination
from sandbox.supervisor_ipc import SupervisorReportCodec
from verification.independent_report_verifier import verify_supervisor_report


# Observed on the GitHub Actions Ubuntu 24.04 runner:
# bubblewrap 0.9.0, binary SHA-256
# e318903862396f96de3df57264e0158682b952fd3fb53ac23d876413e7b30f71
# Raw --help stdout SHA-256
# 2e2d9c7637f0e032a23cb86705bf9a82946451916e8583aa50ccc8e943c4b15d
# Every declared option in that output starts with exactly four ASCII spaces.
# Treat a changed help layout as unsupported until its format is reviewed.
_BWRAP_OPTION_DECLARATION_INDENT = "    "
_BWRAP_OPTION_PATTERN = re.compile(
    rf"^{re.escape(_BWRAP_OPTION_DECLARATION_INDENT)}(--[a-z][a-z0-9-]*)(?=[ \t\r=]|$)",
    re.MULTILINE,
)

_SANDBOX_PYTHON = "/usr/bin/python3"
_WORKER_READY_MARKER = b"FRONTIER_WORKER_WAITING_V1\n"
_MAX_WORKER_PAYLOAD_BYTES = 12 * 1024 * 1024
_EXPECTED_WORKER_APPARMOR_LABEL = "frontier-ci-bwrap//&frontier-ci-bwrap-worker (enforce)"

# Distinct option tokens emitted by SandboxExecutionBackend._bwrap_command().
# This is a syntax-recognition contract, not a runtime behavior attestation.
_BWRAP_REQUIRED_PRODUCTION_OPTIONS = (
    "--die-with-parent",
    "--new-session",
    "--unshare-user",
    "--unshare-pid",
    "--unshare-net",
    "--unshare-ipc",
    "--unshare-uts",
    "--cap-drop",
    "--uid",
    "--gid",
    "--ro-bind",
    "--ro-bind-data",
    "--perms",
    "--dir",
    "--proc",
    "--dev",
    "--size",
    "--tmpfs",
    "--chdir",
    "--clearenv",
    "--setenv",
    "--seccomp",
    "--json-status-fd",
)

# Required strict-admission check IDs. Missing, duplicate or unknown IDs block.
_REQUIRED_PREFLIGHT_CHECK_IDS = (
    "linux_host",
    "bubblewrap_binary_identity",
    "bubblewrap",
    "bubblewrap_required_options",
    "libseccomp_filter",
    "cgroup_v2_delegation",
    "readonly_bind_mount",
    "network_namespace",
    "pid_namespace_private_proc",
    "no_new_privs",
    "bubblewrap_identity_stable",
)
_REQUIRED_PREFLIGHT_REPORT_CHECK_IDS = (
    *_REQUIRED_PREFLIGHT_CHECK_IDS,
    "preflight_check_coverage",
)


_BACKEND_TCB_CONFIG_PATH = Path("/etc/frontier-tcb/backend.json")
_BACKEND_TCB_CONFIG_OWNER_UID = 0
_TCB_TRUST_ANCHOR_ENV = (
    "FRONTIER_TCB_SOCKET",
    "FRONTIER_TCB_UID",
    "FRONTIER_TCB_PUBLIC_KEY_FINGERPRINT",
)


def _read_backend_tcb_config(
    path: Path = _BACKEND_TCB_CONFIG_PATH,
    *,
    expected_owner_uid: int = _BACKEND_TCB_CONFIG_OWNER_UID,
) -> dict[str, Any]:
    """Load backend trust anchors only from a root-owned, non-writable config."""
    if not path.is_absolute():
        raise SandboxUnavailable("backend TCB config path must be absolute")
    try:
        parent_st = path.parent.lstat()
    except OSError as exc:
        raise SandboxUnavailable("root-owned backend TCB config directory is unavailable") from exc
    if (
        not stat.S_ISDIR(parent_st.st_mode)
        or parent_st.st_uid != expected_owner_uid
        or stat.S_IMODE(parent_st.st_mode) != 0o755
    ):
        raise SandboxUnavailable(
            "backend TCB config directory must be a real root-owned 0755 directory"
        )
    try:
        fd = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
    except OSError as exc:
        raise SandboxUnavailable("root-owned backend TCB config is missing or unsafe") from exc
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != expected_owner_uid
            or stat.S_IMODE(st.st_mode) != 0o644
            or st.st_nlink != 1
            or st.st_size <= 0
            or st.st_size > 16384
        ):
            raise SandboxUnavailable(
                "backend TCB config must be a single-link root-owned 0644 regular file"
            )
        raw = os.pread(fd, st.st_size, 0)
        if len(raw) != st.st_size:
            raise SandboxUnavailable("backend TCB config read was short")
    finally:
        os.close(fd)
    try:
        config = json.loads(raw.decode("utf-8", "strict"))
    except (UnicodeError, ValueError) as exc:
        raise SandboxUnavailable("backend TCB config is malformed JSON") from exc
    if not isinstance(config, dict) or set(config) != {
        "schema", "socket_path", "tcb_uid", "public_key_fingerprint"
    }:
        raise SandboxUnavailable("backend TCB config schema or keys are invalid")
    socket_path = config.get("socket_path")
    tcb_uid = config.get("tcb_uid")
    fingerprint = config.get("public_key_fingerprint")
    if (
        config.get("schema") != "frontier-backend-tcb-config-v1"
        or type(socket_path) is not str
        or not socket_path.startswith("/")
        or type(tcb_uid) is not int
        or tcb_uid <= 0
        or type(fingerprint) is not str
        or re.fullmatch(r"[0-9a-f]{64}", fingerprint, re.ASCII) is None
    ):
        raise SandboxUnavailable("backend TCB config contains invalid trust anchors")
    return config


def _parse_bwrap_option_declarations(help_text: str) -> set[str]:
    """Return options declared at the observed four-space help indentation.

    The exact indentation is intentionally fail-closed. A future Bubblewrap
    version with a different help layout must be reviewed instead of allowing
    indented continuation text to satisfy a production option requirement.
    """
    return set(_BWRAP_OPTION_PATTERN.findall(help_text))


class SandboxUnavailable(RuntimeError):
    """Raised when strict prerequisites are unavailable; the worker was NOT_RUN."""


@dataclass(frozen=True)
class SandboxLimits:
    memory_max_bytes: int = 256 * 1024 * 1024
    pids_max: int = 16
    cpu_quota_us: int = 100_000
    cpu_period_us: int = 100_000
    cpu_time_seconds: int = 10
    wall_time_seconds: float = 15.0
    output_max_bytes_per_stream: int = 2 * 1024 * 1024
    tmpfs_max_bytes: int = 16 * 1024 * 1024
    file_size_max_bytes: int = 8 * 1024 * 1024

    def __post_init__(self) -> None:
        integer_fields = (
            self.memory_max_bytes,
            self.pids_max,
            self.cpu_quota_us,
            self.cpu_period_us,
            self.cpu_time_seconds,
            self.output_max_bytes_per_stream,
            self.tmpfs_max_bytes,
            self.file_size_max_bytes,
        )
        if any(type(value) is not int or value <= 0 for value in integer_fields):
            raise ValueError("all integer sandbox limits must be positive exact integers")
        if type(self.wall_time_seconds) not in (int, float) or self.wall_time_seconds <= 0:
            raise ValueError("wall_time_seconds must be positive")


@dataclass(frozen=True)
class CapabilityCheck:
    name: str
    status: str
    detail: str


def _authenticated_tcb_binding_matches(
    tcb_client: SystemdTcbClient,
    *,
    backend_uid: int,
    backend_gid: int,
) -> bool:
    """Verify TCB health and its separately authenticated execution-policy binding.

    The TCB health response intentionally omits its UID and policy details.
    SystemdTcbClient authenticates the peer UID with SO_PEERCRED on every
    request, including policy_binding(); the out-of-band key fingerprint is
    independently checked by ping().
    """
    health = tcb_client.ping()
    policy = tcb_client.policy_binding()
    if type(health) is not dict or type(policy) is not dict:
        return False
    execution = policy.get("tcb_execution")
    if type(execution) is not dict:
        return False
    expected_fingerprint = tcb_client.expected_public_key_fingerprint
    return (
        health.get("tcb_authority_present") is True
        and health.get("startup_recovery_complete") is True
        and health.get("public_key_fingerprint") == expected_fingerprint
        and execution.get("backend_uid") == backend_uid
        and execution.get("backend_gid") == backend_gid
        and execution.get("worker_uid") == 65534
        and execution.get("worker_gid") == 65534
    )


@dataclass(frozen=True)
class PreflightReport:
    status: str
    platform: str
    checks: tuple[CapabilityCheck, ...]
    binary_identity: dict[str, Any] | None = None

    @property
    def strict_ready(self) -> bool:
        names = [check.name for check in self.checks]
        return (
            self.status == "READY"
            and len(names) == len(_REQUIRED_PREFLIGHT_REPORT_CHECK_IDS)
            and set(names) == set(_REQUIRED_PREFLIGHT_REPORT_CHECK_IDS)
            and all(check.status == "PASS" for check in self.checks)
        )

    @property
    def blockers(self) -> tuple[str, ...]:
        blockers = [check.name for check in self.checks if check.status != "PASS"]
        names = [check.name for check in self.checks]
        if (
            len(names) != len(_REQUIRED_PREFLIGHT_REPORT_CHECK_IDS)
            or set(names) != set(_REQUIRED_PREFLIGHT_REPORT_CHECK_IDS)
        ) and "preflight_check_coverage" not in blockers:
            blockers.append("preflight_check_coverage")
        return tuple(blockers)

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": "READY" if self.strict_ready else "BLOCKED",
            "platform": self.platform,
            "strict_ready": self.strict_ready,
            "blockers": list(self.blockers),
            "checks": [asdict(c) for c in self.checks],
            "binary_identity": self.binary_identity,
        }


@dataclass(frozen=True)
class SandboxRunResult:
    run_id: str
    execution_status: str
    exit_code: int
    timed_out: bool
    output_limit_exceeded: bool
    stdout: bytes
    stderr: bytes
    report_artifact_id: str
    verification_artifact_id: str
    os_evidence_artifact_id: str | None
    isolation_status: str
    correctness_status: str
    termination_verified: bool
    cgroup_removed: bool
    cleanup_error: str | None
    orphan_cgroup_path: str | None
    tcb_attestation_artifact_id: str | None = None


class CgroupV2Manager:
    REQUIRED_CONTROLLERS = frozenset({"cpu", "memory", "pids"})

    def __init__(self, delegated_parent: str | os.PathLike[str] | None):
        self.parent = Path(delegated_parent).resolve() if delegated_parent else None
        self._directory_pins: dict[str, CgroupDirectoryPin] = {}

    def directory_pin(self, leaf: Path) -> CgroupDirectoryPin | None:
        return self._directory_pins.get(str(leaf))

    def release_pin(self, leaf: Path) -> None:
        pin = self._directory_pins.pop(str(leaf), None)
        if pin is not None:
            pin.close()

    def inspect(self) -> CapabilityCheck:
        if self.parent is None:
            return CapabilityCheck(
                "cgroup_v2_delegation",
                "BLOCKED",
                "FRONTIER_CGROUP_PARENT is not configured",
            )

        root = Path("/sys/fs/cgroup").resolve()
        probe: Path | None = None
        probe_error: str | None = None
        cleanup_error: str | None = None
        try:
            if not self.parent.is_relative_to(root) or self.parent == root:
                return CapabilityCheck(
                    "cgroup_v2_delegation",
                    "BLOCKED",
                    "parent must be an explicit delegated subdirectory below /sys/fs/cgroup",
                )
            if not (self.parent / "cgroup.controllers").is_file():
                return CapabilityCheck(
                    "cgroup_v2_delegation",
                    "BLOCKED",
                    "cgroup v2 controllers file not found",
                )
            if not (self.parent / "cgroup.subtree_control").is_file():
                return CapabilityCheck(
                    "cgroup_v2_delegation",
                    "BLOCKED",
                    "cgroup.subtree_control file not found",
                )

            available = set(
                (self.parent / "cgroup.controllers").read_text(encoding="ascii").split()
            )
            enabled = {
                item.lstrip("+")
                for item in (self.parent / "cgroup.subtree_control")
                .read_text(encoding="ascii")
                .split()
            }
            missing = self.REQUIRED_CONTROLLERS - available
            disabled = self.REQUIRED_CONTROLLERS - enabled
            if missing:
                return CapabilityCheck(
                    "cgroup_v2_delegation",
                    "BLOCKED",
                    f"missing controllers: {sorted(missing)}",
                )
            if disabled:
                return CapabilityCheck(
                    "cgroup_v2_delegation",
                    "BLOCKED",
                    f"controllers are not enabled in delegated subtree: {sorted(disabled)}",
                )
            if not os.access(self.parent, os.W_OK | os.X_OK):
                return CapabilityCheck(
                    "cgroup_v2_delegation",
                    "BLOCKED",
                    "delegated cgroup parent is not writable/searchable",
                )

            probe_candidate = self.parent / f".frontier-probe-{uuid.uuid4().hex}"
            probe_candidate.mkdir(mode=0o700)
            probe = probe_candidate
            required_files = (
                "cgroup.procs",
                "cgroup.kill",
                "cgroup.events",
                "memory.max",
                "pids.max",
                "cpu.max",
                "memory.oom.group",
            )
            missing_files = [name for name in required_files if not (probe / name).exists()]
            if missing_files:
                probe_error = f"new child cgroup lacks files: {missing_files}"
            else:
                # Test actual controller writes and read-back, not just file presence.
                probes = (
                    ("pids.max", "100"),
                    ("memory.max", "104857600"),
                    ("cpu.max", "100000 100000"),
                )
                for filename, expected in probes:
                    try:
                        (probe / filename).write_text(expected + "\n", encoding="ascii")
                        actual = (probe / filename).read_text(encoding="ascii").strip()
                        if actual != expected:
                            probe_error = (
                                f"{filename} write/read-back mismatch: "
                                f"expected {expected!r}, got {actual!r}"
                            )
                            break
                    except OSError as exc:
                        probe_error = (
                            f"cannot write/read child {filename}: "
                            f"{type(exc).__name__}: {exc}"
                        )
                        break
        except OSError as exc:
            probe_error = f"cgroup probe failed: {type(exc).__name__}: {exc}"
        finally:
            if probe is not None:
                try:
                    probe.rmdir()
                except OSError as exc:
                    cleanup_error = (
                        f"probe cleanup failed at {probe}: {type(exc).__name__}: {exc}"
                    )

        if probe_error and cleanup_error:
            detail = f"{probe_error}; additionally, {cleanup_error}"
            return CapabilityCheck("cgroup_v2_delegation", "BLOCKED", detail)
        if probe_error:
            return CapabilityCheck("cgroup_v2_delegation", "BLOCKED", probe_error)
        if cleanup_error:
            return CapabilityCheck("cgroup_v2_delegation", "BLOCKED", cleanup_error)
        return CapabilityCheck(
            "cgroup_v2_delegation",
            "PASS",
            f"delegated cgroup v2 parent validated at {self.parent}",
        )

    def create(self, run_id: str, limits: SandboxLimits) -> Path:
        check = self.inspect()
        if check.status != "PASS" or self.parent is None:
            raise SandboxUnavailable(check.detail)
        leaf = self.parent / f"frontier-run-{run_id}"
        leaf.mkdir(mode=0o700)
        try:
            expected_controls = {
                "memory.max": str(limits.memory_max_bytes),
                "pids.max": str(limits.pids_max),
                "cpu.max": f"{limits.cpu_quota_us} {limits.cpu_period_us}",
                "memory.oom.group": "1",
            }
            for filename, expected in expected_controls.items():
                control = leaf / filename
                control.write_text(expected + "\n", encoding="ascii")
                actual = control.read_text(encoding="ascii").strip()
                if actual != expected:
                    raise SandboxUnavailable(
                        f"{filename} write/read-back mismatch: "
                        f"expected={expected!r} actual={actual!r}"
                    )
            pin = CgroupDirectoryPin.open(leaf)
            self._directory_pins[str(leaf)] = pin
            return leaf
        except Exception:
            try:
                (leaf / "cgroup.kill").write_text("1\n", encoding="ascii")
            except OSError:
                pass
            try:
                leaf.rmdir()
            except OSError:
                pass
            raise

    @staticmethod
    def kill_all(
        envelope: Path,
        timeout: float = 3.0,
        *,
        expected_parent: Path | None = None,
        directory_pin: CgroupDirectoryPin | None = None,
    ) -> bool:
        """Kill and verify one exact run-envelope cgroup, never an arbitrary path.

        This is an envelope-root operation: cgroup.kill recursively targets
        descendants and populated=0 is read from the envelope root. The caller
        must supply the delegated parent so path containment is checked before
        any control file is opened. Systemd unit-stop authority remains a
        separate TCB integration requirement.
        """
        if expected_parent is None:
            raise ValueError("expected delegated parent is required for envelope finalization")
        parent = expected_parent.resolve(strict=True)
        if envelope.name.startswith("frontier-run-") is not True:
            raise ValueError("refusing cgroup path outside FRONTIER run-envelope naming")
        if envelope.is_symlink() or envelope.resolve(strict=True).parent != parent:
            raise ValueError("run envelope is not a direct, non-symlink child of delegated parent")
        pin = directory_pin
        if pin is None:
            raise ValueError("run-envelope directory FD pin is required for finalization")
        if pin.path != envelope or not pin.matches_current_path():
            raise ValueError("run-envelope directory FD identity differs from current path")

        def read_pinned(name: str) -> str:
            fd = pin.open_child(name, os.O_RDONLY)
            try:
                raw = os.read(fd, 8192)
                return raw.decode("ascii", "strict")
            finally:
                os.close(fd)

        if read_pinned("cgroup.type").strip() != "domain":
            raise ValueError("run envelope must be a domain cgroup")
        kill_fd = pin.open_child("cgroup.kill", os.O_WRONLY)
        try:
            written = os.write(kill_fd, b"1\n")
            if written != 2:
                raise OSError("short write to pinned cgroup.kill")
        finally:
            os.close(kill_fd)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            events = read_pinned("cgroup.events")
            populated = next(
                (
                    line.split()[1]
                    for line in events.splitlines()
                    if line.startswith("populated ")
                ),
                None,
            )
            if populated == "0":
                return True
            time.sleep(0.02)
        return False

    @staticmethod
    def resource_usage(leaf: Path) -> dict[str, int]:
        """Read available cgroup metrics without fabricating zero measurements.

        `memory.peak` is preferred; `memory.current` is an explicitly supported
        fallback on kernels that do not expose the peak counter. Missing or
        malformed counters raise so the supervisor can record
        `resource_usage_error` instead of claiming a measured value of zero.
        """
        memory_file = leaf / "memory.peak"
        if not memory_file.is_file():
            memory_file = leaf / "memory.current"

        if not memory_file.is_file():
            raise FileNotFoundError(
                "cgroup memory.peak and memory.current are both unavailable"
            )

        memory_text = memory_file.read_text(encoding="ascii").strip()
        if not memory_text.isascii() or not memory_text.isdecimal():
            raise ValueError(f"invalid non-negative integer in {memory_file.name}")
        memory_bytes = int(memory_text)

        cpu_stat_path = leaf / "cpu.stat"
        cpu_stat = cpu_stat_path.read_text(encoding="ascii").splitlines()
        usage_values: list[int] = []
        for line in cpu_stat:
            fields = line.split()
            if len(fields) == 2 and fields[0] == "usage_usec":
                if not fields[1].isascii() or not fields[1].isdecimal():
                    raise ValueError("cpu.stat usage_usec is not a non-negative integer")
                usage_values.append(int(fields[1]))
        if len(usage_values) != 1:
            raise ValueError("cpu.stat must contain exactly one usage_usec counter")

        return {"memory_bytes": memory_bytes, "cpu_time_ms": usage_values[0] // 1000}

    def remove(self, leaf: Path) -> None:
        pin = self.directory_pin(leaf)
        if pin is None or not pin.matches_current_path():
            raise RuntimeError("cannot remove cgroup without matching retained directory FD")
        leaf.rmdir()


class LinuxOSEvidenceCollector:
    """Collect raw OS observations while the sandbox child is still running."""

    NAMESPACE_NAMES = ("user", "mnt", "pid", "net", "ipc", "uts")
    CAPABILITY_STATUS_FIELDS = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")

    @staticmethod
    def _credential_boundary(status: dict[str, str]) -> dict[str, Any]:
        """Parse worker group/capability state; missing or malformed evidence fails closed."""
        raw_groups = status.get("Groups")
        group_tokens = raw_groups.split() if isinstance(raw_groups, str) else []
        groups_valid = (
            isinstance(raw_groups, str)
            and all(token.isascii() and token.isdecimal() for token in group_tokens)
        )
        group_ids = [int(token, 10) for token in group_tokens] if groups_valid else None

        capability_sets: dict[str, int | None] = {}
        capability_fields_valid = True
        for field in LinuxOSEvidenceCollector.CAPABILITY_STATUS_FIELDS:
            raw_value = status.get(field)
            if not isinstance(raw_value, str) or re.fullmatch(r"[0-9a-fA-F]+", raw_value) is None:
                capability_sets[field] = None
                capability_fields_valid = False
            else:
                capability_sets[field] = int(raw_value, 16)

        return {
            "supplementary_groups": group_ids,
            "supplementary_groups_valid": groups_valid,
            "no_supplementary_groups": groups_valid and group_ids == [],
            "capability_sets": capability_sets,
            "capability_sets_valid": capability_fields_valid,
            "all_capabilities_dropped": (
                capability_fields_valid
                and all(value == 0 for value in capability_sets.values())
            ),
        }

    @staticmethod
    def _status(pid: int) -> dict[str, str]:
        text = Path(f"/proc/{pid}/status").read_text(
            encoding="ascii", errors="replace"
        )
        result: dict[str, str] = {}
        for line in text.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                result[key] = value.strip()
        return result

    @staticmethod
    def _mount_workspace_readonly(pid: int) -> bool:
        text = Path(f"/proc/{pid}/mountinfo").read_text(
            encoding="utf-8", errors="replace"
        )
        for line in text.splitlines():
            fields = line.split()
            if len(fields) >= 10:
                mount_point = fields[4].replace("\\040", " ").replace("\\011", "\t")
                mount_options = set(fields[5].split(","))
                if mount_point == "/workspace":
                    return "ro" in mount_options
        return False

    @staticmethod
    def _network_interfaces(pid: int) -> list[str]:
        text = Path(f"/proc/{pid}/net/dev").read_text(
            encoding="ascii", errors="replace"
        )
        interfaces: list[str] = []
        for line in text.splitlines()[2:]:
            if ":" in line:
                interfaces.append(line.split(":", 1)[0].strip())
        return sorted(interfaces)

    @staticmethod
    def _has_default_route(pid: int) -> bool:
        route = Path(f"/proc/{pid}/net/route").read_text(
            encoding="ascii", errors="replace"
        ).splitlines()[1:]
        return any(
            len(line.split()) > 1 and line.split()[1] == "00000000"
            for line in route
        )

    @staticmethod
    def _expected_cgroup_path_for_leaf(
        cgroup_leaf: Path,
        mountinfo_text: str | None = None,
    ) -> str:
        """Translate a visible cgroup2 mount path to /proc/<pid>/cgroup form.

        The mount's root may be a delegated subtree rather than `/`; comparing
        only the leaf basename would accept membership in an unrelated cgroup.
        """
        if mountinfo_text is None:
            mountinfo_text = Path("/proc/self/mountinfo").read_text(
                encoding="utf-8", errors="strict"
            )

        leaf = Path(cgroup_leaf).resolve()
        candidates: list[tuple[int, str, Path]] = []
        for line in mountinfo_text.splitlines():
            if " - " not in line:
                continue
            left, right = line.split(" - ", 1)
            left_fields = left.split()
            right_fields = right.split()
            if len(left_fields) < 5 or not right_fields or right_fields[0] != "cgroup2":
                continue

            def unescape(value: str) -> str:
                return (
                    value.replace("\\040", " ")
                    .replace("\\011", "\t")
                    .replace("\\012", "\n")
                    .replace("\\134", "\\")
                )

            mount_root = unescape(left_fields[3])
            mount_point = Path(unescape(left_fields[4])).resolve()
            try:
                relative_leaf = leaf.relative_to(mount_point)
            except ValueError:
                continue
            candidates.append((len(mount_point.parts), mount_root, relative_leaf))

        if not candidates:
            raise RuntimeError(f"no visible cgroup2 mount contains cgroup leaf {leaf}")
        _depth, mount_root, relative_leaf = max(
            candidates, key=lambda item: item[0]
        )
        expected = Path(mount_root)
        for part in relative_leaf.parts:
            expected = expected / part
        normalized = "/" + expected.as_posix().lstrip("/")
        return normalized if normalized != "//" else "/"

    @staticmethod
    def _payload_gate_waiting(pid: int) -> bool:
        read_syscall = {"x86_64": 0, "aarch64": 63, "riscv64": 63}.get(platform.machine())
        if read_syscall is None:
            return False
        deadline = time.monotonic() + 0.75
        path = Path(f"/proc/{pid}/syscall")
        while time.monotonic() < deadline:
            try:
                fields = path.read_text(encoding="ascii").split()
            except (OSError, UnicodeError):
                return False
            if len(fields) >= 2 and fields[0] != "running":
                try:
                    syscall_number = int(fields[0], 0)
                    descriptor = int(fields[1], 0)
                except ValueError:
                    return False
                if syscall_number == read_syscall and descriptor == 0:
                    return True
            time.sleep(0.005)
        return False

    def collect(
        self,
        pid: int,
        cgroup_leaf: Path,
        limits: SandboxLimits,
        run_id: str,
    ) -> dict[str, Any]:
        # bubblewrap's first seccomp layer is installed before exec; the trusted
        # bootstrap installs the worker lockdown as a second layer. Wait briefly
        # for both to become visible before recording the observation.
        deadline = time.monotonic() + 0.75
        status = self._status(pid)
        while time.monotonic() < deadline:
            try:
                if int(status.get("Seccomp_filters", "0")) >= 2:
                    break
            except ValueError:
                pass
            time.sleep(0.01)
            status = self._status(pid)

        namespaces: dict[str, str] = {}
        host_namespaces: dict[str, str] = {}
        for name in self.NAMESPACE_NAMES:
            namespaces[name] = os.readlink(f"/proc/{pid}/ns/{name}")
            host_namespaces[name] = os.readlink(f"/proc/self/ns/{name}")
        ns_isolated = {
            name: namespaces[name] != host_namespaces[name]
            for name in self.NAMESPACE_NAMES
        }

        cgroup_text = Path(f"/proc/{pid}/cgroup").read_text(
            encoding="ascii", errors="replace"
        )
        cgroup_path = next(
            (
                line.split("::", 1)[1]
                for line in cgroup_text.splitlines()
                if line.startswith("0::")
            ),
            "",
        )
        expected_cgroup_path = self._expected_cgroup_path_for_leaf(cgroup_leaf)
        cgroup_matches = cgroup_path == expected_cgroup_path
        mount_ro = self._mount_workspace_readonly(pid)
        interfaces = self._network_interfaces(pid)
        no_default_route = not self._has_default_route(pid)
        resource_files = {
            "memory.max": (cgroup_leaf / "memory.max").read_text().strip(),
            "pids.max": (cgroup_leaf / "pids.max").read_text().strip(),
            "cpu.max": (cgroup_leaf / "cpu.max").read_text().strip(),
        }
        credential_boundary = self._credential_boundary(status)
        try:
            apparmor_profile = Path(f"/proc/{pid}/attr/current").read_text(
                encoding="ascii", errors="strict"
            ).strip()
        except (OSError, UnicodeError):
            apparmor_profile = ""
        payload_gate_waiting = self._payload_gate_waiting(pid)
        uid_fields = status.get("Uid", "").split()
        gid_fields = status.get("Gid", "").split()
        uid_dropped = (
            len(uid_fields) == 4
            and len(set(uid_fields)) == 1
            and uid_fields[1] != "0"
        )
        gid_dropped = (
            len(gid_fields) == 4
            and len(set(gid_fields)) == 1
            and gid_fields[1] != "0"
        )
        checks = {
            "all_required_namespaces_distinct": all(ns_isolated.values()),
            "worker_uid_non_root": uid_dropped,
            "worker_gid_non_root": gid_dropped,
            "no_new_privs": status.get("NoNewPrivs") == "1",
            "seccomp_filter_active": status.get("Seccomp") == "2",
            "seccomp_filter_layers_at_least_two": (
                status.get("Seccomp_filters", "0").isdigit()
                and int(status["Seccomp_filters"]) >= 2
            ),
            "apparmor_profile_enforced": apparmor_profile == _EXPECTED_WORKER_APPARMOR_LABEL,
            "payload_gate_waiting": payload_gate_waiting,
            "no_supplementary_groups": credential_boundary["no_supplementary_groups"],
            "all_capabilities_dropped": credential_boundary["all_capabilities_dropped"],
            "workspace_mount_readonly": mount_ro,
            "only_loopback_interface": interfaces == ["lo"],
            "no_default_network_route": no_default_route,
            "process_in_run_cgroup": cgroup_matches,
            "memory_limit_matches": resource_files["memory.max"]
            == str(limits.memory_max_bytes),
            "pids_limit_matches": resource_files["pids.max"] == str(limits.pids_max),
            "cpu_limit_matches": resource_files["cpu.max"]
            == f"{limits.cpu_quota_us} {limits.cpu_period_us}",
        }
        return {
            "schema": "FRONTIER-LINUX-OS-EVIDENCE-1",
            "run_id": run_id,
            "observed_at_unix_ns": time.time_ns(),
            "observer_pid": os.getpid(),
            "sandbox_child_host_pid": pid,
            "uid": status.get("Uid"),
            "gid": status.get("Gid"),
            "no_new_privs": status.get("NoNewPrivs"),
            "seccomp_mode": status.get("Seccomp"),
            "seccomp_filters": status.get("Seccomp_filters"),
            "apparmor_profile": apparmor_profile,
            "payload_gate_waiting": payload_gate_waiting,
            "cap_eff": status.get("CapEff"),
            "capability_sets": credential_boundary["capability_sets"],
            "supplementary_groups": credential_boundary["supplementary_groups"],
            "namespace_links": namespaces,
            "host_namespace_links": host_namespaces,
            "namespace_isolation_checks": ns_isolated,
            "mount_workspace_readonly": mount_ro,
            "network_interfaces": interfaces,
            "network_default_route_present": not no_default_route,
            "cgroup_path": cgroup_path,
            "expected_cgroup_path": expected_cgroup_path,
            "cgroup_limits": resource_files,
            "checks": checks,
            "collection_status": (
                "OBSERVATIONS_COMPLETE" if all(checks.values())
                else "OBSERVATIONS_INCOMPLETE"
            ),
            "trust_status": "UNAUTHENTICATED",
            "limitations": [
                "procfs_observations_are_collected_by_the_host_supervisor",
                "evidence_is_not_cryptographically_signed",
                "this_record_is_not_an_independent_os_isolation_certificate",
            ],
        }


_WORKER_EVIDENCE_CHECKS = frozenset({
    "all_required_namespaces_distinct",
    "worker_uid_non_root",
    "worker_gid_non_root",
    "no_new_privs",
    "seccomp_filter_active",
    "apparmor_profile_enforced",
    "payload_gate_waiting",
    "seccomp_filter_layers_at_least_two",
    "no_supplementary_groups",
    "all_capabilities_dropped",
    "workspace_mount_readonly",
    "only_loopback_interface",
    "no_default_network_route",
    "process_in_run_cgroup",
    "memory_limit_matches",
    "pids_limit_matches",
    "cpu_limit_matches",
})


def _worker_process_identity_complete(identity: Any) -> bool:
    """Validate the worker/init PID mapping before OS evidence can be trusted."""
    if type(identity) is not dict or identity.get("identity_verified") is not True:
        return False
    integer_fields = (
        "status_pid", "status_procfs_pid", "pid", "procfs_pid",
        "parent_procfs_pid", "pid_namespace_dev", "pid_namespace_ino",
    )
    if any(type(identity.get(field)) is not int or identity[field] <= 0 for field in integer_fields):
        return False
    caller_index = identity.get("caller_pid_namespace_index")
    if type(caller_index) is not int or caller_index < 0:
        return False
    nspid = identity.get("nspid")
    status_nspid = identity.get("status_nspid")
    if (
        type(nspid) not in (list, tuple)
        or type(status_nspid) not in (list, tuple)
        or any(type(value) is not int or value <= 0 for value in nspid)
        or any(type(value) is not int or value <= 0 for value in status_nspid)
        or len(nspid) <= caller_index + 1
        or len(status_nspid) <= caller_index + 1
    ):
        return False
    if (
        nspid[0] != identity["procfs_pid"]
        or nspid[caller_index] != identity["pid"]
        or status_nspid[0] != identity["status_procfs_pid"]
        or status_nspid[caller_index] != identity["status_pid"]
    ):
        return False
    if (
        not isinstance(identity.get("start_time"), str)
        or not identity["start_time"].isdecimal()
        or not isinstance(identity.get("init_start_time"), str)
        or not identity["init_start_time"].isdecimal()
    ):
        return False
    cgroup_path = identity.get("cgroup_path")
    if (
        not isinstance(cgroup_path, str)
        or not cgroup_path.startswith("/")
        or cgroup_path == "/"
        or "\x00" in cgroup_path
        or any(part in (".", "..") for part in cgroup_path.split("/"))
    ):
        return False
    if identity.get("identity_source") != (
        "bwrap_status+pidfd_fdinfo_nspid+procfs_process_tree+cgroup.procs"
    ):
        return False
    role = identity.get("status_pid_role")
    if role == "pid_namespace_init":
        return (
            identity["parent_procfs_pid"] == identity["status_procfs_pid"]
            and identity["procfs_pid"] != identity["status_procfs_pid"]
            and identity["pid"] != identity["status_pid"]
        )
    if role == "application_worker":
        return (
            identity["procfs_pid"] == identity["status_procfs_pid"]
            and identity["pid"] == identity["status_pid"]
            and identity["parent_procfs_pid"] != identity["procfs_pid"]
        )
    return False


def _worker_os_evidence_complete(evidence: dict[str, Any] | None) -> bool:
    """Require complete host evidence, including a verified worker process identity."""
    if type(evidence) is not dict:
        return False
    if evidence.get("collection_status") != "OBSERVATIONS_COMPLETE":
        return False
    if not _worker_process_identity_complete(evidence.get("worker_process_identity")):
        return False
    checks = evidence.get("checks")
    if (
        type(checks) is not dict
        or set(checks) != _WORKER_EVIDENCE_CHECKS
        or any(value is not True for value in checks.values())
    ):
        return False
    if evidence.get("supplementary_groups") != []:
        return False
    capabilities = evidence.get("capability_sets")
    if (
        type(capabilities) is not dict
        or set(capabilities) != set(LinuxOSEvidenceCollector.CAPABILITY_STATUS_FIELDS)
        or any(type(value) is not int or value != 0 for value in capabilities.values())
    ):
        return False
    return True


def _derive_isolation_status(
    *,
    tcb_active: bool,
    tcb_verdict_status: str | None,
    tcb_verdict_code: str | None,
    evidence: dict[str, Any] | None,
) -> str:
    """Do not let a TCB verdict override missing/incomplete worker OS evidence."""
    evidence_ok = _worker_os_evidence_complete(evidence)
    if tcb_active:
        if tcb_verdict_status != "VERIFIED":
            return "TCB_INCOMPLETE:" + str(tcb_verdict_code or "NO_VERDICT")
        if not evidence_ok:
            return "TCB_INCOMPLETE:OS_EVIDENCE_INCOMPLETE"
        return "VERIFIED"
    return (
        "OBSERVATIONS_COMPLETE_UNAUTHENTICATED"
        if evidence_ok
        else "NOT_ATTESTED"
    )


class SandboxExecutionBackend:
    """Artifact-addressed Linux worker backend with strict fail-closed admission."""

    def __init__(
        self,
        artifact_store: Any,
        *,
        cgroup_parent: str | os.PathLike[str] | None = None,
        workspace_root: str | os.PathLike[str] | None = None,
        bwrap_binary: str | None = None,
        bwrap_expected_sha256: str | None = None,
        bwrap_expected_dev: int | None = None,
        bwrap_expected_ino: int | None = None,
        bwrap_package: str | None = None,
        bwrap_package_version: str | None = None,
        bwrap_package_architecture: str | None = None,
        bwrap_anchor_method: str | None = None,
        limits: SandboxLimits | None = None,
        tcb_client: SystemdTcbClient | None = None,
        require_external_tcb: bool = False,
    ):
        self.store = artifact_store
        self.require_external_tcb = bool(require_external_tcb)
        if tcb_client is None and self.require_external_tcb:
            if any(os.environ.get(name) is not None for name in _TCB_TRUST_ANCHOR_ENV):
                raise SandboxUnavailable(
                    "environment-based TCB trust-anchor override is forbidden in strict mode"
                )
            config = _read_backend_tcb_config()
            tcb_client = SystemdTcbClient(
                config["socket_path"],
                expected_tcb_uid=config["tcb_uid"],
                expected_public_key_fingerprint=config["public_key_fingerprint"],
            )
        self.tcb_client = tcb_client
        self.cgroup = CgroupV2Manager(
            cgroup_parent or os.environ.get("FRONTIER_CGROUP_PARENT")
        )
        self.workspace_root = Path(workspace_root or tempfile.gettempdir()).resolve()
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        pinned_path = (
            bwrap_binary
            if bwrap_binary is not None
            else os.environ.get("FRONTIER_BWRAP_PATH")
        )
        self.bwrap = pinned_path if pinned_path is not None else shutil.which("bwrap")
        self.bwrap_expected_path = pinned_path

        self.bwrap_expected_sha256 = (
            bwrap_expected_sha256
            if bwrap_expected_sha256 is not None
            else os.environ.get("FRONTIER_BWRAP_SHA256")
        )

        def _identity_stat_pin(explicit: int | None, env_name: str) -> int | None:
            if explicit is not None:
                return explicit
            raw = os.environ.get(env_name)
            if raw is None:
                return None
            try:
                return int(raw, 10)
            except ValueError:
                return -1  # Deliberately invalid; the identity gate will BLOCK.

        self.bwrap_expected_dev = _identity_stat_pin(
            bwrap_expected_dev, "FRONTIER_BWRAP_ST_DEV"
        )
        self.bwrap_expected_ino = _identity_stat_pin(
            bwrap_expected_ino, "FRONTIER_BWRAP_ST_INO"
        )
        self.bwrap_package = (
            bwrap_package
            if bwrap_package is not None
            else os.environ.get("FRONTIER_BWRAP_PACKAGE")
        )
        self.bwrap_package_version = (
            bwrap_package_version
            if bwrap_package_version is not None
            else os.environ.get("FRONTIER_BWRAP_PACKAGE_VERSION")
        )
        self.bwrap_package_architecture = (
            bwrap_package_architecture
            if bwrap_package_architecture is not None
            else os.environ.get("FRONTIER_BWRAP_PACKAGE_ARCH")
        )
        self.bwrap_anchor_method = (
            bwrap_anchor_method
            if bwrap_anchor_method is not None
            else os.environ.get("FRONTIER_BWRAP_ANCHOR_METHOD")
        )
        self.limits = limits or SandboxLimits()
        self.evidence_collector = LinuxOSEvidenceCollector()

    def _workspace_owner_marker(self, workspace: Path) -> Path:
        return self.workspace_root / f".{workspace.name}.frontier-owner.json"

    @staticmethod
    def _pidfd_is_readable(pidfd: int | None) -> bool:
        """Observe process exit readiness without reaping the process."""
        if type(pidfd) is not int or pidfd < 0:
            return False
        poller = select.poll()
        poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
        return bool(poller.poll(0))

    def _open_worker_identity(
        self, bwrap_status_pid: int, cgroup_leaf: Path
    ) -> tuple[int, dict[str, Any]]:
        """Resolve Bubblewrap status PID and pin the actual application worker."""
        worker_pidfd, worker_identity = open_worker_pidfd(
            bwrap_status_pid, cgroup_leaf
        )
        try:
            if self._pidfd_is_readable(worker_pidfd):
                raise SandboxUnavailable(
                    "actual worker exited before independent evidence collection"
                )
        except Exception as exc:
            try:
                os.close(worker_pidfd)
            except OSError:
                pass
            if isinstance(exc, SandboxUnavailable):
                raise
            raise SandboxUnavailable(
                "actual worker pidfd readiness could not be verified"
            ) from exc
        return worker_pidfd, worker_identity

    def _collect_worker_os_evidence(
        self,
        worker_pidfd: int,
        worker_identity: dict[str, Any],
        cgroup_leaf: Path,
        run_id: str,
    ) -> dict[str, Any]:
        """Collect evidence against the procfs PID bound to the pinned worker pidfd."""
        procfs_pid = worker_identity.get("procfs_pid")
        if type(procfs_pid) is not int or procfs_pid <= 1:
            raise SandboxUnavailable("verified worker identity lacks a procfs PID")
        evidence = self.evidence_collector.collect(
            procfs_pid,
            cgroup_leaf,
            self.limits,
            run_id,
        )
        if self._pidfd_is_readable(worker_pidfd):
            raise SandboxUnavailable(
                "actual worker exited during independent evidence collection"
            )
        evidence["worker_process_identity"] = dict(worker_identity)
        return evidence

    def _release_payload_after_admission(
        self,
        process: subprocess.Popen[bytes],
        worker_pidfd: int,
        collected_evidence: dict[str, Any],
        payload_frame: bytes,
        *,
        worker_gate_ready: bool,
    ) -> bool:
        """Release the one-way payload pipe only after all live-worker checks pass."""
        stream = process.stdin

        def deny(reason: str) -> None:
            if stream is not None and not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass
            raise SandboxUnavailable(reason)

        if worker_gate_ready is not True:
            deny("worker has not reached the trusted admission-ready marker")
        if not _worker_os_evidence_complete(collected_evidence):
            deny("worker OS evidence is incomplete or its process identity is invalid")
        try:
            if self._pidfd_is_readable(worker_pidfd):
                deny("actual worker exited before payload release")
        except SandboxUnavailable:
            raise
        except Exception as exc:
            deny(f"actual worker pidfd could not be checked before payload release: {exc}")
        if stream is None or stream.closed:
            deny("supervisor payload-only channel is unavailable")
        if type(payload_frame) is not bytes or not payload_frame:
            deny("supervisor payload frame is empty or not immutable bytes")
        if len(payload_frame) > _MAX_WORKER_PAYLOAD_BYTES:
            deny("supervisor payload frame exceeds the configured maximum")
        try:
            fd = stream.fileno()
            file_status = os.fstat(fd)
            access_flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        except (OSError, ValueError) as exc:
            deny(f"cannot verify supervisor payload channel descriptor: {exc}")
        if not stat.S_ISFIFO(file_status.st_mode) or (
            access_flags & os.O_ACCMODE
        ) != os.O_WRONLY:
            deny("supervisor payload channel is not a write-only pipe")
        try:
            written = stream.write(payload_frame)
            if written != len(payload_frame):
                raise OSError("short write on supervisor payload-only channel")
            stream.flush()
            stream.close()
        except Exception:
            if not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass
            raise
        return True

    @staticmethod
    def _current_process_start_time(pid: int) -> str | None:
        try:
            raw = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
            close = raw.rfind(")")
            if close < 0:
                return None
            fields = raw[close + 2:].split()
            return fields[19] if len(fields) > 19 else None
        except (OSError, UnicodeError):
            return None

    def _backend_owner_binding(self) -> dict[str, Any]:
        """Describe this backend process; the TCB cross-checks it against SO_PEERCRED."""
        pid = os.getpid()
        start_time = self._current_process_start_time(pid)
        try:
            boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(
                encoding="ascii"
            ).strip()
        except (OSError, UnicodeError) as exc:
            raise SandboxUnavailable("backend boot identity is unavailable") from exc
        if start_time is None or not boot_id:
            raise SandboxUnavailable("backend PID/start-time identity is unavailable")
        return {
            "pid": pid,
            "uid": os.getuid(),
            "gid": os.getgid(),
            "process_start_time": start_time,
            "boot_id": boot_id,
        }

    def _write_workspace_owner_marker(self, workspace: Path, run_id: str) -> None:
        """Persist backend PID identity outside the worker-visible workspace."""
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        start_time = self._current_process_start_time(os.getpid())
        if not boot_id or start_time is None:
            raise SandboxUnavailable("cannot establish backend process identity for workspace lease")
        payload = json.dumps(
            {
                "schema": "frontier-workspace-owner-v1",
                "workspace_name": workspace.name,
                "run_id": run_id,
                "boot_id": boot_id,
                "pid": os.getpid(),
                "process_start_time": start_time,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        marker = self._workspace_owner_marker(workspace)
        fd = os.open(
            marker,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            0o400,
        )
        try:
            if os.write(fd, payload) != len(payload):
                raise OSError("short write creating workspace owner marker")
            os.fsync(fd)
        finally:
            os.close(fd)
        dir_fd = os.open(self.workspace_root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def recover_startup_workspaces(self) -> tuple[str, ...]:
        """Remove only stale TCB-run workspaces whose backend lease is dead.

        The TCB must first confirm its startup cgroup recovery is complete and
        provide its live run inventory. Missing/invalid owner markers are never
        treated as permission to delete a directory.
        """
        if self.tcb_client is None:
            if self.require_external_tcb:
                raise SandboxUnavailable("startup workspace recovery requires the external TCB")
            return ()
        status = self.tcb_client.ping()
        if status.get("startup_recovery_complete") is not True:
            raise SandboxUnavailable("TCB startup recovery is incomplete")
        active_run_ids = set(status.get("active_run_ids", ()))
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        recovered: list[str] = []
        pattern = re.compile(
            r"frontier-(run-[0-9a-f]{24})-([A-Za-z0-9_-]+)", re.ASCII
        )
        for workspace in sorted(self.workspace_root.iterdir()):
            match = pattern.fullmatch(workspace.name)
            if match is None:
                continue
            run_id = match.group(1)
            workspace_st = workspace.lstat()
            if not stat.S_ISDIR(workspace_st.st_mode) or workspace_st.st_uid != os.getuid():
                raise SandboxUnavailable(
                    f"refusing ambiguous or foreign startup workspace: {workspace.name}"
                )
            marker = self._workspace_owner_marker(workspace)
            try:
                marker_fd = os.open(
                    marker,
                    os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
                    | getattr(os, "O_NOFOLLOW", 0),
                )
            except FileNotFoundError:
                # Legacy or incomplete workspace: preserve rather than guess.
                continue
            try:
                marker_st = os.fstat(marker_fd)
                if (
                    not stat.S_ISREG(marker_st.st_mode)
                    or marker_st.st_uid != os.getuid()
                    or stat.S_IMODE(marker_st.st_mode) != 0o400
                    or marker_st.st_nlink != 1
                    or marker_st.st_size > 4096
                ):
                    raise SandboxUnavailable("workspace owner marker metadata is invalid")
                raw = os.pread(marker_fd, marker_st.st_size, 0)
                if len(raw) != marker_st.st_size:
                    raise SandboxUnavailable("workspace owner marker read was short")
            finally:
                os.close(marker_fd)
            try:
                owner = json.loads(raw.decode("utf-8", "strict"))
                if (
                    owner.get("schema") != "frontier-workspace-owner-v1"
                    or owner.get("workspace_name") != workspace.name
                    or owner.get("run_id") != run_id
                    or type(owner.get("pid")) is not int
                    or type(owner.get("process_start_time")) is not str
                    or type(owner.get("boot_id")) is not str
                ):
                    raise ValueError("workspace owner marker binding mismatch")
            except (ValueError, TypeError, UnicodeError) as exc:
                raise SandboxUnavailable("workspace owner marker is malformed") from exc
            if run_id in active_run_ids:
                continue
            owner_alive = (
                owner["boot_id"] == boot_id
                and self._current_process_start_time(owner["pid"])
                == owner["process_start_time"]
            )
            if owner_alive:
                continue
            self._remove_readonly_workspace(workspace)
            try:
                marker.unlink()
            except FileNotFoundError:
                pass
            dir_fd = os.open(self.workspace_root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
            recovered.append(workspace.name)
        return tuple(recovered)

    def _inspect_bwrap_binary_identity(
        self,
    ) -> tuple[CapabilityCheck, dict[str, Any]]:
        """Verify Bubblewrap against a trusted package-derived identity pin.

        The CI workflow obtains the reference executable by extracting the exact
        installed package version downloaded through authenticated APT metadata.
        This binds path, SHA-256, device and inode to the backend executable.
        It narrows, but does not eliminate, the hash-to-exec TOCTOU window.
        """
        expected_path = getattr(self, "bwrap_expected_path", None)
        expected_sha256 = getattr(self, "bwrap_expected_sha256", None)
        expected_dev = getattr(self, "bwrap_expected_dev", None)
        expected_ino = getattr(self, "bwrap_expected_ino", None)
        package = getattr(self, "bwrap_package", None)
        package_version = getattr(self, "bwrap_package_version", None)
        package_architecture = getattr(self, "bwrap_package_architecture", None)
        anchor_method = getattr(self, "bwrap_anchor_method", None)

        evidence: dict[str, Any] = {
            "status": "BLOCKED",
            "path": expected_path,
            "expected_sha256": expected_sha256,
            "package": package,
            "package_version": package_version,
            "package_architecture": package_architecture,
            "anchor_method": anchor_method,
        }
        missing = [
            label
            for label, value in (
                ("canonical path", expected_path),
                ("SHA-256", expected_sha256),
                ("st_dev", expected_dev),
                ("st_ino", expected_ino),
                ("package name", package),
                ("package version", package_version),
                ("package architecture", package_architecture),
                ("trust anchor method", anchor_method),
            )
            if value is None or value == ""
        ]
        if missing:
            detail = "trusted Bubblewrap identity pin missing: " + ", ".join(missing)
            evidence["error"] = detail
            return CapabilityCheck("bubblewrap_binary_identity", "BLOCKED", detail), evidence

        valid_sha256 = (
            isinstance(expected_sha256, str)
            and len(expected_sha256) == 64
            and all(char in "0123456789abcdef" for char in expected_sha256)
        )
        if (
            not isinstance(expected_path, str)
            or not Path(expected_path).is_absolute()
            or not valid_sha256
            or type(expected_dev) is not int
            or expected_dev < 0
            or type(expected_ino) is not int
            or expected_ino < 0
            or package != "bubblewrap"
            or not isinstance(package_version, str)
            or not package_version
            or not isinstance(package_architecture, str)
            or not package_architecture
            or anchor_method != "apt-signed-index-extracted-deb-sha256-v1"
        ):
            detail = "trusted Bubblewrap identity pin has invalid format or unsupported anchor"
            evidence["error"] = detail
            return CapabilityCheck("bubblewrap_binary_identity", "BLOCKED", detail), evidence

        if getattr(self, "bwrap", None) != expected_path:
            detail = "backend executable path differs from the trusted pinned path"
            evidence["error"] = detail
            evidence["backend_path"] = getattr(self, "bwrap", None)
            return CapabilityCheck("bubblewrap_binary_identity", "BLOCKED", detail), evidence

        fd: int | None = None
        try:
            resolved = str(Path(expected_path).resolve(strict=True))
            evidence["resolved_path"] = resolved
            if resolved != expected_path:
                raise RuntimeError("pinned executable path is not canonical")
            if not os.access(resolved, os.X_OK):
                raise RuntimeError("pinned Bubblewrap file is not executable")

            flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(resolved, flags)
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                raise RuntimeError("pinned Bubblewrap executable is not a regular file")
            if before.st_dev != expected_dev or before.st_ino != expected_ino:
                raise RuntimeError("pinned Bubblewrap st_dev/st_ino mismatch")
            if before.st_size > 128 * 1024 * 1024:
                raise RuntimeError("pinned Bubblewrap executable exceeds 128 MiB")

            digest = hashlib.sha256()
            while True:
                block = os.read(fd, 1024 * 1024)
                if not block:
                    break
                digest.update(block)
            actual_sha256 = digest.hexdigest()
            after = os.fstat(fd)
            before_fingerprint = (
                before.st_dev, before.st_ino, before.st_size,
                before.st_mtime_ns, before.st_ctime_ns,
            )
            after_fingerprint = (
                after.st_dev, after.st_ino, after.st_size,
                after.st_mtime_ns, after.st_ctime_ns,
            )
            if before_fingerprint != after_fingerprint:
                raise RuntimeError("Bubblewrap file changed while its digest was being read")

            evidence.update({
                "actual_sha256": actual_sha256,
                "st_dev": after.st_dev,
                "st_ino": after.st_ino,
                "size_bytes": after.st_size,
                "mtime_ns": after.st_mtime_ns,
                "ctime_ns": after.st_ctime_ns,
            })
            if actual_sha256 != expected_sha256:
                raise RuntimeError("pinned Bubblewrap SHA-256 mismatch")
            evidence["status"] = "PASS"
            detail = (
                f"trusted package={package} version={package_version} path={resolved} "
                f"sha256={actual_sha256} st_dev={after.st_dev} st_ino={after.st_ino}"
            )
            return CapabilityCheck("bubblewrap_binary_identity", "PASS", detail), evidence
        except Exception as exc:
            detail = f"{type(exc).__name__}: {exc}"
            evidence["error"] = detail
            return CapabilityCheck("bubblewrap_binary_identity", "BLOCKED", detail), evidence
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def _open_verified_bwrap_binary(self) -> tuple[int, dict[str, Any]]:
        """Open and verify the exact Bubblewrap inode that the helper will execute.

        The descriptor, not the mutable pathname, becomes the execution authority.
        The child helper rechecks the descriptor identity and digest immediately
        before execve(fd, ...). This requires Linux/Python fd-based exec support.
        """
        if os.execve not in getattr(os, "supports_fd", set()):
            raise SandboxUnavailable("Python os.execve(fd, ...) is unavailable")

        expected_path = self.bwrap_expected_path
        expected_sha256 = self.bwrap_expected_sha256
        expected_dev = self.bwrap_expected_dev
        expected_ino = self.bwrap_expected_ino
        if (
            not isinstance(expected_path, str)
            or not expected_path.startswith("/")
            or not isinstance(expected_sha256, str)
            or len(expected_sha256) != 64
            or any(ch not in "0123456789abcdef" for ch in expected_sha256)
            or type(expected_dev) is not int
            or type(expected_ino) is not int
            or expected_dev < 0
            or expected_ino < 0
        ):
            raise SandboxUnavailable("Bubblewrap FD execution pins are missing or malformed")

        resolved = str(Path(expected_path).resolve(strict=True))
        if resolved != expected_path or self.bwrap != expected_path:
            raise SandboxUnavailable("Bubblewrap executable path is not the canonical pinned path")

        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(expected_path, flags)
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or not (before.st_mode & 0o111):
                raise SandboxUnavailable("pinned Bubblewrap FD is not a regular executable")
            if before.st_uid != 0 or (before.st_mode & 0o022):
                raise SandboxUnavailable(
                    "pinned Bubblewrap FD must be root-owned and not group/world writable"
                )
            if before.st_dev != expected_dev or before.st_ino != expected_ino:
                raise SandboxUnavailable("pinned Bubblewrap FD device/inode mismatch")
            if before.st_size <= 0 or before.st_size > 128 * 1024 * 1024:
                raise SandboxUnavailable("pinned Bubblewrap FD size is outside the accepted range")

            digest = hashlib.sha256()
            offset = 0
            while offset < before.st_size:
                block = os.pread(fd, min(1024 * 1024, before.st_size - offset), offset)
                if not block:
                    raise SandboxUnavailable("short read while hashing pinned Bubblewrap FD")
                digest.update(block)
                offset += len(block)

            after = os.fstat(fd)
            fingerprint_before = (
                before.st_dev, before.st_ino, before.st_size,
                before.st_mtime_ns, before.st_ctime_ns,
            )
            fingerprint_after = (
                after.st_dev, after.st_ino, after.st_size,
                after.st_mtime_ns, after.st_ctime_ns,
            )
            actual_sha256 = digest.hexdigest()
            if fingerprint_before != fingerprint_after:
                raise SandboxUnavailable("Bubblewrap FD changed while being verified")
            if actual_sha256 != expected_sha256:
                raise SandboxUnavailable("pinned Bubblewrap FD SHA-256 mismatch")

            os.set_inheritable(fd, False)
            return fd, {
                "path": expected_path,
                "actual_sha256": actual_sha256,
                "st_dev": after.st_dev,
                "st_ino": after.st_ino,
                "size_bytes": after.st_size,
                "execution_binding": "verified_open_fd",
            }
        except Exception:
            os.close(fd)
            raise

    @staticmethod
    def _command_probe(
        command: list[str],
        timeout: float = 3.0,
        *,
        max_output_chars: int | None = 1000,
    ) -> tuple[bool, str]:
        if max_output_chars is not None and (
            type(max_output_chars) is not int or max_output_chars < 0
        ):
            raise ValueError(
                "max_output_chars must be a non-negative integer or None"
            )

        try:
            result = subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                check=False,
                env={
                    "PATH": "/usr/local/bin:/usr/bin:/bin",
                    "LC_ALL": "C",
                    "LANG": "C.UTF-8",
                },
            )
            stdout_text = (result.stdout or b"").decode("utf-8", "replace")
            stderr_text = (result.stderr or b"").decode("utf-8", "replace")
            # Preserve indentation: the option parser requires an indented option line.
            full_text = "\n".join(
                part for part in (stdout_text, stderr_text) if part
            ).rstrip()

            if max_output_chars is None:
                detail = full_text
            elif max_output_chars == 0:
                detail = ""
            else:
                detail = full_text[-max_output_chars:]

            return result.returncode == 0, detail or f"exit={result.returncode}"
        except Exception as exc:
            return False, f"{type(exc).__name__}: {exc}"

    def _run_bwrap_capability_probe(
        self,
        options: list[str],
        python_code: str,
        *,
        timeout: float = 5.0,
    ) -> tuple[bool, str]:
        """Run a fixed capability probe through the same trusted Bubblewrap binary."""
        if not self.bwrap:
            return False, "trusted Bubblewrap executable is not configured"
        python = Path(_SANDBOX_PYTHON)
        if not python.is_file():
            return False, "system Python executable /usr/bin/python3 is unavailable"

        launch_prefix: list[str] = []
        if os.environ.get("GITHUB_ACTIONS") == "true":
            aa_exec = shutil.which("aa-exec")
            if not aa_exec:
                return False, "CI requires aa-exec to enter frontier-ci-bwrap setup profile"
            profile_ok, profile_text = self._command_probe(
                ["sudo", "-n", "cat", "/sys/kernel/security/apparmor/profiles"],
                timeout=3,
                max_output_chars=None,
            )
            if not profile_ok:
                return False, (
                    "cannot inspect AppArmor profiles before Bubblewrap probe "
                    "through the read-only host observer: " + profile_text
                )
            profile_modes = {}
            for line in profile_text.splitlines():
                fields = line.rsplit(" ", 1)
                if len(fields) == 2 and fields[1].startswith("(") and fields[1].endswith(")"):
                    profile_modes[fields[0]] = fields[1][1:-1]
            if profile_modes.get("frontier-ci-bwrap") != "enforce":
                return False, "frontier-ci-bwrap setup profile is not loaded in enforce mode"
            launch_prefix = [aa_exec, "-p", "frontier-ci-bwrap", "--"]

        command = [
            *launch_prefix,
            self.bwrap,
            "--die-with-parent",
            "--unshare-user",
            "--cap-drop",
            "ALL",
            "--uid",
            "65534",
            "--gid",
            "65534",
            "--ro-bind",
            "/usr",
            "/usr",
        ]
        for system_path in ("/lib", "/lib64"):
            if Path(system_path).exists():
                command.extend(["--ro-bind", system_path, system_path])
        command.extend(["--proc", "/proc", "--dev", "/dev"])
        command.extend(options)
        command.extend(["--", _SANDBOX_PYTHON, "-c", python_code])
        return self._command_probe(command, timeout=timeout, max_output_chars=2000)

    def _probe_readonly_mount(self) -> CapabilityCheck:
        with tempfile.TemporaryDirectory(prefix="frontier-ro-probe-") as temp:
            source = Path(temp)
            source.chmod(0o755)
            input_path = source / "input.txt"
            input_path.write_text("immutable\n", encoding="ascii")
            input_path.chmod(0o666)

            readonly_code = (
                "import errno,sys; "
                "p='/tmp/probe/input.txt'; "
                "\ntry:\n"
                " f=open(p,'a',encoding='ascii'); f.write('forbidden'); f.close(); "
                " print('WRITE_ALLOWED'); sys.exit(41)\n"
                "except OSError as e:\n"
                " print(f'WRITE_BLOCKED errno={e.errno}'); "
                " sys.exit(0 if e.errno == errno.EROFS else 42)"
            )
            readonly_ok, readonly_detail = self._run_bwrap_capability_probe(
                ["--dir", "/tmp", "--dir", "/tmp/probe", "--ro-bind", str(source), "/tmp/probe"],
                readonly_code,
            )
            if not readonly_ok or "WRITE_BLOCKED errno=30" not in readonly_detail:
                return CapabilityCheck(
                    "readonly_bind_mount",
                    "BLOCKED",
                    f"read-only bind negative control failed: {readonly_detail}",
                )

            writable_code = (
                "with open('/tmp/probe/input.txt','a',encoding='ascii') as f: "
                " f.write('mutable\\n'); "
                "print('WRITE_ALLOWED')"
            )
            writable_ok, writable_detail = self._run_bwrap_capability_probe(
                ["--dir", "/tmp", "--dir", "/tmp/probe", "--bind", str(source), "/tmp/probe"],
                writable_code,
            )
            final_content = input_path.read_text(encoding="ascii")
            if (
                not writable_ok
                or "WRITE_ALLOWED" not in writable_detail
                or final_content != "immutable\nmutable\n"
            ):
                return CapabilityCheck(
                    "readonly_bind_mount",
                    "BLOCKED",
                    "writable-bind negative control failed: "
                    f"detail={writable_detail!r} content={final_content!r}",
                )

            return CapabilityCheck(
                "readonly_bind_mount",
                "PASS",
                "Bubblewrap read-only bind denied a world-writable file write with EROFS; "
                "writable-bind control succeeded",
            )

    def _probe_network_namespace(self) -> CapabilityCheck:
        try:
            host_inode = os.stat("/proc/self/ns/net").st_ino
        except OSError as exc:
            return CapabilityCheck(
                "network_namespace",
                "BLOCKED",
                f"cannot inspect host network namespace: {type(exc).__name__}: {exc}",
            )

        code = (
            "import os,sys; "
            f"expected={host_inode}; "
            "actual=os.stat('/proc/self/ns/net').st_ino; "
            "print(f'host_netns={expected} sandbox_netns={actual}'); "
            "sys.exit(0 if actual != expected else 41)"
        )
        ok, detail = self._run_bwrap_capability_probe(["--unshare-net"], code)
        if ok:
            return CapabilityCheck(
                "network_namespace",
                "PASS",
                f"Bubblewrap created a distinct network namespace: {detail}",
            )
        return CapabilityCheck("network_namespace", "BLOCKED", detail)

    def _probe_pid_private_proc(self) -> CapabilityCheck:
        try:
            host_inode = os.stat("/proc/self/ns/pid").st_ino
            host_pid = os.getpid()
        except OSError as exc:
            return CapabilityCheck(
                "pid_namespace_private_proc",
                "BLOCKED",
                f"cannot inspect host PID namespace: {type(exc).__name__}: {exc}",
            )

        code = (
            "import os,sys; "
            f"expected_ns={host_inode}; expected_pid={host_pid}; "
            "actual_ns=os.stat('/proc/self/ns/pid').st_ino; "
            "self_pid=os.getpid(); proc_self=int(os.readlink('/proc/self')); "
            "host_pid_visible=os.path.exists(f'/proc/{expected_pid}'); "
            "private=(actual_ns != expected_ns and proc_self == self_pid "
            "and not host_pid_visible); "
            "print(f'host_pidns={expected_ns} sandbox_pidns={actual_ns} "
            "pid={self_pid} proc_self={proc_self} host_pid_visible={host_pid_visible}'); "
            "sys.exit(0 if private else 41)"
        )
        ok, detail = self._run_bwrap_capability_probe(
            ["--unshare-pid"], code
        )
        return CapabilityCheck(
            "pid_namespace_private_proc",
            "PASS" if ok else "BLOCKED",
            f"Bubblewrap PID namespace/private proc probe: {detail}",
        )

    def _probe_no_new_privs(self) -> CapabilityCheck:
        setpriv = shutil.which("setpriv")
        if not setpriv:
            return CapabilityCheck(
                "no_new_privs", "BLOCKED", "setpriv utility missing"
            )
        code = (
            "v=[x for x in open('/proc/self/status') "
            "if x.startswith('NoNewPrivs:')][0]; print(v.strip()); "
            "raise SystemExit(0 if v.split()[1]=='1' else 1)"
        )
        ok, detail = self._command_probe(
            [setpriv, "--no-new-privs", sys.executable, "-c", code]
        )
        return CapabilityCheck("no_new_privs", "PASS" if ok else "BLOCKED", detail)

    @staticmethod
    def _preflight_check_coverage(checks: list[CapabilityCheck]) -> CapabilityCheck:
        names = [item.name for item in checks]
        duplicates = sorted({name for name in names if names.count(name) > 1})
        expected = set(_REQUIRED_PREFLIGHT_CHECK_IDS)
        observed = set(names)
        missing = sorted(expected - observed)
        unexpected = sorted(observed - expected)
        if not checks or missing or duplicates or unexpected:
            return CapabilityCheck(
                "preflight_check_coverage",
                "BLOCKED",
                (
                    f"required check coverage incomplete: missing={missing}; "
                    f"duplicates={duplicates}; unexpected={unexpected}; "
                    f"observed_count={len(names)}"
                ),
            )
        return CapabilityCheck(
            "preflight_check_coverage",
            "PASS",
            f"all {len(_REQUIRED_PREFLIGHT_CHECK_IDS)} required check IDs present exactly once",
        )

    def preflight(self) -> PreflightReport:
        checks: list[CapabilityCheck] = []
        identity_check, identity_before = self._inspect_bwrap_binary_identity()
        checks.append(identity_check)

        linux_supported = sys.platform.startswith("linux")
        if not linux_supported:
            checks.append(
                CapabilityCheck(
                    "linux_host",
                    "BLOCKED",
                    f"unsupported platform: {platform.platform()}",
                )
            )
        else:
            checks.append(CapabilityCheck("linux_host", "PASS", platform.platform()))

        if not linux_supported or identity_check.status != "PASS" or not self.bwrap:
            reason = (
                "Bubblewrap probes not executed because the trusted binary identity "
                "or Linux host prerequisite is BLOCKED"
            )
            checks.append(CapabilityCheck("bubblewrap", "BLOCKED", reason))
            checks.append(CapabilityCheck("bubblewrap_required_options", "BLOCKED", reason))
        else:
            ok, detail = self._command_probe([self.bwrap, "--version"])
            checks.append(CapabilityCheck("bubblewrap", "PASS" if ok else "BLOCKED", detail))

            help_ok, help_text = self._command_probe(
                [self.bwrap, "--help"],
                max_output_chars=None,
            )
            required = _BWRAP_REQUIRED_PRODUCTION_OPTIONS
            supported_options = _parse_bwrap_option_declarations(help_text)
            missing = [option for option in required if option not in supported_options]

            if not help_ok:
                checks.append(
                    CapabilityCheck(
                        "bubblewrap_required_options",
                        "BLOCKED",
                        f"bwrap --help failed: {help_text}",
                    )
                )
            elif missing:
                checks.append(
                    CapabilityCheck(
                        "bubblewrap_required_options",
                        "BLOCKED",
                        f"missing/unknown options: {missing}",
                    )
                )
            else:
                checks.append(
                    CapabilityCheck(
                        "bubblewrap_required_options",
                        "PASS",
                        "all required options detected in complete help output",
                    )
                )

        try:
            fd, digest, installed = build_bwrap_filter_fd()
            worker_fd, worker_digest, worker_installed = build_worker_filter_fd()
            os.close(fd)
            os.close(worker_fd)
            checks.append(
                CapabilityCheck(
                    "libseccomp_filter",
                    "PASS",
                    "supervisor compiled and sealed both BPF layers; "
                    f"bwrap={digest}/{len(installed)} rules; "
                    f"worker={worker_digest}/{len(worker_installed)} rules",
                )
            )
        except Exception as exc:
            checks.append(
                CapabilityCheck(
                    "libseccomp_filter",
                    "BLOCKED",
                    f"{type(exc).__name__}: {exc}",
                )
            )

        tcb_client = getattr(self, "tcb_client", None)
        if tcb_client is None:
            if getattr(self, "require_external_tcb", False):
                checks.append(
                    CapabilityCheck(
                        "cgroup_v2_delegation",
                        "BLOCKED",
                        "production mode requires the separate SystemdTcbClient authority",
                    )
                )
            else:
                checks.append(self.cgroup.inspect())
        else:
            try:
                if _authenticated_tcb_binding_matches(
                    tcb_client,
                    backend_uid=os.getuid(),
                    backend_gid=os.getgid(),
                ):
                    checks.append(
                        CapabilityCheck(
                            "cgroup_v2_delegation",
                            "PASS",
                            "separate TCB peer authenticated; per-run delegated leaf is verified at enrollment",
                        )
                    )
                else:
                    checks.append(
                        CapabilityCheck(
                            "cgroup_v2_delegation",
                            "BLOCKED",
                            "TCB peer or backend/worker principal binding mismatch",
                        )
                    )
            except Exception as exc:
                checks.append(
                    CapabilityCheck(
                        "cgroup_v2_delegation",
                        "BLOCKED",
                        f"separate TCB unavailable: {type(exc).__name__}: {exc}",
                    )
                )
        checks.append(self._probe_readonly_mount())
        checks.append(self._probe_network_namespace())
        checks.append(self._probe_pid_private_proc())
        checks.append(self._probe_no_new_privs())

        identity_after_check, identity_after = self._inspect_bwrap_binary_identity()
        stable_fields = ("path", "actual_sha256", "st_dev", "st_ino")
        identity_stable = (
            identity_check.status == "PASS"
            and identity_after_check.status == "PASS"
            and all(
                identity_before.get(key) == identity_after.get(key)
                for key in stable_fields
            )
        )
        checks.append(
            CapabilityCheck(
                "bubblewrap_identity_stable",
                "PASS" if identity_stable else "BLOCKED",
                (
                    "trusted Bubblewrap path/hash/device/inode unchanged across preflight probes"
                    if identity_stable
                    else (
                        "Bubblewrap identity changed or could not be revalidated after probes: "
                        f"initial={identity_before}; final={identity_after}"
                    )
                ),
            )
        )
        checks.append(self._preflight_check_coverage(checks))

        observed_ids = [item.name for item in checks]
        exact_coverage = (
            len(observed_ids) == len(_REQUIRED_PREFLIGHT_REPORT_CHECK_IDS)
            and set(observed_ids) == set(_REQUIRED_PREFLIGHT_REPORT_CHECK_IDS)
        )
        status = (
            "READY"
            if exact_coverage and all(item.status == "PASS" for item in checks)
            else "BLOCKED"
        )
        identity_evidence = {
            "initial": identity_before,
            "final": identity_after,
            "stable_across_preflight": identity_stable,
        }
        return PreflightReport(
            status,
            platform.platform(),
            tuple(checks),
            identity_evidence,
        )

    @staticmethod
    def _reserve_worker_seccomp_fd(
        worker_filter_fd: int,
        bwrap_filter_fd: int,
    ) -> tuple[int, int]:
        """Duplicate worker BPF to an unused CLOEXEC fd; never overwrite another fd."""
        if type(worker_filter_fd) is not int or worker_filter_fd < 0:
            raise ValueError("worker filter fd must be a non-negative exact integer")
        if type(bwrap_filter_fd) is not int or bwrap_filter_fd < 0:
            raise ValueError("Bubblewrap filter fd must be a non-negative exact integer")
        if worker_filter_fd == bwrap_filter_fd:
            raise SandboxUnavailable("worker and Bubblewrap seccomp filters alias")
        duplicate_cmd = getattr(fcntl, "F_DUPFD_CLOEXEC", None)
        if duplicate_cmd is None:
            raise SandboxUnavailable("F_DUPFD_CLOEXEC is required for safe BPF fd allocation")
        worker_reserved_fd: int | None = None
        try:
            worker_reserved_fd = fcntl.fcntl(worker_filter_fd, duplicate_cmd, 3)
            original = os.fstat(worker_filter_fd)
            duplicate = os.fstat(worker_reserved_fd)
            if (original.st_dev, original.st_ino, original.st_size) != (
                duplicate.st_dev, duplicate.st_ino, duplicate.st_size
            ):
                raise SandboxUnavailable("duplicated worker BPF fd identity mismatch")
            os.close(worker_filter_fd)
            return worker_reserved_fd, bwrap_filter_fd
        except Exception as exc:
            if worker_reserved_fd is not None:
                try:
                    os.close(worker_reserved_fd)
                except OSError:
                    pass
            if isinstance(exc, SandboxUnavailable):
                raise
            if isinstance(exc, OSError):
                raise SandboxUnavailable(
                    f"cannot allocate collision-safe worker BPF descriptor: {exc}"
                ) from exc
            raise


    @staticmethod
    def _open_verified_root_owned_file(
        path: Path,
        *,
        label: str,
        max_size: int = 1024 * 1024,
    ) -> tuple[int, str, int]:
        """Open a root-owned immutable regular file and pin its bytes by SHA-256."""
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            before = os.fstat(fd)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid != 0
                or (before.st_mode & 0o022)
                or before.st_size <= 0
                or before.st_size > max_size
            ):
                raise SandboxUnavailable(
                    f"{label} must be a bounded root-owned, non-writable regular file"
                )
            raw = os.pread(fd, before.st_size, 0)
            after = os.fstat(fd)
            before_identity = (
                before.st_dev, before.st_ino, before.st_size,
                before.st_mtime_ns, before.st_ctime_ns,
            )
            after_identity = (
                after.st_dev, after.st_ino, after.st_size,
                after.st_mtime_ns, after.st_ctime_ns,
            )
            if len(raw) != before.st_size or before_identity != after_identity:
                raise SandboxUnavailable(f"{label} changed while being pinned")
            os.lseek(fd, 0, os.SEEK_SET)
            return fd, hashlib.sha256(raw).hexdigest(), len(raw)
        except Exception:
            os.close(fd)
            raise

    @staticmethod
    def _write_file(path: Path, data: bytes, mode: int = 0o444) -> None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(path, flags, mode)
        try:
            # os.open(mode=...) is filtered by the caller's umask. Enforce the
            # requested worker-readable, non-writable mode on the opened inode.
            os.fchmod(fd, mode)
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)

    def _load_worker_payload(
        self,
        source_artifact_id: str,
        input_artifact_id: str,
    ) -> tuple[bytes, bytes]:
        source_payload = self.store.get("worker-source", source_artifact_id)
        if (
            type(source_payload) is not dict
            or set(source_payload) != {"source"}
            or type(source_payload["source"]) is not str
        ):
            raise ValueError(
                "worker-source artifact must have exactly one string field: source"
            )
        source = source_payload["source"].encode("utf-8", "strict")
        if not source or len(source) > 1024 * 1024:
            raise ValueError("worker source is empty or exceeds 1 MiB")
        input_bytes = self.store.get_bytes("worker-input", input_artifact_id)
        if type(input_bytes) is not bytes:
            raise ValueError("worker input artifact must be bytes")
        return source, input_bytes

    def _prepare_workspace(
        self,
        source_artifact_id: str,
        input_artifact_id: str,
        run_id: str,
        *,
        workspace_path: Path | None = None,
        source_bytes: bytes | None = None,
        input_bytes: bytes | None = None,
    ) -> Path:
        if source_bytes is None and input_bytes is None:
            source_bytes, input_bytes = self._load_worker_payload(
                source_artifact_id, input_artifact_id
            )
        elif source_bytes is None or input_bytes is None:
            raise ValueError("source_bytes and input_bytes must be supplied together")
        if type(source_bytes) is not bytes or not source_bytes or len(source_bytes) > 1024 * 1024:
            raise ValueError("worker source is empty or exceeds 1 MiB")
        source_bytes.decode("utf-8", "strict")
        if type(input_bytes) is not bytes:
            raise ValueError("worker input artifact must be bytes")
        if workspace_path is None:
            workspace = Path(
                tempfile.mkdtemp(prefix=f"frontier-{run_id}-", dir=self.workspace_root)
            )
        else:
            workspace = Path(workspace_path)
            if (
                not workspace.is_dir()
                or workspace.is_symlink()
                or any(workspace.iterdir())
            ):
                raise ValueError("preallocated workspace must be an empty real directory")
            workspace.chmod(0o700)
        try:
            # Empty read-only mountpoint: source and input stay supervisor-owned
            # until independent kernel evidence passes and the payload pipe opens.
            workspace.chmod(0o555)
            return workspace
        except Exception:
            shutil.rmtree(workspace, ignore_errors=True)
            raise

    def _prepare_lifecycle_workspace(self, run_id: str) -> Path:
        """Materialize only source-controlled files for the lifecycle canary."""
        workspace = Path(
            tempfile.mkdtemp(
                prefix=f"frontier-lifecycle-{run_id}-", dir=self.workspace_root
            )
        )
        try:
            for filename in (
                "lifecycle_bootstrap.py",
                "lifecycle_harness.py",
                "seccomp_policy.py",
            ):
                source = Path(__file__).with_name(filename)
                self._write_file(workspace / filename, source.read_bytes())
            workspace.chmod(0o555)
            return workspace
        except Exception:
            shutil.rmtree(workspace, ignore_errors=True)
            raise

    def _bwrap_command(
        self,
        workspace: Path,
        seccomp_fd: int,
        status_fd: int,
        *,
        lifecycle_canary: bool = False,
        mount_worker_seccomp_bpf: bool = False,
        worker_seccomp_fd: int | None = None,
        worker_seccomp_sha256: str | None = None,
        worker_seccomp_size: int | None = None,
        worker_bootstrap_fd: int | None = None,
        worker_bootstrap_sha256: str | None = None,
        worker_bootstrap_size: int | None = None,
        worker_payload_sha256: str | None = None,
        worker_payload_size: int | None = None,
    ) -> list[str]:
        if not self.bwrap:
            raise SandboxUnavailable("bubblewrap is unavailable")
        command = [
            self.bwrap,
            "--die-with-parent",
            "--new-session",
            "--unshare-user",
            "--unshare-pid",
            "--unshare-net",
            "--unshare-ipc",
            "--unshare-uts",
            "--cap-drop",
            "ALL",
            "--uid",
            "65534",
            "--gid",
            "65534",
            "--ro-bind",
            "/usr",
            "/usr",
        ]
        for system_path in ("/lib", "/lib64"):
            if Path(system_path).exists():
                command.extend(["--ro-bind", system_path, system_path])
        command.extend(["--dir", "/etc"])
        ld_cache = Path("/etc/ld.so.cache")
        if ld_cache.is_file():
            command.extend(["--ro-bind", str(ld_cache), "/etc/ld.so.cache"])
        command.extend(
            [
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--size",
                str(self.limits.tmpfs_max_bytes),
                "--tmpfs",
                "/tmp",
                "--dir",
                "/workspace",
                "--ro-bind",
                str(workspace),
                "/workspace",
                "--chdir",
                "/workspace",
                "--clearenv",
                "--setenv",
                "PATH",
                "/usr/local/bin:/usr/bin",
                "--setenv",
                "HOME",
                "/tmp",
                "--setenv",
                "LANG",
                "C.UTF-8",
                "--setenv",
                "PYTHONDONTWRITEBYTECODE",
                "1",
                "--seccomp",
                str(seccomp_fd),
            ]
        )
        if mount_worker_seccomp_bpf:
            if (
                type(worker_seccomp_fd) is not int
                or worker_seccomp_fd < 3
                or type(worker_seccomp_sha256) is not str
                or len(worker_seccomp_sha256) != 64
                or type(worker_seccomp_size) is not int
                or worker_seccomp_size <= 0
            ):
                raise SandboxUnavailable("verified worker seccomp fd, digest and size are required")
            # Copy the supervisor-sealed BPF memfd into a read-only file using
            # Bubblewrap's supported --ro-bind-data FD DEST operation.
            if (
                type(worker_bootstrap_fd) is not int
                or worker_bootstrap_fd < 3
                or type(worker_bootstrap_sha256) is not str
                or len(worker_bootstrap_sha256) != 64
                or type(worker_bootstrap_size) is not int
                or worker_bootstrap_size <= 0
            ):
                raise SandboxUnavailable("verified root-owned worker bootstrap fd, digest and size are required")
            command.extend(
                [
                    "--dir",
                    "/run/frontier",
                    "--perms",
                    "0444",
                    "--ro-bind-data",
                    str(worker_seccomp_fd),
                    "/run/frontier/worker-seccomp.bpf",
                    "--perms",
                    "0444",
                    "--ro-bind-data",
                    str(worker_bootstrap_fd),
                    "/run/frontier/worker_bootstrap.py",
                ]
            )
        command.extend([
                "--json-status-fd",
                str(status_fd),
            ]
        )
        if lifecycle_canary:
            # Fixed source-controlled entrypoint only; no command or argv from caller.
            command.extend(
                [
                    "--",
                    _SANDBOX_PYTHON,
                    "-I",
                    "-S",
                    "-B",
                    "/workspace/lifecycle_bootstrap.py",
                ]
            )
        else:
            if (
                type(worker_payload_sha256) is not str
                or len(worker_payload_sha256) != 64
                or any(ch not in "0123456789abcdef" for ch in worker_payload_sha256)
                or type(worker_payload_size) is not int
                or worker_payload_size < 9
                or worker_payload_size > _MAX_WORKER_PAYLOAD_BYTES
            ):
                raise SandboxUnavailable("one-shot worker payload digest and bounded size are required")
            command.extend(
                [
                    "--",
                    _SANDBOX_PYTHON,
                    "-I",
                    "-S",
                    "-B",
                    "/run/frontier/worker_bootstrap.py",
                    "/workspace/worker.py",
                    worker_payload_sha256,
                    str(worker_payload_size),
                    worker_seccomp_sha256,
                    str(worker_seccomp_size),
                ]
            )
        return command

    @staticmethod
    def _parse_cgroup_status_lines(
        raw: bytes,
    ) -> tuple[int | None, list[dict[str, Any]]]:
        child_pid: int | None = None
        events: list[dict[str, Any]] = []
        for line in raw.splitlines():
            try:
                item = json.loads(line.decode("utf-8", "strict"))
            except Exception:
                continue
            if type(item) is dict:
                if type(item.get("child-pid")) is int:
                    child_pid = item["child-pid"]
                events.append(item)
        return child_pid, events

    @staticmethod
    def _remove_readonly_workspace(workspace: Path) -> None:
        """Remove a sandbox workspace only after its process tree is verified dead.

        Workspace contents are deliberately materialized read-only. The owning
        supervisor may restore write permission on the top-level directory only
        after termination verification, allowing safe unlink without making
        sandbox inputs writable while a worker could still be running.
        """
        try:
            workspace_stat = workspace.lstat()
        except FileNotFoundError:
            return
        if not stat.S_ISDIR(workspace_stat.st_mode):
            raise RuntimeError(f"refusing to remove non-directory workspace: {workspace}")
        os.chmod(workspace, stat.S_IRWXU, follow_symlinks=False)
        shutil.rmtree(workspace)

    def _cleanup_run(
        self,
        cgroup_leaf: Path | None,
        process: subprocess.Popen[bytes] | None,
        status_r: int | None,
        status_w: int | None,
        seccomp_fd: int | None,
        workspace: Path | None,
        bwrap_fd: int | None = None,
        worker_seccomp_fd: int | None = None,
        helper_fd: int | None = None,
        worker_bootstrap_fd: int | None = None,
        tcb_run: RemoteTcbRun | None = None,
        interpreter_fd: int | None = None,
        native_launcher_fd: int | None = None,
        process_pidfd: int | None = None,
        worker_pidfd: int | None = None,
    ) -> dict[str, Any]:
        """Finalize one run exactly once and return supervisor-owned observations.

        Resource usage is sampled while the cgroup still exists. cgroup.kill plus
        a verified `populated 0` is the sole termination authority. A failed
        verification never permits cgroup removal or workspace deletion.
        """
        resource_usage: dict[str, int] = {}
        resource_usage_error: str | None = None
        termination_verified = cgroup_leaf is None and process is None
        cgroup_removed = cgroup_leaf is None
        cleanup_error: str | None = None
        orphan_cgroup_path: str | None = None
        tcb_attestation: dict[str, Any] | None = None
        tcb_verdict_status: str | None = None
        tcb_verdict_code: str | None = None
        worker_pidfd_readable: bool | None = None

        if tcb_run is not None and self.tcb_client is not None:
            if cgroup_leaf is not None:
                try:
                    resource_usage = self.cgroup.resource_usage(cgroup_leaf)
                except Exception as exc:
                    resource_usage_error = f"{type(exc).__name__}: {exc}"
            try:
                tcb_attestation = dict(self.tcb_client.finalize(tcb_run))
                observation = tcb_attestation.get("observation", {})
                verdict = tcb_attestation.get("verdict", {})
                tcb_verdict_status = verdict.get("status")
                tcb_verdict_code = verdict.get("code")
                termination_verified = (
                    self.require_external_tcb is True
                    and tcb_verdict_status == "VERIFIED"
                    and tcb_verdict_code == "RUN_ENVELOPE_CLOSED"
                    and classify_envelope_termination(
                        populated=observation.get("populated"),
                        cgroup_root_removed=observation.get("cgroup_root_removed") is True,
                        launcher_pidfd_readable=self._pidfd_is_readable(process_pidfd),
                    )
                    and all(
                        observation.get(key) is True
                        for key in (
                            "process_enumeration_complete",
                            "process_set_empty",
                            "resource_policy_verified",
                            "confinement_policy_preserved",
                            "enrollment_record_verified",
                            "cgroup_root_removed",
                            "cgroup_root_identity_verified",
                            "subtree_removal_evidence_verified",
                            "observer_authoritative",
                            "dac_containment_verified",
                        )
                    )
                )
                cgroup_removed = observation.get("cgroup_root_removed") is True
                if not termination_verified:
                    cleanup_error = (
                        "external TCB did not prove whole-subtree termination: "
                        f"{tcb_verdict_code or 'NO_VERDICT'}"
                    )
                if not cgroup_removed:
                    orphan_cgroup_path = str(cgroup_leaf) if cgroup_leaf is not None else None
            except Exception as exc:
                termination_verified = False
                cgroup_removed = False
                cleanup_error = f"external TCB finalization failed: {type(exc).__name__}: {exc}"
                orphan_cgroup_path = str(cgroup_leaf) if cgroup_leaf is not None else None
                try:
                    self.tcb_client.abort(tcb_run)
                except Exception as abort_exc:
                    cleanup_error += (
                        f"; abort retry failed: {type(abort_exc).__name__}: {abort_exc}"
                    )
            finally:
                tcb_run.close()

        elif cgroup_leaf is not None:
            try:
                resource_usage = self.cgroup.resource_usage(cgroup_leaf)
            except Exception as exc:
                resource_usage_error = f"{type(exc).__name__}: {exc}"

            try:
                termination_verified = self.cgroup.kill_all(
                    cgroup_leaf,
                    expected_parent=self.cgroup.parent,
                    directory_pin=self.cgroup.directory_pin(cgroup_leaf),
                )
                if termination_verified and process is not None:
                    # Generic mode launches its supervisor/helper in a fresh
                    # session (Popen(start_new_session=True)). cgroup.kill only
                    # proves the run leaf is empty; it says nothing about a
                    # process which migrated to a sibling. The session PGID is
                    # the Popen PID by construction. If that process group still
                    # exists after the leaf became empty, fail closed: do not
                    # remove the pinned leaf or delete its workspace.
                    process_group = getattr(process, "pid", None)
                    if type(process_group) is int and process_group > 0:
                        try:
                            os.killpg(process_group, 0)
                        except ProcessLookupError:
                            pass
                        except PermissionError:
                            termination_verified = False
                            cleanup_error = (
                                "run cgroup became empty but its isolated process group "
                                "still exists or cannot be inspected; possible cgroup escape"
                            )
                        except OSError as exc:
                            if exc.errno != errno.ESRCH:
                                termination_verified = False
                                cleanup_error = (
                                    "run cgroup became empty but process-group state "
                                    f"cannot be verified: {type(exc).__name__}: {exc}"
                                )
                        else:
                            termination_verified = False
                            cleanup_error = (
                                "run cgroup became empty while its isolated process group "
                                "is still present; possible cgroup escape"
                            )
                if not termination_verified and cleanup_error is None:
                    cleanup_error = (
                        "cgroup.kill did not produce a verified populated 0 state"
                    )
            except Exception as exc:
                termination_verified = False
                cleanup_error = (
                    f"termination verification failed: {type(exc).__name__}: {exc}"
                )

            # A generic backend cannot prove DAC containment outside this
            # leaf. Even populated=0 here is only TERMINATED_WITHIN(E_r), not
            # whole-run termination. Keep the cgroup/workspace quarantined and
            # cap this execution path at DEGRADED until an external TCB is required.
            if not (self.require_external_tcb and tcb_run is not None):
                termination_verified = False
                generic_ceiling_reason = (
                    "generic backend verdict ceiling is DEGRADED: "
                    "cgroup leaf emptiness does not prove closure outside E_r"
                )
                cleanup_error = (
                    f"{cleanup_error}; {generic_ceiling_reason}"
                    if cleanup_error else generic_ceiling_reason
                )
                orphan_cgroup_path = str(cgroup_leaf)

            if termination_verified:
                try:
                    self.cgroup.remove(cgroup_leaf)
                    self.cgroup.release_pin(cgroup_leaf)
                    cgroup_removed = True
                except Exception as exc:
                    cleanup_error = (
                        "cgroup removal failed after populated 0: "
                        f"{type(exc).__name__}: {exc}"
                    )
                    orphan_cgroup_path = str(cgroup_leaf)
            else:
                orphan_cgroup_path = str(cgroup_leaf)

        # Killing the cgroup should terminate the helper as well. If the kernel
        # operation could not be verified, killing the leader is only a best-effort
        # reduction of risk; it does NOT upgrade termination_verified.
        if process is not None:
            # Popen.poll() is normally reliable, but it is still an OS interaction
            # and must not be able to abort this finalizer and trigger a second
            # cgroup.kill attempt from execute_artifacts()'s finally fallback. If
            # state inspection fails, conservatively attempt a leader-only kill;
            # this never upgrades the cgroup termination result.
            # pidfd readiness observes exit without waitpid/reaping. Popen.poll()
            # is deliberately forbidden before the evidence-sealing boundary.
            leader_running = True
            if process_pidfd is not None:
                try:
                    poller = select.poll()
                    poller.register(
                        process_pidfd,
                        select.POLLIN | select.POLLHUP | select.POLLERR,
                    )
                    leader_running = not bool(poller.poll(0))
                except Exception:
                    leader_running = True

            if not termination_verified and leader_running:
                # Best-effort terminate the whole isolated session/process group,
                # not only the Popen leader. This still does not prove containment:
                # a descendant may have created a new session, so the result
                # remains unverified and its cgroup/workspace stay quarantined.
                process_group = getattr(process, "pid", None)
                if type(process_group) is int and process_group > 0:
                    try:
                        os.killpg(process_group, signal.SIGKILL)
                    except Exception:
                        pass
                # Signal the enrolled leader by pidfd as a separate best-effort
                # action even when group signaling succeeded. This is safe for
                # identity and does not invoke waitpid or reap before sealing.
                if process_pidfd is not None and hasattr(signal, "pidfd_send_signal"):
                    try:
                        signal.pidfd_send_signal(process_pidfd, signal.SIGKILL, None, 0)
                    except Exception:
                        pass

            # Reaping is intentionally last: the TCB finalizer has sealed its
            # observation above; only now may waitpid/Popen.wait consume status.
            native_pidfd = getattr(process, "pidfd", None)
            try:
                process.wait(timeout=2.0)
            except Exception:
                if tcb_run is not None and hasattr(process, "kill_launcher"):
                    try:
                        process.kill_launcher()
                        process.wait(timeout=1.0)
                    except Exception:
                        pass
            if process_pidfd is not None and process_pidfd != native_pidfd:
                try:
                    os.close(process_pidfd)
                except OSError:
                    pass

            for stream_name in ("stdin", "stdout", "stderr"):
                try:
                    stream = getattr(process, stream_name)
                except Exception:
                    stream = None

                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass

        if worker_pidfd is not None:
            try:
                worker_pidfd_readable = self._pidfd_is_readable(worker_pidfd)
            except Exception:
                worker_pidfd_readable = False
            if not worker_pidfd_readable:
                termination_verified = False
                worker_pidfd_error = (
                    "actual worker pidfd remains live or unreadable after "
                    "run-envelope finalization"
                )
                cleanup_error = (
                    f"{cleanup_error}; {worker_pidfd_error}"
                    if cleanup_error else worker_pidfd_error
                )
                if cgroup_leaf is not None:
                    orphan_cgroup_path = str(cgroup_leaf)

        # Close supervisor-owned descriptors after the worker has been stopped
        # (or marked as an orphan); tolerate a descriptor already closed earlier.
        for fd in {
            item for item in (
                status_r,
                status_w,
                seccomp_fd,
                bwrap_fd,
                worker_seccomp_fd,
                helper_fd,
                worker_bootstrap_fd,
                interpreter_fd,
                native_launcher_fd,
                worker_pidfd,
            )
            if item is not None
        }:
            try:
                os.close(fd)
            except OSError:
                pass

        workspace_cleanup_error: str | None = None
        workspace_preserved = False
        if workspace is not None:
            if termination_verified:
                try:
                    self._remove_readonly_workspace(workspace)
                    if self.tcb_client is not None:
                        try:
                            self._workspace_owner_marker(workspace).unlink()
                        except FileNotFoundError:
                            pass
                except FileNotFoundError:
                    pass
                except Exception as exc:
                    workspace_cleanup_error = (
                        f"workspace cleanup failed at {workspace}: "
                        f"{type(exc).__name__}: {exc}"
                    )
            else:
                workspace_preserved = True
                workspace_cleanup_error = (
                    "workspace intentionally preserved because process-tree "
                    f"termination is unverified: {workspace}"
                )

        if not cgroup_removed and cleanup_error is None:
            cleanup_error = "cgroup was not removed; cleanup result is incomplete"
        return {
            "termination_verified": termination_verified,
            "verdict_ceiling": (
                "VERIFIED" if self.require_external_tcb and tcb_run is not None
                else "DEGRADED"
            ),
            "termination_scope": (
                "WHOLE_ENVELOPE" if self.require_external_tcb and tcb_run is not None
                else "WITHIN_E_R_ONLY"
            ),
            "cgroup_removed": cgroup_removed,
            "cleanup_error": cleanup_error,
            "orphan_cgroup_path": orphan_cgroup_path,
            "resource_usage": resource_usage,
            "resource_usage_error": resource_usage_error,
            "workspace_cleanup_error": workspace_cleanup_error,
            "workspace_preserved": workspace_preserved,
            "process_exit_code": (
                process.returncode
                if process is not None and process.returncode is not None
                else 125
            ),
            "tcb_attestation": tcb_attestation,
            "tcb_verdict_status": tcb_verdict_status,
            "tcb_verdict_code": tcb_verdict_code,
            "worker_pidfd_readable": worker_pidfd_readable,
        }

    def execute_artifacts(
        self,
        source_artifact_id: str,
        input_artifact_id: str,
    ) -> SandboxRunResult:
        # The supervisor must not be a ptrace/process_vm/mem target for the
        # same-UID sandbox worker. Worker dumpability is configured separately
        # so the supervisor can still collect the worker's prelaunch evidence.
        set_dumpable(0)
        if self.tcb_client is not None:
            self.recover_startup_workspaces()
        preflight = self.preflight()
        if not preflight.strict_ready:
            raise SandboxUnavailable(
                "strict sandbox prerequisites are BLOCKED; worker NOT_RUN; "
                + "; ".join(
                    f"{c.name}={c.status}: {c.detail}"
                    for c in preflight.checks
                    if c.status != "PASS"
                )
            )

        run_id = "run-" + uuid.uuid4().hex[:24]
        cgroup_leaf: Path | None = None
        workspace: Path | None = None
        tcb_run: RemoteTcbRun | None = None
        payload_fd: int | None = None
        payload_binding: dict[str, Any] | None = None
        worker_source_bytes: bytes | None = None
        worker_input_bytes: bytes | None = None
        interpreter_fd: int | None = None
        native_launcher_fd: int | None = None
        seccomp_fd: int | None = None
        worker_seccomp_fd: int | None = None
        worker_seccomp_hash: str | None = None
        worker_seccomp_rules: tuple[str, ...] = ()
        worker_seccomp_size: int | None = None
        worker_bootstrap_fd: int | None = None
        worker_bootstrap_hash: str | None = None
        worker_bootstrap_size: int | None = None
        helper_fd: int | None = None
        bwrap_fd: int | None = None
        status_r: int | None = None
        status_w: int | None = None
        process: subprocess.Popen[bytes] | None = None
        process_pidfd: int | None = None
        worker_pidfd: int | None = None
        worker_identity: dict[str, Any] | None = None
        selector: selectors.BaseSelector | None = None
        cleanup_done = False
        stdout = bytearray()
        stderr = bytearray()
        status_buffer = bytearray()
        timed_out = False
        output_limit_exceeded = False
        os_evidence_id: str | None = None
        collected_evidence: dict[str, Any] | None = None
        evidence_policy_violation: str | None = None
        policy_manifest: dict[str, Any] | None = None
        policy_digest: str | None = None
        exit_code = 125
        started = time.monotonic()
        cleanup_evidence: dict[str, Any] | None = None

        try:
            if self.tcb_client is None:
                cgroup_leaf = self.cgroup.create(run_id, self.limits)
                worker_source_bytes, worker_input_bytes = self._load_worker_payload(
                    source_artifact_id, input_artifact_id
                )
                workspace = self._prepare_workspace(
                    source_artifact_id,
                    input_artifact_id,
                    run_id,
                    source_bytes=worker_source_bytes,
                    input_bytes=worker_input_bytes,
                )
            else:
                # Read immutable artifact bytes before enrollment, seal their
                # complete bundle, and give the TCB the FD to hash independently.
                # No worker code is executed before the TCB signs this binding.
                worker_source_bytes, worker_input_bytes = self._load_worker_payload(
                    source_artifact_id, input_artifact_id
                )
                from sandbox.payload_binding import create_sealed_payload_memfd
                payload_fd, payload_binding = create_sealed_payload_memfd(
                    worker_source_bytes, worker_input_bytes
                )
                workspace = Path(
                    tempfile.mkdtemp(prefix=f"frontier-{run_id}-", dir=self.workspace_root)
                )
                workspace.chmod(0o700)
            if self.tcb_client is not None and workspace is not None:
                self._write_workspace_owner_marker(workspace, run_id)
            if worker_source_bytes is None or worker_input_bytes is None:
                raise SandboxUnavailable("worker payload bytes are unavailable before enrollment")
            payload_frame = (
                struct.pack(">II", len(worker_source_bytes), len(worker_input_bytes))
                + worker_source_bytes
                + worker_input_bytes
            )
            if len(payload_frame) > _MAX_WORKER_PAYLOAD_BYTES:
                raise SandboxUnavailable("worker payload frame exceeds the bounded admission limit")
            payload_frame_sha256 = hashlib.sha256(payload_frame).hexdigest()
            payload_frame_size = len(payload_frame)
            worker_seccomp_fd, worker_seccomp_hash, worker_seccomp_rules = build_worker_filter_fd()
            seccomp_fd, seccomp_hash, installed_rules = build_bwrap_filter_fd()
            worker_seccomp_fd, seccomp_fd = self._reserve_worker_seccomp_fd(
                worker_seccomp_fd, seccomp_fd
            )
            verified_bpf_digest, worker_seccomp_size = verify_sealed_bpf_fd(
                worker_seccomp_fd, expected_sha256=worker_seccomp_hash
            )
            if verified_bpf_digest != worker_seccomp_hash:
                raise SandboxUnavailable("worker BPF descriptor changed before launch")
            status_r, status_w = os.pipe()
            os.set_blocking(status_r, False)
            os.set_inheritable(status_w, True)
            helper_path = Path("/usr/libexec/frontier/cgroup_exec.py")
            helper_fd, helper_hash, _helper_size = self._open_verified_root_owned_file(
                helper_path,
                label="trusted cgroup helper",
            )
            (
                worker_bootstrap_fd,
                worker_bootstrap_hash,
                worker_bootstrap_size,
            ) = self._open_verified_root_owned_file(
                Path("/usr/libexec/frontier/worker_bootstrap.py"),
                label="trusted worker bootstrap",
            )
            bwrap_command = self._bwrap_command(
                workspace,
                seccomp_fd,
                status_w,
                mount_worker_seccomp_bpf=True,
                worker_seccomp_fd=worker_seccomp_fd,
                worker_seccomp_sha256=worker_seccomp_hash,
                worker_seccomp_size=worker_seccomp_size,
                worker_bootstrap_fd=worker_bootstrap_fd,
                worker_bootstrap_sha256=worker_bootstrap_hash,
                worker_bootstrap_size=worker_bootstrap_size,
                worker_payload_sha256=payload_frame_sha256,
                worker_payload_size=payload_frame_size,
            )
            python_path = Path(_SANDBOX_PYTHON).resolve(strict=True)
            interpreter_fd, interpreter_hash, _interpreter_size = (
                self._open_verified_root_owned_file(
                    python_path,
                    label="sandbox interpreter",
                    max_size=128 * 1024 * 1024,
                )
            )
            interpreter_stat = os.fstat(interpreter_fd)
            interpreter_identity_pin = {
                "path": str(python_path),
                "sha256": interpreter_hash,
                "st_dev": interpreter_stat.st_dev,
                "st_ino": interpreter_stat.st_ino,
            }
            helper_command = [
                str(python_path),
                "-I",
                "-S",
                "-B",
                f"/proc/self/fd/{helper_fd}",
                str(cgroup_leaf) if cgroup_leaf is not None else "<RUN_CGROUP_PATH>",
                "--",
                str(self.limits.cpu_time_seconds),
                str(self.limits.memory_max_bytes),
                str(self.limits.file_size_max_bytes),
                "--runtime-interpreter-pin",
                interpreter_hash,
                str(interpreter_stat.st_dev),
                str(interpreter_stat.st_ino),
            ]
            # Verify and open the trusted executable once, then carry that FD
            # through the cgroup helper. The helper rehashes the same inode and
            # executes the descriptor rather than resolving a mutable path.
            identity_check, _identity_evidence = self._inspect_bwrap_binary_identity()
            if identity_check.status != "PASS":
                raise SandboxUnavailable(
                    "Bubblewrap identity changed after strict preflight: "
                    + identity_check.detail
                )
            if not bwrap_command or bwrap_command[0] != self.bwrap_expected_path:
                raise SandboxUnavailable(
                    "Bubblewrap command does not use the trusted pinned executable path"
                )
            bwrap_fd, fd_identity = self._open_verified_bwrap_binary()
            inherited_rlimits: dict[str, dict[str, int | str]] = {}
            for rlimit_name in sorted(
                name for name in dir(resource) if name.startswith("RLIMIT_")
            ):
                rlimit_id = getattr(resource, rlimit_name)
                if type(rlimit_id) is not int:
                    continue
                try:
                    inherited_soft, inherited_hard = resource.getrlimit(rlimit_id)
                except (OSError, ValueError) as exc:
                    raise SandboxUnavailable(
                        f"cannot snapshot inherited {rlimit_name}: {exc}"
                    ) from exc
                inherited_rlimits[rlimit_name] = {
                    "soft": (
                        "unlimited"
                        if inherited_soft == resource.RLIM_INFINITY
                        else int(inherited_soft)
                    ),
                    "hard": (
                        "unlimited"
                        if inherited_hard == resource.RLIM_INFINITY
                        else int(inherited_hard)
                    ),
                }

            policy_manifest = {
                "schema_version": 1,
                "source_artifact_id": source_artifact_id,
                "input_artifact_id": input_artifact_id,
                "bwrap_binary_sha256": fd_identity["actual_sha256"],
                "bwrap_argv": list(bwrap_command),
                "helper_argv": [
                    str(python_path),
                    "-I",
                    "-S",
                    "-B",
                    "/proc/self/fd/<HELPER_FD>",
                    "<RUN_CGROUP_PATH>",
                    "--",
                    str(self.limits.cpu_time_seconds),
                    str(self.limits.memory_max_bytes),
                    str(self.limits.file_size_max_bytes),
                    "--runtime-interpreter-pin",
                    interpreter_hash,
                    str(interpreter_stat.st_dev),
                    str(interpreter_stat.st_ino),
                    "--exec-fd",
                    "<BWRAP_FD>",
                    fd_identity["actual_sha256"],
                    str(fd_identity["st_dev"]),
                    str(fd_identity["st_ino"]),
                    "--worker-seccomp-fd",
                    "<WORKER_BPF_FD>",
                    worker_seccomp_hash,
                    str(worker_seccomp_size),
                    "--worker-bootstrap-fd",
                    "<WORKER_BOOTSTRAP_FD>",
                    worker_bootstrap_hash,
                    str(worker_bootstrap_size),
                ],
                "worker_interpreter_argv": [
                    _SANDBOX_PYTHON,
                    "-I",
                    "-S",
                    "-B",
                    "/run/frontier/worker_bootstrap.py",
                    "/workspace/worker.py",
                    payload_frame_sha256,
                    str(payload_frame_size),
                    worker_seccomp_hash,
                    str(worker_seccomp_size),
                ],
                "mount_layout": list(bwrap_command),
                "namespace_flags": [
                    item
                    for item in bwrap_command
                    if item.startswith("--unshare-")
                    or item in ("--new-session", "--die-with-parent")
                ],
                "uid": 65534,
                "gid": 65534,
                "seccomp_bwrap_sha256": seccomp_hash,
                "seccomp_worker_sha256": worker_seccomp_hash,
                "worker_payload_frame_sha256": payload_frame_sha256,
                "worker_payload_frame_size": payload_frame_size,
                "seccomp_filter_mode": "SECCOMP_MODE_FILTER",
                "seccomp_layers": ["bubblewrap-base", "worker-lockdown"],
                "no_new_privs": True,
                "cgroup_controllers": {
                    "memory.max": self.limits.memory_max_bytes,
                    "pids.max": self.limits.pids_max,
                    "cpu.max": {
                        "quota_us": self.limits.cpu_quota_us,
                        "period_us": self.limits.cpu_period_us,
                    },
                    "memory.oom.group": True,
                },
                "rlimits": {
                    "RLIMIT_CPU": {
                        "soft": self.limits.cpu_time_seconds,
                        "hard": self.limits.cpu_time_seconds + 1,
                    },
                    "RLIMIT_AS": {
                        "soft": self.limits.memory_max_bytes,
                        "hard": self.limits.memory_max_bytes,
                    },
                    "RLIMIT_FSIZE": {
                        "soft": self.limits.file_size_max_bytes,
                        "hard": self.limits.file_size_max_bytes,
                    },
                    "RLIMIT_CORE": {"soft": 0, "hard": 0},
                    "RLIMIT_NOFILE": {"soft": 64, "hard": 64},
                },
                "rlimits_inherited": inherited_rlimits,
                "runtime_limits": {
                    "wall_time_seconds": self.limits.wall_time_seconds,
                    "output_max_bytes_per_stream": self.limits.output_max_bytes_per_stream,
                    "tmpfs_max_bytes": self.limits.tmpfs_max_bytes,
                },
                "enforcement_status": {
                    "cgroup_controller_readback": "VERIFIED_AT_CREATE",
                    "rlimit_readback": "VERIFIED_BEFORE_EXEC",
                    "no_new_privs_and_seccomp": "INSTALL_REQUIRED_BEFORE_PAYLOAD",
                    "apparmor": "REQUIRED_AND_CHECKED_AT_ADMISSION",
                    "cgroup_bpf": "UNVERIFIED",
                },
                # These enforcement inputs are not yet read back from a live,
                # independently controlled host policy observer.
                "apparmor_profile": _EXPECTED_WORKER_APPARMOR_LABEL,
                "payload_gate": "SUPERVISOR_RELEASES_AFTER_LIVE_KERNEL_EVIDENCE",
                "cgroup_bpf_policy_sha256": "UNVERIFIED",
                "helper_sha256": helper_hash,
                "worker_bootstrap_sha256": worker_bootstrap_hash,
                "interpreter_sha256": interpreter_hash,
                "interpreter_identity": interpreter_identity_pin,
            }
            if self.tcb_client is not None:
                policy_manifest.update(self.tcb_client.policy_binding())
                if payload_binding is None:
                    raise SandboxUnavailable("sealed payload binding is missing")
                policy_manifest["payload_binding"] = payload_binding
                policy_manifest["backend_owner"] = self._backend_owner_binding()
            policy_digest = build_policy_digest(policy_manifest)

            if self.tcb_client is not None:
                if payload_fd is None or payload_binding is None:
                    raise SandboxUnavailable("sealed payload FD is required for external TCB enrollment")
                tcb_run = self.tcb_client.enroll(
                    run_id=run_id,
                    policy_manifest=policy_manifest,
                    payload_fd=payload_fd,
                )
                from sandbox.payload_binding import inspect_sealed_payload_fd
                verified_payload = inspect_sealed_payload_fd(payload_fd, payload_binding)
                verified_frame = (
                    struct.pack(">II", len(verified_payload["source"]), len(verified_payload["input"]))
                    + verified_payload["source"]
                    + verified_payload["input"]
                )
                if verified_frame != payload_frame:
                    raise SandboxUnavailable("sealed TCB payload differs from supervisor-held admission frame")
                if tcb_run.identity.payload_digest != verified_payload["payload_digest"]:
                    raise SandboxUnavailable(
                        "TCB enrollment payload digest differs from the sealed artifact bundle"
                    )
                if tcb_run.identity.policy_digest != policy_digest:
                    raise SandboxUnavailable(
                        "TCB and backend policy digests do not match; worker NOT_RUN"
                    )
                cgroup_leaf = tcb_run.leaf_path
                helper_command[5] = str(cgroup_leaf)
                # Systemd/TCB owns resource controls at the unit root. The init
                # FD is only a clone3 placement target; backend never writes it.
                prelaunch_policy = self.tcb_client.verify_prelaunch(tcb_run)
                if prelaunch_policy.get("verified") is not True:
                    raise SandboxUnavailable(
                        "TCB rejected cgroup resource-control read-back; worker NOT_RUN: "
                        + repr(prelaunch_policy)
                    )
                workspace = self._prepare_workspace(
                    source_artifact_id,
                    input_artifact_id,
                    run_id,
                    workspace_path=workspace,
                    source_bytes=verified_payload["source"],
                    input_bytes=verified_payload["input"],
                )
                os.close(payload_fd)
                payload_fd = None
                execution_binding = policy_manifest["tcb_execution"]
                launcher_path = Path(execution_binding["launcher_path"])
                native_launcher_fd, launcher_hash, _launcher_size = (
                    self._open_verified_root_owned_file(
                        launcher_path,
                        label="native clone3 launcher",
                        max_size=4 * 1024 * 1024,
                    )
                )
                if launcher_hash != execution_binding["launcher_sha256"]:
                    raise SandboxUnavailable(
                        "native clone3 launcher digest differs from TCB-pinned digest"
                    )

            helper_command.extend([
                "--exec-fd",
                str(bwrap_fd),
                fd_identity["actual_sha256"],
                str(fd_identity["st_dev"]),
                str(fd_identity["st_ino"]),
                "--worker-seccomp-fd",
                str(worker_seccomp_fd),
                worker_seccomp_hash,
                str(worker_seccomp_size),
                "--worker-bootstrap-fd",
                str(worker_bootstrap_fd),
                worker_bootstrap_hash,
                str(worker_bootstrap_size),
                *bwrap_command,
            ])

            launch_env = {
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "LC_ALL": "C",
                "LANG": "C.UTF-8",
            }
            inherited_fds = (
                seccomp_fd,
                status_w,
                bwrap_fd,
                worker_seccomp_fd,
                worker_bootstrap_fd,
                helper_fd,
            )
            if self.tcb_client is not None:
                assert tcb_run is not None
                assert interpreter_fd is not None
                assert native_launcher_fd is not None
                process = launch_with_native_clone3(
                    launcher_path=str(launcher_path),
                    launcher_fd=native_launcher_fd,
                    cgroup_fd=tcb_run.leaf_fd,
                    executable_fd=interpreter_fd,
                    argv=helper_command,
                    uid=os.getuid(),
                    gid=os.getgid(),
                    keep_fds=inherited_fds,
                    env=launch_env,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
            else:
                process = subprocess.Popen(
                    helper_command,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    pass_fds=inherited_fds,
                    close_fds=True,
                    start_new_session=True,
                    env=launch_env,
                )
            # clone3 pins the trusted helper; the actual application worker
            # is separately pinned from Bubblewrap's status and live PID tree.
            # Neither path reaps a process before evidence is sealed.
            process_pidfd = getattr(process, "pidfd", None)
            if process_pidfd is None:
                if not hasattr(os, "pidfd_open"):
                    raise SandboxUnavailable("pidfd support is required for non-reaping lifecycle observation")
                process_pidfd = os.pidfd_open(process.pid, 0)
            os.close(status_w)
            status_w = None

            assert (
                process.stdin is not None
                and process.stdout is not None
                and process.stderr is not None
                and status_r is not None
            )
            selector = selectors.DefaultSelector()
            for stream_name, stream in (
                ("stdout", process.stdout),
                ("stderr", process.stderr),
            ):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, stream_name)
            selector.register(status_r, selectors.EVENT_READ, "status")
            child_pid: int | None = None
            evidence_attempted = False
            worker_gate_ready = False
            worker_ready_buffer = bytearray()
            payload_released = False
            open_streams = {"stdout", "stderr", "status"}
            evidence_deadline = time.monotonic() + min(
                3.0, self.limits.wall_time_seconds
            )

            while open_streams or not self._pidfd_is_readable(process_pidfd):
                if not evidence_attempted and time.monotonic() >= evidence_deadline:
                    evidence_policy_violation = (
                        "trusted worker identity observation missed its admission deadline"
                    )
                    break
                if time.monotonic() - started > self.limits.wall_time_seconds:
                    timed_out = True
                    break
                for key, _ in selector.select(timeout=0.05):
                    source = key.data
                    try:
                        fd = (
                            key.fd
                            if source == "status"
                            else key.fileobj.fileno()
                        )
                        block = os.read(fd, 65536)
                    except BlockingIOError:
                        continue
                    if not block:
                        selector.unregister(
                            key.fileobj if source != "status" else status_r
                        )
                        open_streams.discard(source)
                        continue
                    if source == "stdout":
                        if not worker_gate_ready:
                            worker_ready_buffer.extend(block)
                            current = bytes(worker_ready_buffer)
                            if current == _WORKER_READY_MARKER:
                                worker_gate_ready = True
                                worker_ready_buffer.clear()
                            elif not _WORKER_READY_MARKER.startswith(current):
                                evidence_policy_violation = (
                                    "worker emitted stdout before the fixed admission-ready marker"
                                )
                                break
                        else:
                            stdout.extend(block)
                            if len(stdout) > self.limits.output_max_bytes_per_stream:
                                output_limit_exceeded = True
                                break
                    elif source == "stderr":
                        stderr.extend(block)
                        if len(stderr) > self.limits.output_max_bytes_per_stream:
                            output_limit_exceeded = True
                            break
                    else:
                        status_buffer.extend(block)
                        child_pid, _ = self._parse_cgroup_status_lines(
                            bytes(status_buffer)
                        )
                if (
                    child_pid is not None
                    and worker_gate_ready
                    and not evidence_attempted
                    and evidence_policy_violation is None
                ):
                    evidence_attempted = True
                    try:
                        assert cgroup_leaf is not None
                        worker_pidfd, worker_identity = self._open_worker_identity(
                            child_pid, cgroup_leaf
                        )
                        collected_evidence = self._collect_worker_os_evidence(
                            worker_pidfd,
                            worker_identity,
                            cgroup_leaf,
                            run_id,
                        )
                        collected_evidence["seccomp_bpf_sha256"] = seccomp_hash
                        collected_evidence["seccomp_denied_syscalls"] = list(installed_rules)
                        collected_evidence["worker_seccomp_bpf_sha256"] = worker_seccomp_hash
                        collected_evidence["worker_seccomp_denied_syscalls"] = list(
                            worker_seccomp_rules
                        )
                        collected_evidence["policy_manifest"] = policy_manifest
                        collected_evidence["policy_digest"] = policy_digest
                        os_evidence_id = self.store.put(
                            "sandbox-os-evidence",
                            canonicalize_to_bytes(collected_evidence),
                        )
                        payload_released = self._release_payload_after_admission(
                            process,
                            worker_pidfd,
                            collected_evidence,
                            payload_frame,
                            worker_gate_ready=worker_gate_ready,
                        )
                    except Exception as exc:
                        collected_evidence = {
                            "collection_status": "COLLECTION_FAILED",
                            "reason": f"{type(exc).__name__}: {exc}",
                            "trust_status": "UNAUTHENTICATED",
                        }
                        evidence_policy_violation = (
                            "worker admission denied; payload bytes were not released: "
                            f"{type(exc).__name__}: {exc}"
                        )
                if timed_out or output_limit_exceeded or evidence_policy_violation:
                    break
                if self._pidfd_is_readable(process_pidfd) and not selector.get_map():
                    break

            selector.close()
            selector = None
            if not evidence_attempted and evidence_policy_violation is None:
                evidence_policy_violation = (
                    "worker readiness and Bubblewrap status identity were not both observed"
                )
            if evidence_attempted and not payload_released and evidence_policy_violation is None:
                evidence_policy_violation = "payload channel was not released after admission"

            # One finalizer owns resource sampling, cgroup.kill, populated=0
            # verification, conditional cgroup removal, descriptor closure and workspace handling.
            cleanup_evidence = self._cleanup_run(
                cgroup_leaf,
                process,
                status_r,
                status_w,
                seccomp_fd,
                workspace,
                bwrap_fd,
                worker_seccomp_fd,
                helper_fd,
                worker_bootstrap_fd,
                tcb_run=tcb_run,
                interpreter_fd=interpreter_fd,
                native_launcher_fd=native_launcher_fd,
                process_pidfd=process_pidfd,
                worker_pidfd=worker_pidfd,
            )
            cleanup_done = True
            exit_code = cleanup_evidence["process_exit_code"]

            if not cleanup_evidence["termination_verified"]:
                execution_status = "CONTAINMENT_FAILED"
            elif not cleanup_evidence["cgroup_removed"]:
                execution_status = "CLEANUP_FAILED"
            elif timed_out:
                execution_status = "TIMED_OUT"
            elif output_limit_exceeded:
                execution_status = "OUTPUT_LIMIT_EXCEEDED"
            elif evidence_policy_violation is not None:
                execution_status = "ISOLATION_EVIDENCE_FAILED"
            else:
                execution_status = "EXITED"

            captured_stdout = bytes(
                stdout[: self.limits.output_max_bytes_per_stream]
            )
            captured_stderr = bytes(
                stderr[: self.limits.output_max_bytes_per_stream]
            )
            report_bytes = SupervisorReportCodec.build_supervisor_report(
                run_id=run_id,
                timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                worker_raw_payload={
                    "source_artifact_id": source_artifact_id,
                    "input_artifact_id": input_artifact_id,
                },
                process_exit_code=exit_code,
                stdout_bytes=captured_stdout,
                stderr_bytes=captured_stderr,
                resource_metrics=cleanup_evidence["resource_usage"],
                termination_verified=cleanup_evidence["termination_verified"],
                cgroup_removed=cleanup_evidence["cgroup_removed"],
                cleanup_error=cleanup_evidence["cleanup_error"],
                orphan_cgroup_path=cleanup_evidence["orphan_cgroup_path"],
                execution_status=execution_status,
                resource_usage_error=cleanup_evidence["resource_usage_error"],
                workspace_cleanup_error=cleanup_evidence["workspace_cleanup_error"],
            )
            report_id = self.store.put("supervisor-report", report_bytes)
            verification = verify_supervisor_report(
                report_bytes, captured_stdout, captured_stderr
            )
            verification_id = self.store.put(
                "verification-result", canonicalize_to_bytes(verification)
            )

            tcb_attestation_artifact_id = None
            if cleanup_evidence.get("tcb_attestation") is not None:
                tcb_attestation_artifact_id = self.store.put(
                    "tcb-attestation-evidence",
                    canonicalize_to_bytes(cleanup_evidence["tcb_attestation"]),
                )
            isolation_status = _derive_isolation_status(
                tcb_active=tcb_run is not None,
                tcb_verdict_status=cleanup_evidence.get("tcb_verdict_status"),
                tcb_verdict_code=cleanup_evidence.get("tcb_verdict_code"),
                evidence=collected_evidence,
            )
            return SandboxRunResult(
                run_id=run_id,
                execution_status=execution_status,
                exit_code=exit_code,
                timed_out=timed_out,
                output_limit_exceeded=output_limit_exceeded,
                stdout=captured_stdout,
                stderr=captured_stderr,
                report_artifact_id=report_id,
                verification_artifact_id=verification_id,
                os_evidence_artifact_id=os_evidence_id,
                isolation_status=isolation_status,
                correctness_status="NOT_EVALUATED",
                termination_verified=cleanup_evidence["termination_verified"],
                cgroup_removed=cleanup_evidence["cgroup_removed"],
                cleanup_error=cleanup_evidence["cleanup_error"],
                orphan_cgroup_path=cleanup_evidence["orphan_cgroup_path"],
                tcb_attestation_artifact_id=tcb_attestation_artifact_id,
            )
        finally:
            if payload_fd is not None:
                try:
                    os.close(payload_fd)
                except OSError:
                    pass
            if selector is not None:
                try:
                    selector.close()
                except Exception:
                    pass
            if not cleanup_done:
                # Covers setup/collection/report exceptions. The finalizer is
                # intentionally non-throwing and never removes an unverified cgroup.
                self._cleanup_run(
                    cgroup_leaf,
                    process,
                    status_r,
                    status_w,
                    seccomp_fd,
                    workspace,
                    bwrap_fd,
                    worker_seccomp_fd,
                    helper_fd,
                    worker_bootstrap_fd,
                    tcb_run=tcb_run,
                    interpreter_fd=interpreter_fd,
                    native_launcher_fd=native_launcher_fd,
                    process_pidfd=process_pidfd,
                    worker_pidfd=worker_pidfd,
                )
