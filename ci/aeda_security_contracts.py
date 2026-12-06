"""Fail-closed AEDA detector contracts and reference I8/I10 control-plane logic.

This module is a testable reference model. It is NOT wired to the production
sandbox, systemd account provisioning, an independent /proc observer, or a
hardware/remote signer. A production integration must supply those boundaries.
"""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import posixpath
import re
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence


@dataclass(frozen=True)
class Verdict:
    status: str
    code: str
    detail: str


def _pass(detail: str) -> Verdict:
    return Verdict("PASS", "OK", detail)


def _block(code: str, detail: str) -> Verdict:
    return Verdict("BLOCK", code, detail)


def _incomplete(code: str, detail: str) -> Verdict:
    return Verdict("INCOMPLETE", code, detail)


_AA_LABEL = re.compile(r"^(?P<profile>.+?) \((?P<mode>enforce|complain|kill)\)$")


def judge_apparmor_label(
    observed_label: str | None,
    expected_profile: str,
    *,
    require_enforce: bool = True,
) -> Verdict:
    """Compare the effective AppArmor label exactly; substring matches are forbidden."""
    if not isinstance(observed_label, str) or not observed_label.strip():
        return _incomplete("ERR_AA_LABEL_UNAVAILABLE", "effective AppArmor label is absent")
    label = observed_label.strip()
    match = _AA_LABEL.fullmatch(label)
    if match is None:
        return _block(
            "ERR_AA_PROFILE_MISMATCH",
            f"effective AppArmor label {label!r} is not the required profile",
        )
    profile = match.group("profile")
    mode = match.group("mode")
    if profile != expected_profile or (require_enforce and mode != "enforce"):
        return _block(
            "ERR_AA_PROFILE_MISMATCH",
            f"expected {expected_profile!r} (enforce), observed {label!r}",
        )
    return _pass(f"exact AppArmor profile {expected_profile!r} is enforcing")


_CGROUP_MOUNT_OPTIONS = {
    "--bind",
    "--ro-bind",
    "--dev-bind",
    "--bind-try",
    "--ro-bind-try",
    "--dev-bind-try",
}


def _is_cgroup_source(path: str) -> bool:
    normalized = posixpath.normpath(path)
    return normalized == "/sys/fs/cgroup" or normalized.startswith("/sys/fs/cgroup/")


def judge_bwrap_argv(argv: Sequence[str] | None) -> Verdict:
    """Reject Bubblewrap argv that exposes the host cgroup mount to the worker."""
    if not isinstance(argv, (list, tuple)) or not argv:
        return _incomplete("ERR_BWRAP_ARGV_UNAVAILABLE", "Bubblewrap argv is absent")
    index = 0
    while index < len(argv):
        option = argv[index]
        if option in _CGROUP_MOUNT_OPTIONS:
            if index + 2 >= len(argv):
                return _incomplete(
                    "ERR_BWRAP_ARGV_MALFORMED",
                    f"mount option {option!r} has no source/destination pair",
                )
            source = argv[index + 1]
            if isinstance(source, str) and _is_cgroup_source(source):
                return _block(
                    "ERR_CGROUP_MOUNT_LEAK",
                    f"forbidden {option} of cgroupfs source {source!r}",
                )
            index += 3
            continue
        index += 1
    return _pass("no forbidden cgroupfs bind appears in Bubblewrap argv")


def judge_cgroup_mountinfo(mountinfo: str | None) -> Verdict:
    """Reject every cgroup/cgroup2 mount visible in the worker mount namespace."""
    if not isinstance(mountinfo, str) or not mountinfo.strip():
        return _incomplete("ERR_MOUNTINFO_UNAVAILABLE", "worker mountinfo is absent")
    for line_number, line in enumerate(mountinfo.splitlines(), start=1):
        if " - " not in line:
            return _incomplete(
                "ERR_MOUNTINFO_MALFORMED",
                f"mountinfo line {line_number} has no filesystem separator",
            )
        _left, right = line.split(" - ", 1)
        right_fields = right.split()
        if not right_fields:
            return _incomplete(
                "ERR_MOUNTINFO_MALFORMED",
                f"mountinfo line {line_number} has no filesystem type",
            )
        if right_fields[0] in {"cgroup", "cgroup2"}:
            return _block(
                "ERR_CGROUP_MOUNT_LEAK",
                f"worker mount namespace exposes filesystem {right_fields[0]!r}",
            )
    return _pass("worker mount namespace contains no cgroup/cgroup2 mount")


def judge_cgroup_visibility(
    argv: Sequence[str] | None,
    mountinfo: str | None,
) -> Verdict:
    argv_verdict = judge_bwrap_argv(argv)
    if argv_verdict.status != "PASS":
        return argv_verdict
    return judge_cgroup_mountinfo(mountinfo)


def _in_subtree(candidate: str, root: str) -> bool:
    if not isinstance(candidate, str) or not isinstance(root, str):
        return False
    candidate_norm = posixpath.normpath(candidate)
    root_norm = posixpath.normpath(root)
    if not candidate_norm.startswith("/") or not root_norm.startswith("/"):
        return False
    return candidate_norm == root_norm or candidate_norm.startswith(root_norm.rstrip("/") + "/")


def judge_descendant_containment(
    launcher_pid: int,
    run_cgroup: str,
    processes: Sequence[Mapping[str, Any]] | None,
    *,
    run_uid: int,
    uid_isolation_verified: bool,
    enumeration_complete: bool,
    snapshot_consistent: bool,
    leaf_populated: bool | None,
) -> Verdict:
    """Check exclusive run-UID containment in a complete global process snapshot.

    PPID is deliberately ignored: kernel reparenting must not erase a process
    from the run's identity set. The collector must enumerate the host process
    table, read all four host-visible UIDs from /proc/PID/status, bind each
    record to one stable process identity (pidfd plus starttime revalidation),
    and report any unreadable/raced process as an incomplete snapshot. This
    check requires the collector to establish an exclusive static host UID
    slot and a user-namespace map that prevents the worker from changing to an
    untracked host UID. A caller-supplied or missing assertion is insufficient;
    the collector must independently inspect the UID/GID maps and relevant
    capabilities before setting uid_isolation_verified=True.

    This is a pure reference predicate. The booleans and records are only as
    trustworthy as the separately privileged collector that supplies them.
    """
    if (
        uid_isolation_verified is not True
        or enumeration_complete is not True
        or snapshot_consistent is not True
        or processes is None
        or type(leaf_populated) is not bool
    ):
        return _incomplete(
            "ERR_PROCESS_SNAPSHOT_INCOMPLETE",
            "UID isolation or global process enumeration is missing, incomplete, or inconsistent",
        )
    if type(launcher_pid) is not int or launcher_pid <= 0:
        return _incomplete("ERR_LAUNCHER_ID_INVALID", "launcher PID is invalid")
    if type(run_uid) is not int or run_uid <= 0:
        return _incomplete("ERR_RUN_UID_INVALID", "exclusive run UID is invalid")
    if not isinstance(run_cgroup, str) or not run_cgroup.startswith("/"):
        return _incomplete("ERR_RUN_CGROUP_INVALID", "run cgroup path is invalid")
    root = posixpath.normpath(run_cgroup)
    if root == "/":
        return _incomplete("ERR_RUN_CGROUP_INVALID", "run cgroup root must not be /")
    if not isinstance(processes, (list, tuple)):
        return _incomplete("ERR_PROCESS_SNAPSHOT_INVALID", "global process snapshot is not a sequence")

    by_pid: dict[int, Mapping[str, Any]] = {}
    run_uid_processes: list[Mapping[str, Any]] = []
    for record in processes:
        if not isinstance(record, Mapping):
            return _incomplete("ERR_PROCESS_IDENTITY_INCOMPLETE", "process record is not a mapping")
        try:
            pid = record["pid"]
            starttime = record["starttime"]
            cgroup = record["cgroup"]
            uids = record["uids"]
            identity_stable = record["identity_stable"]
        except (KeyError, TypeError):
            return _incomplete(
                "ERR_PROCESS_IDENTITY_INCOMPLETE",
                "global process record lacks pid/starttime/cgroup/uids/identity_stable",
            )
        if (
            type(pid) is not int
            or pid <= 0
            or type(starttime) is not int
            or starttime < 0
            or not isinstance(cgroup, str)
            or not cgroup.startswith("/")
            or not isinstance(uids, (list, tuple))
            or len(uids) != 4
            or any(type(uid) is not int or uid < 0 for uid in uids)
        ):
            return _incomplete(
                "ERR_PROCESS_IDENTITY_INCOMPLETE",
                f"process record {pid!r} has invalid identity, UID tuple, or cgroup",
            )
        if identity_stable is not True:
            return _incomplete(
                "ERR_PROCESS_IDENTITY_UNSTABLE",
                f"PID {pid} was not bound to a stable process identity",
            )
        if pid in by_pid:
            return _incomplete(
                "ERR_PROCESS_SNAPSHOT_DUPLICATE_PID",
                f"PID {pid} appears more than once in the global snapshot",
            )
        normalized_cgroup = posixpath.normpath(cgroup)
        if not normalized_cgroup.startswith("/"):
            return _incomplete("ERR_PROCESS_CGROUP_INVALID", f"PID {pid} has an invalid cgroup path")
        normalized_record = dict(record)
        normalized_record["cgroup"] = normalized_cgroup
        by_pid[pid] = normalized_record
        if run_uid in uids:
            run_uid_processes.append(normalized_record)

    launcher = by_pid.get(launcher_pid)
    if launcher is None:
        return _incomplete(
            "ERR_LAUNCHER_NOT_OBSERVED",
            f"launcher PID {launcher_pid} is absent from the complete global snapshot",
        )
    if run_uid not in launcher["uids"]:
        return _block(
            "ERR_LAUNCHER_IDENTITY_MISMATCH",
            f"launcher PID {launcher_pid} does not carry the exclusive run UID {run_uid}",
        )
    if not _in_subtree(launcher["cgroup"], root):
        return _block(
            "ERR_LAUNCHER_OUTSIDE_RUN_CGROUP",
            f"launcher PID {launcher_pid} is outside {root}",
        )

    escaped = [
        int(record["pid"])
        for record in run_uid_processes
        if not _in_subtree(str(record["cgroup"]), root)
    ]
    if escaped:
        return _block(
            "ERR_PRE_ATTACH_ESCAPE",
            "processes carrying the exclusive run UID outside the run cgroup: "
            + ",".join(str(pid) for pid in sorted(escaped)),
        )

    if leaf_populated is False and run_uid_processes:
        return _block(
            "ERR_CGROUP_POPULATION_CONTRADICTION",
            "cgroup.events reports populated=0 while global scan observes run-UID processes in the run subtree",
        )
    return _pass(
        f"all {len(run_uid_processes)} globally observed processes carrying run UID {run_uid} remain in {root}"
    )


class LeaseError(RuntimeError):
    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code = code
        self.detail = detail


class IdentityLeaseManager:
    """Durable static-UID lease reference model; not yet systemd-integrated.

    ORPHANED slots are sticky and cannot be released through ordinary clean
    release. Reconciliation requires a separately designed, auditable
    control-plane operation.
    """

    SCHEMA = "frontier-identity-lease-v2"
    VALID_STATES = {"CLEAN", "LEASED", "DIRTY", "ORPHANED"}

    def __init__(
        self,
        registry_path: str | Path,
        slot_uids: Sequence[int],
        *,
        receipt_verifier: Callable[[Mapping[str, Any]], bool] | None = None,
    ):
        self.path = Path(registry_path)
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        if not slot_uids or any(type(uid) is not int or uid <= 0 for uid in slot_uids):
            raise ValueError("slot_uids must contain positive integers")
        if len(set(slot_uids)) != len(slot_uids):
            raise ValueError("slot_uids must be unique")
        self.slot_uids = tuple(slot_uids)
        self._receipt_verifier = receipt_verifier
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.path.parent.is_symlink():
            raise LeaseError("ERR_UID_LEASE_STORAGE_UNTRUSTED", "registry parent is a symlink")
        self._ensure_registry()

    @contextmanager
    def _locked(self) -> Iterator[None]:
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self.lock_path, flags, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def _initial_state(self) -> dict[str, Any]:
        return {
            "schema": self.SCHEMA,
            "generation": 0,
            "slots": {
                f"slot-{index + 1}": {
                    "uid": uid,
                    "status": "CLEAN",
                    "run_id": None,
                    "lease_id": None,
                    "receipt_sha256": None,
                }
                for index, uid in enumerate(self.slot_uids)
            },
        }

    def _load_unlocked(self) -> dict[str, Any]:
        if not self.path.exists():
            return self._initial_state()
        if self.path.is_symlink():
            raise LeaseError("ERR_UID_LEASE_STORAGE_UNTRUSTED", "registry must not be a symlink")
        try:
            state = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise LeaseError("ERR_UID_LEASE_STATE_INVALID", f"cannot read lease registry: {exc}") from exc
        expected = self._initial_state()["slots"]
        if (
            type(state) is not dict
            or state.get("schema") != self.SCHEMA
            or type(state.get("generation")) is not int
            or type(state.get("slots")) is not dict
            or set(state["slots"]) != set(expected)
        ):
            raise LeaseError("ERR_UID_LEASE_STATE_INVALID", "lease registry schema/slot map is invalid")
        for slot_id, expected_slot in expected.items():
            slot = state["slots"][slot_id]
            if (
                type(slot) is not dict
                or slot.get("uid") != expected_slot["uid"]
                or slot.get("status") not in self.VALID_STATES
                or not (slot.get("run_id") is None or isinstance(slot.get("run_id"), str))
                or not (slot.get("lease_id") is None or isinstance(slot.get("lease_id"), str))
            ):
                raise LeaseError("ERR_UID_LEASE_STATE_INVALID", f"invalid lease slot {slot_id}")
            if slot["status"] == "CLEAN" and (slot["run_id"] is not None or slot["lease_id"] is not None):
                raise LeaseError("ERR_UID_LEASE_STATE_INVALID", f"CLEAN slot {slot_id} retains run/lease identity")
            if slot["status"] != "CLEAN" and (not slot["run_id"] or not slot["lease_id"]):
                raise LeaseError("ERR_UID_LEASE_STATE_INVALID", f"non-CLEAN slot {slot_id} lacks run/lease identity")
        return state

    def _save_unlocked(self, state: dict[str, Any]) -> None:
        state["generation"] += 1
        payload = json.dumps(state, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
        temp = self.path.with_name(f".{self.path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(temp, flags, 0o600)
        try:
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short write while persisting identity lease registry")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temp, self.path)
        directory_fd = os.open(self.path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

    def _ensure_registry(self) -> None:
        with self._locked():
            state = self._load_unlocked()
            if not self.path.exists():
                self._save_unlocked(state)

    def allocate(self, run_id: str, *, preferred_uid: int | None = None) -> dict[str, Any]:
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a non-empty string")
        with self._locked():
            state = self._load_unlocked()
            slots = state["slots"]
            selected_id: str | None = None
            if preferred_uid is not None:
                for slot_id, slot in slots.items():
                    if slot["uid"] == preferred_uid:
                        selected_id = slot_id
                        break
                if selected_id is None:
                    raise LeaseError("ERR_UID_LEASE_UNKNOWN_IDENTITY", f"UID {preferred_uid} is not in the lease pool")
                selected = slots[selected_id]
                if selected["status"] != "CLEAN":
                    raise LeaseError(
                        "ERR_UID_LEASE_NOT_CLEAN",
                        f"UID {preferred_uid} is {selected['status']} for run {selected['run_id']}",
                    )
            else:
                for slot_id, slot in slots.items():
                    if slot["status"] == "CLEAN":
                        selected_id = slot_id
                        break
                if selected_id is None:
                    raise LeaseError("ERR_UID_LEASE_EXHAUSTED", "no CLEAN identity slot is available")
                selected = slots[selected_id]
            selected["status"] = "LEASED"
            selected["run_id"] = run_id
            selected["lease_id"] = uuid.uuid4().hex
            selected["receipt_sha256"] = None
            self._save_unlocked(state)
            return {"slot_id": selected_id, **selected}

    def mark_dirty(self, uid: int, run_id: str) -> None:
        self._transition(uid, run_id, {"LEASED"}, "DIRTY")

    def mark_orphaned(self, uid: int, run_id: str) -> None:
        self._transition(uid, run_id, {"LEASED", "DIRTY"}, "ORPHANED")

    def _transition(self, uid: int, run_id: str, allowed: set[str], target: str) -> None:
        with self._locked():
            state = self._load_unlocked()
            slot = next((item for item in state["slots"].values() if item["uid"] == uid), None)
            if slot is None:
                raise LeaseError("ERR_UID_LEASE_UNKNOWN_IDENTITY", f"UID {uid} is not in the lease pool")
            if slot["run_id"] != run_id or slot["status"] not in allowed:
                raise LeaseError("ERR_UID_LEASE_STATE_CONFLICT", "lease state/run identity transition rejected")
            slot["status"] = target
            self._save_unlocked(state)

    def release_clean(
        self,
        uid: int,
        run_id: str,
        *,
        receipt: Mapping[str, Any],
    ) -> None:
        """Release only a DIRTY lease with a verified, current-lease Judge receipt.

        receipt_verifier must be a trusted verification adapter, ideally using
        a public key pinned independently of Bodyguard and this registry. This
        reference model deliberately does not implement key provisioning or
        process isolation; absent verifier means fail closed.
        """
        if not isinstance(receipt, Mapping):
            raise LeaseError("ERR_UID_LEASE_CLEAN_PROOF_INVALID", "Judge receipt must be a mapping")
        payload = receipt.get("payload")
        signature = receipt.get("signature")
        if not isinstance(payload, Mapping) or not isinstance(signature, str) or not signature:
            raise LeaseError("ERR_UID_LEASE_CLEAN_PROOF_INVALID", "receipt payload/signature is missing")
        if self._receipt_verifier is None:
            raise LeaseError("ERR_UID_LEASE_VERIFIER_UNAVAILABLE", "no trusted Judge receipt verifier is configured")
        required_digest = re.compile(r"^[0-9a-f]{64}$")
        if (
            payload.get("schema") != "frontier-judge-clean-release-v1"
            or payload.get("status") != "PASS"
            or type(payload.get("uid")) is not int
            or payload.get("uid") != uid
            or payload.get("run_id") != run_id
            or not isinstance(payload.get("lease_id"), str)
            or not required_digest.fullmatch(str(payload.get("snapshot_sha256", "")))
            or not required_digest.fullmatch(str(payload.get("evidence_sha256", "")))
        ):
            raise LeaseError("ERR_UID_LEASE_CLEAN_PROOF_INVALID", "receipt is not a complete PASS attestation for this UID/run")

        with self._locked():
            state = self._load_unlocked()
            slot = next((item for item in state["slots"].values() if item["uid"] == uid), None)
            if slot is None:
                raise LeaseError("ERR_UID_LEASE_UNKNOWN_IDENTITY", f"UID {uid} is not in the lease pool")
            if (
                slot["run_id"] != run_id
                or slot["status"] != "DIRTY"
                or slot["lease_id"] != payload["lease_id"]
            ):
                raise LeaseError(
                    "ERR_UID_LEASE_STATE_CONFLICT",
                    "receipt does not match the current DIRTY lease generation",
                )
            try:
                verified = self._receipt_verifier(receipt) is True
            except Exception as exc:
                raise LeaseError(
                    "ERR_UID_LEASE_SIGNATURE_INVALID",
                    f"Judge receipt verifier failed: {type(exc).__name__}",
                ) from exc
            if not verified:
                raise LeaseError("ERR_UID_LEASE_SIGNATURE_INVALID", "Judge receipt signature is invalid")
            slot["status"] = "CLEAN"
            slot["run_id"] = None
            slot["lease_id"] = None
            slot["receipt_sha256"] = hashlib.sha256(_canonical_bytes(dict(receipt))).hexdigest()
            self._save_unlocked(state)



def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _write_new_durable(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.parent.is_symlink():
        raise OSError("evidence parent directory must not be a symlink")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write while sealing evidence")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


class TwoPhaseJudge:
    """Two-phase reference Judge with an independently injected observer.

    The caller cannot submit a snapshot, pre-verdict, post-unit state, or
    survivor list to the Judge methods. The observer is the trust boundary:
    production must implement it in a separately privileged process using
    kernel/systemd observations and authenticated transport. This model
    recomputes I2 and consumes explicit collector observations for I1/I3-I10;
    it does not prove that a production observer is independent or truthful.
    """

    SCHEMA = "frontier-two-phase-judge-v2"
    REQUIRED_EXTERNAL_INVARIANTS = ("I1", "I3", "I4", "I5", "I6", "I7", "I8", "I9", "I10")

    def __init__(self, mac_key: bytes, observer: Any):
        if not isinstance(mac_key, bytes) or len(mac_key) < 32:
            raise ValueError("mac_key must contain at least 32 bytes")
        if not callable(getattr(observer, "collect_pre_cleanup", None)) or not callable(
            getattr(observer, "collect_post_cleanup", None)
        ):
            raise ValueError("observer must implement collect_pre_cleanup and collect_post_cleanup")
        self._mac_key = mac_key
        self._observer = observer

    def _evaluate_pre_cleanup(self, run_id: str, snapshot: Mapping[str, Any]) -> Verdict:
        if not isinstance(snapshot, Mapping) or snapshot.get("run_id") != run_id:
            return _incomplete("ERR_PRE_SNAPSHOT_UNBOUND", "observer snapshot is missing or belongs to another run")
        if not isinstance(snapshot.get("unit_invocation_id"), str) or not snapshot.get("unit_invocation_id"):
            return _incomplete("ERR_UNIT_INVOCATION_MISSING", "pre-cleanup systemd InvocationID is absent")

        external = snapshot.get("invariant_observations")
        if not isinstance(external, Mapping):
            return _incomplete("ERR_INVARIANT_EVIDENCE_MISSING", "collector invariant observations are absent")
        observed: dict[str, str] = {}
        for invariant in self.REQUIRED_EXTERNAL_INVARIANTS:
            status = external.get(invariant)
            if not isinstance(status, str) or status not in {"PASS", "BLOCK", "INCOMPLETE"}:
                return _incomplete(
                    "ERR_INVARIANT_EVIDENCE_MISSING",
                    f"collector did not provide a valid {invariant} observation",
                )
            observed[invariant] = status

        # I2 is never accepted from the collector's verdict map. Recompute it
        # from the complete UID/cgroup process table and stable identity claims.
        i2 = judge_descendant_containment(
            snapshot.get("launcher_pid"),
            snapshot.get("run_cgroup"),
            snapshot.get("processes"),
            run_uid=snapshot.get("run_uid"),
            uid_isolation_verified=snapshot.get("uid_isolation_verified") is True,
            enumeration_complete=snapshot.get("enumeration_complete") is True,
            snapshot_consistent=snapshot.get("snapshot_consistent") is True,
            leaf_populated=snapshot.get("leaf_populated"),
        )
        if i2.status != "PASS":
            return i2

        for invariant in self.REQUIRED_EXTERNAL_INVARIANTS:
            if observed[invariant] == "BLOCK":
                return _block(
                    f"ERR_{invariant}_BLOCKED",
                    f"trusted observer reports {invariant}=BLOCK",
                )
        incomplete = [name for name, status in observed.items() if status == "INCOMPLETE"]
        if incomplete:
            return _incomplete(
                "ERR_INVARIANT_EVIDENCE_INCOMPLETE",
                "observer could not establish: " + ",".join(incomplete),
            )
        return _pass("I2 recomputed PASS and observer supplied PASS observations for I1/I3-I10")

    def seal_pre_cleanup(
        self,
        run_id: str,
        evidence_path: str | Path,
    ) -> dict[str, Any]:
        """Collect and evaluate pre-cleanup evidence; never accepts a caller verdict."""
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a non-empty string")
        observation = self._observer.collect_pre_cleanup(run_id)
        if not isinstance(observation, Mapping):
            raise RuntimeError("INCOMPLETE: pre-cleanup observer returned no observation")
        snapshot = observation.get("snapshot")
        evidence = observation.get("evidence")
        if not isinstance(snapshot, Mapping) or not isinstance(evidence, bytes) or not evidence:
            raise RuntimeError("INCOMPLETE: pre-cleanup observer omitted snapshot or non-empty raw evidence")
        snapshot_value = dict(snapshot)
        if snapshot_value.get("run_id") != run_id:
            raise RuntimeError("INCOMPLETE: pre-cleanup observer returned a snapshot for another run")

        pre_verdict = self._evaluate_pre_cleanup(run_id, snapshot_value)
        path = Path(evidence_path)
        snapshot_bytes = _canonical_bytes(snapshot_value)
        evidence_digest = hashlib.sha256(evidence).hexdigest()
        receipt_core = {
            "schema": self.SCHEMA,
            "run_id": run_id,
            "pre_verdict": {
                "status": pre_verdict.status,
                "code": pre_verdict.code,
                "detail": pre_verdict.detail,
            },
            "pre_snapshot": snapshot_value,
            "pre_snapshot_sha256": hashlib.sha256(snapshot_bytes).hexdigest(),
            "evidence_sha256": evidence_digest,
        }
        mac = hmac.new(self._mac_key, _canonical_bytes(receipt_core), hashlib.sha256).hexdigest()
        receipt = {**receipt_core, "mac_sha256": mac}
        receipt_path = path.with_name(path.name + ".receipt.json")
        _write_new_durable(path, evidence)
        _write_new_durable(receipt_path, _canonical_bytes(receipt) + b"\n")
        return {
            "receipt": receipt,
            "receipt_path": str(receipt_path),
            "evidence_path": str(path),
            "pre_verdict": pre_verdict,
            "cleanup_authorized": pre_verdict.status == "PASS",
        }

    def verify_post_cleanup(self, sealed: Mapping[str, Any]) -> Verdict:
        """Verify the Judge's pre-receipt, then independently collect post state."""
        try:
            receipt = sealed["receipt"]
            evidence_path = Path(str(sealed["evidence_path"]))
            receipt_path = Path(str(sealed["receipt_path"]))
            if not isinstance(receipt, Mapping):
                return _incomplete("ERR_JUDGE_RECEIPT_MISSING", "sealed receipt is missing")
            stored_receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            if stored_receipt != dict(receipt):
                return _block("ERR_JUDGE_RECEIPT_MISMATCH", "stored receipt differs from in-memory receipt")
            receipt_core = {key: value for key, value in stored_receipt.items() if key != "mac_sha256"}
            expected_mac = hmac.new(self._mac_key, _canonical_bytes(receipt_core), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(str(stored_receipt.get("mac_sha256", "")), expected_mac):
                return _block("ERR_JUDGE_RECEIPT_AUTH_FAILED", "pre-cleanup receipt MAC is invalid")
            snapshot = receipt_core.get("pre_snapshot")
            if not isinstance(snapshot, dict):
                return _block("ERR_JUDGE_SNAPSHOT_INVALID", "pre-cleanup snapshot is not an object")
            actual_snapshot_digest = hashlib.sha256(_canonical_bytes(snapshot)).hexdigest()
            if actual_snapshot_digest != receipt_core.get("pre_snapshot_sha256"):
                return _block("ERR_JUDGE_SNAPSHOT_HASH_MISMATCH", "pre-cleanup snapshot digest mismatch")
            evidence_digest = hashlib.sha256(evidence_path.read_bytes()).hexdigest()
            if evidence_digest != receipt_core.get("evidence_sha256"):
                return _block("ERR_EVIDENCE_SEAL_MISMATCH", "sealed evidence digest mismatch")
        except (KeyError, OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
            return _incomplete("ERR_JUDGE_EVIDENCE_UNAVAILABLE", f"cannot verify sealed evidence: {exc}")

        pre = receipt_core.get("pre_verdict") or {}
        if pre.get("status") == "BLOCK":
            return _block(
                str(pre.get("code") or "ERR_PRE_CLEANUP_COMPROMISED"),
                "pre-cleanup compromise remains BLOCK regardless of later cleanup",
            )
        if pre.get("status") != "PASS":
            return _incomplete(
                "ERR_PRE_CLEANUP_NOT_PROVEN",
                "pre-cleanup verdict was not PASS; post-cleanup cannot upgrade it",
            )

        try:
            post_observation = self._observer.collect_post_cleanup(str(receipt_core["run_id"]))
        except Exception as exc:
            return _incomplete("ERR_POST_OBSERVATION_UNAVAILABLE", f"post-cleanup observer failed: {type(exc).__name__}")
        if not isinstance(post_observation, Mapping):
            return _incomplete("ERR_POST_OBSERVATION_UNAVAILABLE", "post-cleanup observation is absent")
        post = post_observation.get("snapshot")
        post_evidence = post_observation.get("evidence")
        if not isinstance(post, Mapping) or not isinstance(post_evidence, bytes) or not post_evidence:
            return _incomplete("ERR_POST_OBSERVATION_INCOMPLETE", "post-cleanup snapshot or non-empty raw evidence is missing")
        post_value = dict(post)
        run_id = str(receipt_core["run_id"])
        if post_value.get("run_id") != run_id:
            return _block("ERR_POST_RUN_ID_MISMATCH", "post-cleanup observation belongs to another run")
        if post_value.get("unit_invocation_id") != snapshot.get("unit_invocation_id"):
            return _block("ERR_UNIT_INVOCATION_CHANGED", "systemd InvocationID changed between phases")
        unit_state = post_value.get("unit_state")
        if unit_state != "inactive":
            if unit_state in {"active", "activating", "deactivating", "reloading"}:
                return _block("ERR_UNIT_NOT_INACTIVE", f"post-cleanup systemd state is {unit_state!r}")
            return _incomplete("ERR_UNIT_STATE_UNVERIFIED", f"post-cleanup systemd state is {unit_state!r}")
        if post_value.get("process_scan_complete") is not True:
            return _incomplete("ERR_POST_CLEANUP_PROCESS_SCAN_INCOMPLETE", "post-cleanup global process scan is not complete")
        survivors = post_value.get("surviving_processes")
        if not isinstance(survivors, (list, tuple)):
            return _incomplete("ERR_POST_CLEANUP_PROCESS_SCAN_INVALID", "post-cleanup survivor scan is unavailable")
        if survivors:
            return _block(
                "ERR_POST_CLEANUP_SURVIVOR",
                f"{len(survivors)} run-associated process(es) remain after cleanup",
            )

        post_core = {
            "schema": self.SCHEMA,
            "run_id": run_id,
            "pre_receipt_mac": receipt_core.get("mac_sha256"),
            "post_snapshot_sha256": hashlib.sha256(_canonical_bytes(post_value)).hexdigest(),
            "post_evidence_sha256": hashlib.sha256(post_evidence).hexdigest(),
        }
        post_mac = hmac.new(self._mac_key, _canonical_bytes(post_core), hashlib.sha256).hexdigest()
        post_receipt_path = receipt_path.with_name(receipt_path.name + ".post.json")
        try:
            _write_new_durable(post_receipt_path.with_suffix(".evidence"), post_evidence)
            _write_new_durable(post_receipt_path, _canonical_bytes({**post_core, "mac_sha256": post_mac}) + b"\n")
        except OSError as exc:
            return _incomplete("ERR_POST_EVIDENCE_SEAL_FAILED", f"cannot persist post-cleanup evidence: {exc}")
        return _pass("pre-cleanup verdict and independently collected post-cleanup state are verified")
