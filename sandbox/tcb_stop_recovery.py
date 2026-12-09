"""Adversarially conservative StopUnit execution and recovery coordinator."""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Callable, Mapping

from sandbox.tcb_state_wal import JournalIntegrityError, StopRecoveryJournal

_JOB_PATH_RE = re.compile(r"/org/freedesktop/systemd1/job/([1-9][0-9]*)\Z", re.ASCII)
_SERVICE_IFACE = "org.freedesktop.systemd1.Service"

_INVOCATION_ID_RE = re.compile(r"[0-9a-f]{32}", re.ASCII)


def _normalize_invocation_id(value: object) -> str | None:
    """Normalize D-Bus Unit.InvocationID (ay) to canonical hex for WAL comparison."""
    if type(value) is str:
        if value == "":
            return ""
        if _INVOCATION_ID_RE.fullmatch(value) and value != "0" * 32:
            return value
        return None
    if type(value) is bytes:
        if value == b"":
            return ""
        if len(value) == 16 and value != bytes(16):
            return value.hex()
        return None
    if type(value) in (list, tuple):
        if len(value) == 0:
            return ""
        if len(value) == 16 and all(
            type(item) is int and 0 <= item <= 255 for item in value
        ) and any(item != 0 for item in value):
            return bytes(value).hex()
    return None


class StopRecoveryBlocked(RuntimeError):
    """Stop outcome or cleanup cannot be proven for the enrolled invocation.

    unit_pin is deliberately exposed to the controller on blocked exits.
    The controller owns the long-lived handle and must retain the D-Bus Unit
    reference across an ambiguous Stop/recovery boundary until it can either
    complete verification or explicitly quarantine and close the handle.
    """

    def __init__(self, message: str, *, unit_pin: object | None = None) -> None:
        super().__init__(message)
        self.unit_pin = unit_pin


@dataclass(frozen=True)
class StopRecoveryResult:
    mode: str
    job_result: str
    post_properties: Mapping[str, object]
    cgroup_snapshot: Mapping[str, object]
    wal_sequence: int
    wal_digest: str
    pre_stop_n_restarts: int
    unit_pin: object | None


class StopRecoveryCoordinator:
    """Execute or resume one exact StopUnit under a durable anchored WAL.

    cgroup_reader must read already-pinned cgroup-v2 proof FDs and return:
      state = empty | dead | populated | unknown
      populated = 0 | 1 | None
      procs_empty = bool | None
      pids_current = int | None
      root_dev/root_ino and parent_dev/parent_ino = pinned identities

    path_reader returns same, absent, other, or unknown, relative to a pinned
    delegated-parent FD. Callers must not infer absence from permission errors.
    """

    _PROPERTY_NAMES = (
        "InvocationID", "ControlGroup", "ActiveState", "SubState",
        "Restart", "NRestarts", "Result",
    )

    def __init__(
        self,
        *,
        identity: object,
        journal: StopRecoveryJournal,
        unit_pin_factory: Callable[..., object],
        cgroup_reader: Callable[[], Mapping[str, object]],
        path_reader: Callable[[], str],
        unit_is_loaded: Callable[[str], bool],
        pre_stop_provenance: Mapping[str, object],
        timeout_seconds: float,
        cgroup_terminator: Callable[[], None] | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if type(timeout_seconds) not in (int, float) or timeout_seconds <= 0:
            raise ValueError("Stop recovery timeout must be positive and finite")
        if not float(timeout_seconds) < float("inf"):
            raise ValueError("Stop recovery timeout must be finite")
        self.identity = identity
        self.journal = journal
        self.unit_pin_factory = unit_pin_factory
        self.cgroup_reader = cgroup_reader
        self.path_reader = path_reader
        self.unit_is_loaded = unit_is_loaded
        if cgroup_terminator is not None and not callable(cgroup_terminator):
            raise ValueError("cgroup_terminator must be callable when provided")
        self.provenance = dict(pre_stop_provenance)
        self.cgroup_terminator = cgroup_terminator
        self.timeout_seconds = float(timeout_seconds)
        self.sleep = sleep
        self.clock = clock

    @staticmethod
    def _restart_count(value: object) -> int | None:
        if type(value) is int and value >= 0:
            return value
        if type(value) is str and value.isdecimal():
            return int(value, 10)
        return None

    def _read_properties(self, pin: object) -> dict[str, object]:
        properties = pin.read_properties(
            self._PROPERTY_NAMES,
            interfaces={
                # InvocationID is a generic Unit property. ControlGroup and
                # service execution properties belong to the Service interface.
                "ControlGroup": _SERVICE_IFACE,
                "Restart": _SERVICE_IFACE,
                "NRestarts": _SERVICE_IFACE,
                "Result": _SERVICE_IFACE,
            },
        )
        if not isinstance(properties, Mapping):
            raise StopRecoveryBlocked("pinned systemd property read returned an invalid mapping")
        normalized = dict(properties)
        normalized["InvocationID"] = _normalize_invocation_id(
            normalized.get("InvocationID")
        )
        return normalized

    def _identity_body(self, n_restarts: int) -> dict[str, object]:
        identity = self.identity
        body = {
            "run_id": identity.run_id,
            "unit_name": identity.unit_name,
            "invocation_id": identity.invocation_id,
            "control_group": identity.control_group,
            "cgroup_dev": identity.cgroup_dev,
            "cgroup_ino": identity.cgroup_ino,
            "parent_path": identity.delegated_parent,
            "parent_dev": identity.parent_dev,
            "parent_ino": identity.parent_ino,
            "policy_digest": identity.policy_digest,
            "payload_digest": identity.payload_digest,
            "enrollment_record_digest": identity.enrollment_record_digest,
            "n_restarts": n_restarts,
        }
        body.update(self.provenance)
        return body

    def _journal_state(self, pre_properties: Mapping[str, object]):
        head, entries = self.journal.verify()
        if not entries or entries[0].event != "RUN_START_INTENT":
            raise StopRecoveryBlocked("anchored RUN_START_INTENT is missing")
        expected_start = self.provenance.get("run_start_intent")
        if not isinstance(expected_start, Mapping) or dict(entries[0].body) != dict(expected_start):
            raise StopRecoveryBlocked("WAL RUN_START_INTENT does not match the durable start-intent record")

        start_job_entries = [entry for entry in entries if entry.event == "START_JOB_DONE"]
        if (
            len(start_job_entries) != 1
            or start_job_entries[0].body.get("unit_name") != self.identity.unit_name
            or start_job_entries[0].body.get("result") != "done"
        ):
            raise StopRecoveryBlocked("anchored StartUnit JobRemoved evidence is missing or mismatched")
        stop_entries = entries[2:]
        if not stop_entries:
            n_restarts = self._restart_count(pre_properties.get("NRestarts"))
            if n_restarts is None:
                raise StopRecoveryBlocked("pre-stop NRestarts snapshot is unavailable")
            body = self._identity_body(n_restarts)
            head = self.journal.append("STOP_INTENT", body)
            head, entries = self.journal.verify()
            return head, entries, n_restarts

        first = stop_entries[0]
        if first.event != "STOP_INTENT":
            raise StopRecoveryBlocked("WAL does not transition from RUN_START_INTENT to STOP_INTENT")
        recorded = dict(first.body)
        n_restarts = self._restart_count(recorded.get("n_restarts"))
        if n_restarts is None:
            raise StopRecoveryBlocked("WAL pre-stop NRestarts is malformed")
        if recorded != self._identity_body(n_restarts):
            raise StopRecoveryBlocked("WAL STOP_INTENT does not bind the current enrolled identity")
        current_n_restarts = self._restart_count(pre_properties.get("NRestarts"))
        if current_n_restarts != n_restarts and not any(
            item.event == "STOP_JOB_DONE" for item in stop_entries
        ):
            raise StopRecoveryBlocked("NRestarts changed after STOP_INTENT; refusing retry")
        return head, entries, n_restarts

    def _validate_job_done(self, pin: object) -> dict[str, str]:
        event = getattr(pin, "last_job_removed", None)
        path = getattr(pin, "last_job_path", None)
        owner = getattr(pin, "systemd_owner", None)
        if not isinstance(event, Mapping):
            raise StopRecoveryBlocked("pinned UnitPin omitted the correlated JobRemoved event")
        sender = event.get("sender")
        job_path = event.get("job_path")
        unit_name = event.get("unit_name")
        result = event.get("result")
        if (
            type(sender) is not str or sender != owner or not sender.startswith(":")
            or type(job_path) is not str or _JOB_PATH_RE.fullmatch(job_path) is None
            or job_path != path
            or unit_name != self.identity.unit_name
            or result != "done"
        ):
            raise StopRecoveryBlocked("StopUnit JobRemoved does not match pinned owner/job/unit/result")
        return {
            "sender": sender,
            "job_path": job_path,
            "unit_name": unit_name,
            "result": result,
        }

    @staticmethod
    def _post_properties_are_stable(
        identity: object, properties: Mapping[str, object], n_restarts: int
    ) -> bool:
        invocation = properties.get("InvocationID")
        control_group = properties.get("ControlGroup")
        return all((
            invocation in (identity.invocation_id, ""),
            control_group in (identity.control_group, ""),
            properties.get("ActiveState") == "inactive",
            properties.get("SubState") == "dead",
            properties.get("Restart") == "no",
            StopRecoveryCoordinator._restart_count(properties.get("NRestarts")) == n_restarts,
            type(properties.get("Result")) is str and bool(properties.get("Result")),
        ))

    def _terminate_delegated_subtree(self) -> None:
        """Ask the enrolled TCB to kill only this pinned delegated cgroup subtree."""
        if self.cgroup_terminator is None:
            return
        try:
            self.cgroup_terminator()
        except Exception as exc:
            # Preserve the low-level failure class and errno/message in the
            # TCB diagnostic. The operation remains fail-closed; without this
            # context a permission, stale-FD, and systemd-boundary failure are
            # operationally indistinguishable.
            detail = f"{type(exc).__name__}: {str(exc)[:384]}"
            raise StopRecoveryBlocked(
                "pinned delegated cgroup termination request failed: " + detail
            ) from exc

    def _stored_stop_and_properties(
        self, entries: tuple[object, ...], n_restarts: int
    ) -> tuple[dict[str, str], dict[str, object]]:
        job_entries = [entry for entry in entries if entry.event == "STOP_JOB_DONE"]
        property_entries = [entry for entry in entries if entry.event == "POST_STOP_PROPERTIES"]
        if not job_entries or not property_entries:
            raise StopRecoveryBlocked(
                "anchored StopUnit completion or post-stop property snapshot is missing"
            )
        job_body = dict(job_entries[-1].body)
        if (
            type(job_body.get("sender")) is not str
            or not job_body["sender"].startswith(":")
            or type(job_body.get("job_path")) is not str
            or _JOB_PATH_RE.fullmatch(job_body["job_path"]) is None
            or job_body.get("unit_name") != self.identity.unit_name
            or job_body.get("result") != "done"
        ):
            raise StopRecoveryBlocked("anchored StopUnit completion record is malformed")
        property_body = dict(property_entries[-1].body)
        properties = property_body.get("properties")
        if (
            property_body.get("job_path") != job_body["job_path"]
            or property_body.get("stable") is not True
            or property_body.get("pre_stop_n_restarts") != n_restarts
            or not isinstance(properties, Mapping)
            or not self._post_properties_are_stable(self.identity, properties, n_restarts)
        ):
            raise StopRecoveryBlocked("anchored post-stop properties are incomplete or inconsistent")
        return job_body, dict(properties)

    def _verify_wal_identity(self, entries: tuple[object, ...]) -> int:
        if not entries or entries[0].event != "RUN_START_INTENT":
            raise StopRecoveryBlocked("anchored RUN_START_INTENT is missing")
        expected_start = self.provenance.get("run_start_intent")
        if not isinstance(expected_start, Mapping) or dict(entries[0].body) != dict(expected_start):
            raise StopRecoveryBlocked("WAL RUN_START_INTENT does not match durable start intent")
        start_job_entries = [entry for entry in entries if entry.event == "START_JOB_DONE"]
        if (
            len(start_job_entries) != 1
            or start_job_entries[0].body.get("unit_name") != self.identity.unit_name
            or start_job_entries[0].body.get("result") != "done"
        ):
            raise StopRecoveryBlocked("anchored StartUnit JobRemoved evidence is missing or mismatched")
        stop_entries = entries[2:]
        if not stop_entries or stop_entries[0].event != "STOP_INTENT":
            raise StopRecoveryBlocked("anchored STOP_INTENT is missing")
        stop_body = dict(stop_entries[0].body)
        n_restarts = self._restart_count(stop_body.get("n_restarts"))
        if n_restarts is None or stop_body != self._identity_body(n_restarts):
            raise StopRecoveryBlocked("WAL STOP_INTENT does not bind the enrolled identity")
        return n_restarts

    def execute(self) -> StopRecoveryResult:
        pin = None
        try:
            enrolled_invocation_id = getattr(self.identity, "invocation_id", None)
            if (
                type(enrolled_invocation_id) is not str
                or _INVOCATION_ID_RE.fullmatch(enrolled_invocation_id) is None
                or enrolled_invocation_id == "0" * 32
            ):
                raise StopRecoveryBlocked(
                    "enrolled InvocationID is empty, null, or malformed"
                )
            head, entries = self.journal.verify()
            if not entries or entries[0].event != "RUN_START_INTENT":
                raise StopRecoveryBlocked("anchored RUN_START_INTENT is missing")
            expected_start = self.provenance.get("run_start_intent")
            if not isinstance(expected_start, Mapping) or dict(entries[0].body) != dict(expected_start):
                raise StopRecoveryBlocked("WAL RUN_START_INTENT does not match durable start intent")

            has_done = any(entry.event == "STOP_JOB_DONE" for entry in entries)
            has_post_properties = any(
                entry.event == "POST_STOP_PROPERTIES" for entry in entries
            )

            # Recovery after a TCB restart may find that systemd already garbage
            # collected the Unit object. Only an exact NoSuchUnit result, a
            # previously anchored JobRemoved(done), a stable post-stop property
            # snapshot, a missing cgroup path, and matching pinned parent identity
            # permit this route. Timeout/AccessDenied/bus loss must never enter it.
            if has_done:
                try:
                    loaded = self.unit_is_loaded(self.identity.unit_name)
                except Exception as exc:
                    raise StopRecoveryBlocked(
                        "fresh Unit existence observation is unavailable"
                    ) from exc
                if loaded is False:
                    n_restarts = self._verify_wal_identity(entries)
                    job, after = self._stored_stop_and_properties(entries, n_restarts)
                    snapshot = dict(self.cgroup_reader())
                    path_state = self.path_reader()
                    identity_ok = all((
                        snapshot.get("root_dev") == self.identity.cgroup_dev,
                        snapshot.get("root_ino") == self.identity.cgroup_ino,
                        snapshot.get("parent_dev") == self.identity.parent_dev,
                        snapshot.get("parent_ino") == self.identity.parent_ino,
                    ))
                    if not identity_ok:
                        raise StopRecoveryBlocked(
                            "NoSuchUnit does not match pinned cgroup/parent inode identities"
                        )
                    direct_empty = all((
                        snapshot.get("state") == "empty",
                        snapshot.get("populated") == 0,
                        snapshot.get("procs_empty") is True,
                        snapshot.get("pids_current") == 0,
                        path_state in {"same", "absent"},
                    ))
                    # A unit can already be unloaded while its delegated
                    # subtree remains. Only the enrolled TCB may terminate it.
                    if (
                        not direct_empty
                        and path_state == "same"
                        and self.cgroup_terminator is not None
                    ):
                        self._terminate_delegated_subtree()
                        snapshot = dict(self.cgroup_reader())
                        path_state = self.path_reader()
                        identity_ok = all((
                            snapshot.get("root_dev") == self.identity.cgroup_dev,
                            snapshot.get("root_ino") == self.identity.cgroup_ino,
                            snapshot.get("parent_dev") == self.identity.parent_dev,
                            snapshot.get("parent_ino") == self.identity.parent_ino,
                        ))
                        if not identity_ok or path_state in {"other", "unknown"}:
                            raise StopRecoveryBlocked(
                                "pinned cgroup or delegated-parent identity changed after termination"
                            )
                        direct_empty = all((
                            snapshot.get("state") == "empty",
                            snapshot.get("populated") == 0,
                            snapshot.get("procs_empty") is True,
                            snapshot.get("pids_current") == 0,
                            path_state in {"same", "absent"},
                        ))
                    cleanup_entries = [
                        entry for entry in entries if entry.event == "CLEANUP_VERIFIED"
                    ]

                    if direct_empty:
                        persisted_oom = snapshot.get("oom_kill_count")
                        if type(persisted_oom) is not int or persisted_oom < 0:
                            raise StopRecoveryBlocked(
                                "direct cgroup-empty recovery omitted the OOM counter"
                            )
                        if not cleanup_entries or entries[-1].event not in {
                            "CLEANUP_VERIFIED", "UNIT_GC_VERIFIED"
                        }:
                            head = self.journal.append(
                                "CLEANUP_VERIFIED",
                                {
                                    "mode": "DIRECT_GC_RECOVERY",
                                    "cgroup_state": "empty",
                                    "path_state": path_state,
                                    "populated": 0,
                                    "procs_empty": True,
                                    "pids_current": 0,
                                    "root_dev": self.identity.cgroup_dev,
                                    "root_ino": self.identity.cgroup_ino,
                                    "parent_dev": self.identity.parent_dev,
                                    "parent_ino": self.identity.parent_ino,
                                    "job_path": job["job_path"],
                                    "oom_kill_count": persisted_oom,
                                },
                            )
                            head, entries = self.journal.verify()
                        else:
                            head = self.journal.verify()[0]
                        if entries[-1].event != "UNIT_GC_VERIFIED":
                            head = self.journal.append(
                                "UNIT_GC_VERIFIED",
                                {
                                    "unit_name": self.identity.unit_name,
                                    "nosuchunit": True,
                                    "job_path": job["job_path"],
                                },
                            )
                            head, _ = self.journal.verify()
                        snapshot["oom_kill_count"] = persisted_oom
                        return StopRecoveryResult(
                            "DIRECT", "done", after, snapshot,
                            head.sequence, head.digest, n_restarts, None,
                        )

                    # If cgroupfs reports that pinned descriptors have died,
                    # direct empty counters are no longer readable. In that
                    # case only a prior, anchored empty snapshot (or a
                    # previously verified systemd GC cleanup) can bridge the
                    # disappearance. A pathname miss alone is insufficient.
                    path_absent = path_state == "absent"
                    if not path_absent or not cleanup_entries:
                        raise StopRecoveryBlocked(
                            "NoSuchUnit is not accompanied by anchored cgroup cleanup evidence"
                        )
                    cleanup = dict(cleanup_entries[-1].body)
                    direct_cleanup = (
                        cleanup.get("cgroup_state") == "empty"
                        and cleanup.get("populated") == 0
                        and cleanup.get("procs_empty") is True
                        and cleanup.get("pids_current") == 0
                        and cleanup.get("root_dev") == self.identity.cgroup_dev
                        and cleanup.get("root_ino") == self.identity.cgroup_ino
                        and cleanup.get("parent_dev") == self.identity.parent_dev
                        and cleanup.get("parent_ino") == self.identity.parent_ino
                    )
                    gc_cleanup = (
                        cleanup.get("cgroup_state") == "dead"
                        and cleanup.get("path_state") == "absent"
                        and cleanup.get("root_dev") == self.identity.cgroup_dev
                        and cleanup.get("root_ino") == self.identity.cgroup_ino
                        and cleanup.get("parent_dev") == self.identity.parent_dev
                        and cleanup.get("parent_ino") == self.identity.parent_ino
                    )
                    if not (direct_cleanup or gc_cleanup):
                        raise StopRecoveryBlocked(
                            "anchored cleanup does not prove direct emptiness or prior Unit GC"
                        )
                    snapshot = dict(snapshot)
                    if direct_cleanup:
                        persisted_oom = cleanup.get("oom_kill_count")
                        if type(persisted_oom) is not int or persisted_oom < 0:
                            raise StopRecoveryBlocked(
                                "anchored direct-empty cleanup omitted its OOM counter"
                            )
                        snapshot["oom_kill_count"] = persisted_oom
                    else:
                        # Unit-GC destroys the ability to prove that a prior
                        # pinned counter was the final cgroup counter.
                        snapshot["oom_kill_count"] = None
                    if entries[-1].event != "UNIT_GC_VERIFIED":
                        head = self.journal.append(
                            "UNIT_GC_VERIFIED",
                            {
                                "unit_name": self.identity.unit_name,
                                "nosuchunit": True,
                                "job_path": job["job_path"],
                            },
                        )
                        head, _ = self.journal.verify()
                    mode = "DIRECT" if direct_cleanup else "VERIFIED_GC"
                    return StopRecoveryResult(
                        mode, "done", after, snapshot,
                        head.sequence, head.digest, n_restarts, None,
                    )
                if loaded is not True:
                    raise StopRecoveryBlocked("Unit existence observation returned a non-boolean result")

            pin = self.unit_pin_factory(
                self.identity.unit_name, timeout=self.timeout_seconds + 5.0
            )
            before = self._read_properties(pin)
            if not has_done and (
                before.get("InvocationID") != self.identity.invocation_id
                or before.get("ControlGroup") != self.identity.control_group
            ):
                raise StopRecoveryBlocked("pre-stop pinned InvocationID/ControlGroup mismatch")
            if has_done and (
                before.get("InvocationID") not in (self.identity.invocation_id, "")
                or before.get("ControlGroup") not in (self.identity.control_group, "")
            ):
                raise StopRecoveryBlocked("recovered pinned InvocationID/ControlGroup mismatch")

            head, entries = self.journal.verify()
            had_prior_stop_wal = any(
                entry.event in {
                    "STOP_INTENT", "STOP_RETRY_INTENT", "STOP_JOB_FAILED",
                    "STOP_JOB_DONE", "POST_STOP_PROPERTIES",
                    "CLEANUP_VERIFIED", "UNIT_GC_VERIFIED",
                }
                for entry in entries
            )
            # Verify an existing STOP_INTENT or durably create the first one
            # from the pinned pre-stop property snapshot before StopUnit.
            head, entries, n_restarts = self._journal_state(before)

            if not has_done:
                if had_prior_stop_wal:
                    head = self.journal.append(
                        "STOP_RETRY_INTENT",
                        {
                            "attempt_after_sequence": head.sequence,
                            "reason": "recovery_or_retry",
                        },
                    )
                try:
                    result = pin.stop_and_wait(timeout=self.timeout_seconds + 5.0)
                    if result != "done":
                        raise StopRecoveryBlocked(f"StopUnit result was not done: {result!r}")
                    job = self._validate_job_done(pin)
                    head = self.journal.append("STOP_JOB_DONE", job)
                    head, entries = self.journal.verify()
                except Exception as exc:
                    # Do not record a JobRemoved success for sender, job-path,
                    # unit, result, timeout, permission, or bus errors.
                    try:
                        self.journal.append(
                            "STOP_JOB_FAILED",
                            {"error_type": type(exc).__name__, "error": str(exc)[:512]},
                        )
                    except JournalIntegrityError as wal_exc:
                        raise StopRecoveryBlocked(
                            "StopUnit failed and failure WAL could not be anchored"
                        ) from wal_exc
                    raise StopRecoveryBlocked(
                        "StopUnit completion was not positively observed"
                    ) from exc
            else:
                job_entries = [entry for entry in entries if entry.event == "STOP_JOB_DONE"]
                if not job_entries or job_entries[-1].body.get("result") != "done":
                    raise StopRecoveryBlocked("anchored StopUnit completion event is malformed")
                job = dict(job_entries[-1].body)

            # Snapshot Unit properties while the Unit.Ref is still held. The
            # snapshot is a separate durable WAL event so a crash between
            # JobRemoved and property capture remains recoverable but BLOCKED.
            after = self._read_properties(pin)
            stable = self._post_properties_are_stable(self.identity, after, n_restarts)
            if has_post_properties:
                _stored_job, stored_after = self._stored_stop_and_properties(entries, n_restarts)
                if stored_after != after or not stable:
                    raise StopRecoveryBlocked(
                        "live post-stop properties differ from the anchored snapshot"
                    )
            else:
                if not stable:
                    raise StopRecoveryBlocked(
                        "post-stop unit identity/state/restart counters are incomplete"
                    )
                head = self.journal.append(
                    "POST_STOP_PROPERTIES",
                    {
                        "job_path": job["job_path"],
                        "pre_stop_n_restarts": n_restarts,
                        "stable": True,
                        "properties": after,
                    },
                )
                head, entries = self.journal.verify()

            # StopUnit terminates the manager-owned unit process. systemd does
            # not manage descendants below Delegate=yes; the enrolled TCB must
            # issue cgroup.kill before any empty-subtree proof is accepted.
            self._terminate_delegated_subtree()

            deadline = self.clock() + self.timeout_seconds
            snapshot: Mapping[str, object] = {}
            while True:
                snapshot = dict(self.cgroup_reader())
                path_state = self.path_reader()
                identity_ok = all((
                    snapshot.get("root_dev") == self.identity.cgroup_dev,
                    snapshot.get("root_ino") == self.identity.cgroup_ino,
                    snapshot.get("parent_dev") == self.identity.parent_dev,
                    snapshot.get("parent_ino") == self.identity.parent_ino,
                ))
                if not identity_ok or path_state in {"other", "unknown"}:
                    raise StopRecoveryBlocked(
                        "pinned cgroup or delegated-parent identity changed"
                    )
                direct_empty = all((
                    snapshot.get("state") == "empty",
                    snapshot.get("populated") == 0,
                    snapshot.get("procs_empty") is True,
                    snapshot.get("pids_current") == 0,
                    path_state in {"same", "absent"},
                ))
                dead_gc_candidate = all((
                    snapshot.get("state") == "dead",
                    path_state == "absent",
                ))
                if direct_empty:
                    oom_count = snapshot.get("oom_kill_count")
                    if type(oom_count) is not int or oom_count < 0:
                        raise StopRecoveryBlocked(
                            "direct cleanup proof omitted a valid pinned OOM counter"
                        )
                    head, entries = self.journal.verify()
                    if entries[-1].event not in {"CLEANUP_VERIFIED", "UNIT_GC_VERIFIED"}:
                        head = self.journal.append(
                            "CLEANUP_VERIFIED",
                            {
                                "mode": "DIRECT",
                                "cgroup_state": "empty",
                                "path_state": path_state,
                                "populated": 0,
                                "procs_empty": True,
                                "pids_current": 0,
                                "root_dev": self.identity.cgroup_dev,
                                "root_ino": self.identity.cgroup_ino,
                                "parent_dev": self.identity.parent_dev,
                                "parent_ino": self.identity.parent_ino,
                                "job_path": job["job_path"],
                                "oom_kill_count": oom_count,
                            },
                        )
                    return StopRecoveryResult(
                        "DIRECT", "done", after, snapshot,
                        head.sequence, head.digest, n_restarts, pin,
                    )
                if dead_gc_candidate:
                    # A counter sampled before Unit-GC is not a final OOM
                    # snapshot. Cleanup can proceed, but trust remains unknown.
                    oom_count = None
                    snapshot = dict(snapshot)
                    snapshot["oom_kill_count"] = None
                    pin.close()
                    pin = None
                    try:
                        loaded = self.unit_is_loaded(self.identity.unit_name)
                    except Exception as exc:
                        raise StopRecoveryBlocked(
                            "fresh NoSuchUnit observation is unavailable"
                        ) from exc
                    if loaded is not False:
                        raise StopRecoveryBlocked(
                            "systemd Unit was not proven garbage-collected"
                        )
                    head, entries = self.journal.verify()
                    if entries[-1].event != "CLEANUP_VERIFIED" and entries[-1].event != "UNIT_GC_VERIFIED":
                        head = self.journal.append(
                            "CLEANUP_VERIFIED",
                            {
                                "mode": "VERIFIED_GC",
                                "cgroup_state": "dead",
                                "path_state": "absent",
                                "root_dev": self.identity.cgroup_dev,
                                "root_ino": self.identity.cgroup_ino,
                                "parent_dev": self.identity.parent_dev,
                                "parent_ino": self.identity.parent_ino,
                                "job_path": job["job_path"],
                                "oom_kill_count": None,
                            },
                        )
                        head, entries = self.journal.verify()
                    if entries[-1].event != "UNIT_GC_VERIFIED":
                        head = self.journal.append(
                            "UNIT_GC_VERIFIED",
                            {
                                "unit_name": self.identity.unit_name,
                                "nosuchunit": True,
                                "job_path": job["job_path"],
                            },
                        )
                    snapshot["oom_kill_count"] = None
                    return StopRecoveryResult(
                        "VERIFIED_GC", "done", after, snapshot,
                        head.sequence, head.digest, None,
                    )
                if self.clock() >= deadline:
                    raise StopRecoveryBlocked("cgroup termination/cleanup proof timed out")
                self.sleep(0.05)
        except JournalIntegrityError as exc:
            # A failed verification is not evidence that the unit is gone.
            # Keep the exact UnitPin alive and return it to the controller so
            # the same systemd object cannot be collected/replaced while the
            # run is quarantined. The controller owns final close semantics.
            raise StopRecoveryBlocked(
                "WAL verification/anchor failed; run is quarantined",
                unit_pin=pin,
            ) from exc
        except Exception as exc:
            # The UnitPin factory is supplied by the controller, which stores
            # the returned object on its run handle. Closing it here would
            # silently defeat the controller's pending-pin retry mechanism.
            # Preserve it on every blocked exit; a caller without a run handle
            # must close StopRecoveryBlocked.unit_pin explicitly.
            if pin is not None:
                raise StopRecoveryBlocked(
                    f"Stop recovery blocked while preserving the pinned Unit: {exc}",
                    unit_pin=pin,
                ) from exc
            raise
