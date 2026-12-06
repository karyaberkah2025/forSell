"""Strict, bounded validation for systemd JobRemoved signals.

This module deliberately has no Jeepney dependency so its security predicates
can be exercised in the ordinary unit-test environment.
"""
from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass
from typing import Any

_JOB_PATH_RE = re.compile(r"/org/freedesktop/systemd1/job/([1-9][0-9]*)\Z", re.ASCII)
_JOB_RESULTS = frozenset({"done", "canceled", "timeout", "failed", "dependency", "skipped"})


class JobRemovedSignalError(RuntimeError):
    """A JobRemoved signal failed exact identity or completion validation."""


class JobRemovedBufferOverflow(JobRemovedSignalError):
    """The bounded pre-reply signal queue overflowed; evidence was not discarded."""


class StrictSignalDeque(deque):
    """Deque compatible with Jeepney's blocking filter, but never drops entries."""

    def __init__(self, *, capacity: int = 32):
        if type(capacity) is not int or capacity < 1:
            raise ValueError("signal queue capacity must be a positive exact integer")
        super().__init__()
        self.capacity = capacity

    def append(self, item: Any) -> None:
        if len(self) >= self.capacity:
            raise JobRemovedBufferOverflow(
                f"JobRemoved signal buffer exceeded its {self.capacity}-message limit"
            )
        super().append(item)


@dataclass(frozen=True)
class JobRemovedEvent:
    job_id: int
    job_path: str
    unit_name: str
    result: str


def validate_job_removed(
    *,
    sender: object,
    body: object,
    expected_sender: str,
    expected_unit: str,
    expected_job_path: str,
) -> JobRemovedEvent | None:
    """Validate the event; ignore unrelated well-formed job paths for this unit."""
    if type(expected_sender) is not str or not expected_sender.startswith(":"):
        raise ValueError("expected systemd sender must be a unique D-Bus name")
    if type(expected_unit) is not str or not expected_unit:
        raise ValueError("expected unit name must be non-empty")
    if type(expected_job_path) is not str or _JOB_PATH_RE.fullmatch(expected_job_path) is None:
        raise ValueError("expected job path is not a canonical systemd job object path")
    if sender != expected_sender:
        raise JobRemovedSignalError("JobRemoved sender differs from pinned systemd owner")
    if type(body) not in (tuple, list) or len(body) != 4:
        raise JobRemovedSignalError("JobRemoved body must contain exactly four fields")
    job_id, job_path, unit_name, result = body
    if type(job_id) is not int or job_id <= 0:
        raise JobRemovedSignalError("JobRemoved job ID must be a positive exact integer")
    if type(job_path) is not str:
        raise JobRemovedSignalError("JobRemoved job path must be a string")
    match = _JOB_PATH_RE.fullmatch(job_path)
    if match is None or int(match.group(1), 10) != job_id:
        raise JobRemovedSignalError("JobRemoved ID and object path do not agree")
    if unit_name != expected_unit:
        raise JobRemovedSignalError("JobRemoved unit differs from the pinned unit")
    if type(result) is not str or result not in _JOB_RESULTS:
        raise JobRemovedSignalError(f"JobRemoved result is unknown or malformed: {result!r}")
    if job_path != expected_job_path:
        return None
    if result != "done":
        raise JobRemovedSignalError(
            f"systemd stop job completed with non-success result {result!r}"
        )
    return JobRemovedEvent(job_id, job_path, unit_name, result)
