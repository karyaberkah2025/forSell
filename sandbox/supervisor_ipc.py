"""Schema boundary for supervisor-owned execution reports (v2).

The v2 report extends the v1 canonical report with execution status and
cgroup-containment observations. It does not attest OS isolation, authenticate
the supervisor, or certify program correctness.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any

from engine.artifact_store import canonicalize_to_bytes, parse_json_strict

REPORT_SCHEMA = "FRONTIER-SUPERVISOR-REPORT-2"
MAX_WORKER_PAYLOAD_BYTES = 1024 * 1024
MAX_CAPTURE_BYTES_PER_STREAM = 64 * 1024 * 1024

_RUN_ID_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}", re.ASCII)
_SHA256_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
_TIMESTAMP_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z",
    re.ASCII,
)

_RESERVED_WORKER_FIELDS = {
    "exit_code",
    "stdout_hash",
    "stderr_hash",
    "stdout_sha256",
    "stderr_sha256",
    "status",
    "isolation_verified",
    "resource_usage",
    "verifier_result",
    "signature",
    "termination_verified",
    "cgroup_removed",
    "cleanup_error",
    "orphan_cgroup_path",
}

_ALLOWED_RESOURCE_KEYS = {"memory_bytes", "cpu_time_ms"}

_EXECUTION_STATUSES = {
    "CONTAINMENT_FAILED",
    "CLEANUP_FAILED",
    "TIMED_OUT",
    "OUTPUT_LIMIT_EXCEEDED",
    "ISOLATION_EVIDENCE_FAILED",
    "EXITED",
}

_TOP_LEVEL_FIELDS = {
    "schema",
    "run_id",
    "timestamp",
    "execution",
    "streams",
    "resource_usage",
    "isolation",
    "correctness",
    "worker_payload",
    "containment",
}

_CONTAINMENT_FIELDS = {
    "termination_verified",
    "cgroup_removed",
    "cleanup_error",
    "orphan_cgroup_path",
    "resource_usage_error",
    "workspace_cleanup_error",
}


def _validate_timestamp(value: Any) -> None:
    if type(value) is not str or _TIMESTAMP_RE.fullmatch(value) is None:
        raise ValueError(
            "timestamp must be RFC3339-like UTC timestamp ending in Z"
        )

    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ValueError(
            "timestamp contains an invalid calendar or clock value"
        ) from exc

    if (
        parsed.tzinfo is None
        or parsed.utcoffset() != timezone.utc.utcoffset(parsed)
    ):
        raise ValueError("timestamp must represent UTC")


def _validate_worker_payload(payload: Any) -> dict[str, Any]:
    if type(payload) is not dict:
        raise TypeError("worker_payload must be an exact dict")

    for key in payload:
        if type(key) is not str:
            raise ValueError("worker_payload keys must be exact strings")

        if key in _RESERVED_WORKER_FIELDS:
            raise ValueError(
                "worker payload attempts to supply supervisor-owned "
                f"field {key!r}"
            )

    raw = canonicalize_to_bytes(payload)

    if len(raw) > MAX_WORKER_PAYLOAD_BYTES:
        raise ValueError("worker payload exceeds configured size limit")

    return parse_json_strict(raw)


def _validate_containment(
    *,
    termination_verified: Any,
    cgroup_removed: Any,
    cleanup_error: Any,
    orphan_cgroup_path: Any,
    resource_usage_error: Any,
    workspace_cleanup_error: Any,
    execution_status: Any,
) -> dict[str, Any]:
    if (
        type(termination_verified) is not bool
        or type(cgroup_removed) is not bool
    ):
        raise TypeError(
            "termination_verified and cgroup_removed must be exact booleans"
        )

    if cleanup_error is not None and (
        type(cleanup_error) is not str or not cleanup_error
    ):
        raise TypeError(
            "cleanup_error must be null or a non-empty exact string"
        )

    if orphan_cgroup_path is not None and (
        type(orphan_cgroup_path) is not str or not orphan_cgroup_path
    ):
        raise TypeError(
            "orphan_cgroup_path must be null or a non-empty exact string"
        )

    if resource_usage_error is not None and (
        type(resource_usage_error) is not str
        or not resource_usage_error.strip()
    ):
        raise TypeError(
            "resource_usage_error must be null or a non-empty exact string"
        )

    if workspace_cleanup_error is not None and (
        type(workspace_cleanup_error) is not str
        or not workspace_cleanup_error.strip()
    ):
        raise TypeError(
            "workspace_cleanup_error must be null or a non-empty exact string"
        )

    if (
        type(execution_status) is not str
        or execution_status not in _EXECUTION_STATUSES
    ):
        raise ValueError(
            f"unsupported execution status: {execution_status!r}"
        )

    if cgroup_removed:
        if not termination_verified:
            raise ValueError(
                "cgroup cannot be removed before termination is verified"
            )

        if cleanup_error is not None or orphan_cgroup_path is not None:
            raise ValueError(
                "successful cgroup removal cannot carry cleanup error "
                "or orphan path"
            )

        if execution_status not in {
            "EXITED",
            "TIMED_OUT",
            "OUTPUT_LIMIT_EXCEEDED",
            "ISOLATION_EVIDENCE_FAILED",
        }:
            raise ValueError(
                "execution status conflicts with successful containment"
            )

    else:
        if cleanup_error is None or orphan_cgroup_path is None:
            raise ValueError(
                "unremoved cgroup requires cleanup_error and orphan_cgroup_path"
            )

        wanted = (
            "CLEANUP_FAILED"
            if termination_verified
            else "CONTAINMENT_FAILED"
        )

        if execution_status != wanted:
            raise ValueError(
                f"unremoved cgroup requires execution status {wanted}"
            )

    return {
        "termination_verified": termination_verified,
        "cgroup_removed": cgroup_removed,
        "cleanup_error": cleanup_error,
        "orphan_cgroup_path": orphan_cgroup_path,
        "resource_usage_error": resource_usage_error,
        "workspace_cleanup_error": workspace_cleanup_error,
    }


class SupervisorReportCodec:
    """Build and validate immutable-by-representation canonical report bytes."""

    @classmethod
    def build_supervisor_report(
        cls,
        *,
        run_id: str,
        timestamp: str,
        worker_raw_payload: dict[str, Any],
        process_exit_code: int,
        stdout_bytes: bytes,
        stderr_bytes: bytes,
        resource_metrics: dict[str, Any],
        termination_verified: bool,
        cgroup_removed: bool,
        cleanup_error: str | None,
        orphan_cgroup_path: str | None,
        execution_status: str,
        resource_usage_error: str | None = None,
        workspace_cleanup_error: str | None = None,
    ) -> bytes:
        if (
            type(run_id) is not str
            or _RUN_ID_RE.fullmatch(run_id) is None
        ):
            raise ValueError(
                "run_id must be 1-64 ASCII letters, digits, underscore, "
                "dot, or hyphen"
            )

        _validate_timestamp(timestamp)

        if type(process_exit_code) is not int:
            raise TypeError(
                "process_exit_code must be an exact int; bool is prohibited"
            )

        if not -(2**31) <= process_exit_code <= (2**32 - 1):
            raise ValueError(
                "process_exit_code is outside supported "
                "signed/unsigned 32-bit range"
            )

        if type(stdout_bytes) is not bytes or type(stderr_bytes) is not bytes:
            raise TypeError(
                "stdout_bytes and stderr_bytes must be exact bytes"
            )

        if (
            len(stdout_bytes) > MAX_CAPTURE_BYTES_PER_STREAM
            or len(stderr_bytes) > MAX_CAPTURE_BYTES_PER_STREAM
        ):
            raise ValueError(
                "captured output exceeds configured per-stream limit"
            )

        if type(resource_metrics) is not dict:
            raise TypeError("resource_metrics must be an exact dict")

        metrics_snapshot: dict[str, int] = {}

        for key, value in resource_metrics.items():
            if type(key) is not str or key not in _ALLOWED_RESOURCE_KEYS:
                raise ValueError(
                    f"unsupported resource metric key: {key!r}"
                )

            if type(value) is not int or value < 0:
                raise TypeError(
                    f"resource metric {key!r} must be a "
                    "non-negative exact int"
                )

            metrics_snapshot[key] = value

        containment = _validate_containment(
            termination_verified=termination_verified,
            cgroup_removed=cgroup_removed,
            cleanup_error=cleanup_error,
            orphan_cgroup_path=orphan_cgroup_path,
            resource_usage_error=resource_usage_error,
            workspace_cleanup_error=workspace_cleanup_error,
            execution_status=execution_status,
        )

        payload_snapshot = _validate_worker_payload(worker_raw_payload)

        execution = {
            "exit_code": process_exit_code,
            "outcome": (
                "EXITED_ZERO"
                if process_exit_code == 0
                else "EXITED_NONZERO"
            ),
            "status": execution_status,
        }

        streams = {
            "stdout": {
                "sha256": hashlib.sha256(stdout_bytes).hexdigest(),
                "length_bytes": len(stdout_bytes),
            },
            "stderr": {
                "sha256": hashlib.sha256(stderr_bytes).hexdigest(),
                "length_bytes": len(stderr_bytes),
            },
        }

        report = {
            "schema": REPORT_SCHEMA,
            "run_id": run_id,
            "timestamp": timestamp,
            "execution": execution,
            "streams": streams,
            "resource_usage": metrics_snapshot,
            # OS observations remain deliberately unauthenticated
            # and unattested.
            "isolation": {
                "status": "NOT_ATTESTED",
                "evidence_artifact_ids": [],
            },
            "correctness": {
                "status": "NOT_EVALUATED",
            },
            "worker_payload": payload_snapshot,
            "containment": containment,
        }

        encoded = canonicalize_to_bytes(report)
        cls.validate_supervisor_report(encoded)
        return encoded

    @classmethod
    def validate_supervisor_report(
        cls,
        report_bytes: bytes,
    ) -> dict[str, Any]:
        if type(report_bytes) is not bytes:
            raise TypeError(
                "supervisor report must be immutable canonical bytes"
            )

        report = parse_json_strict(report_bytes)

        if canonicalize_to_bytes(report) != report_bytes:
            raise ValueError(
                "supervisor report is not canonical FRONTIER-CANON-1 data"
            )

        if type(report) is not dict or set(report) != _TOP_LEVEL_FIELDS:
            raise ValueError(
                "supervisor report has missing or unknown top-level fields"
            )

        if report["schema"] != REPORT_SCHEMA:
            raise ValueError("unsupported supervisor report schema")

        if (
            type(report["run_id"]) is not str
            or _RUN_ID_RE.fullmatch(report["run_id"]) is None
        ):
            raise ValueError("invalid run_id")

        _validate_timestamp(report["timestamp"])

        execution = report["execution"]

        if (
            type(execution) is not dict
            or set(execution) != {"exit_code", "outcome", "status"}
        ):
            raise ValueError("invalid execution schema")

        code = execution["exit_code"]

        if type(code) is not int or not -(2**31) <= code <= (2**32 - 1):
            raise ValueError("invalid process exit code")

        expected_outcome = (
            "EXITED_ZERO" if code == 0 else "EXITED_NONZERO"
        )

        if execution["outcome"] != expected_outcome:
            raise ValueError(
                "execution outcome does not match process exit code"
            )

        streams = report["streams"]

        if (
            type(streams) is not dict
            or set(streams) != {"stdout", "stderr"}
        ):
            raise ValueError("invalid streams schema")

        for stream_name in ("stdout", "stderr"):
            stream = streams[stream_name]

            if (
                type(stream) is not dict
                or set(stream) != {"sha256", "length_bytes"}
            ):
                raise ValueError(
                    f"invalid {stream_name} stream schema"
                )

            if (
                type(stream["sha256"]) is not str
                or _SHA256_RE.fullmatch(stream["sha256"]) is None
            ):
                raise ValueError(
                    f"invalid {stream_name} SHA-256"
                )

            if (
                type(stream["length_bytes"]) is not int
                or not 0 <= stream["length_bytes"]
                <= MAX_CAPTURE_BYTES_PER_STREAM
            ):
                raise ValueError(
                    f"invalid {stream_name} byte length"
                )

        metrics = report["resource_usage"]

        if type(metrics) is not dict:
            raise TypeError("resource_usage must be an object")

        for key, value in metrics.items():
            if type(key) is not str or key not in _ALLOWED_RESOURCE_KEYS:
                raise ValueError(
                    f"unknown resource metric {key!r}"
                )

            if type(value) is not int or value < 0:
                raise ValueError(
                    f"invalid resource metric {key!r}"
                )

        isolation = report["isolation"]

        if (
            type(isolation) is not dict
            or set(isolation) != {"status", "evidence_artifact_ids"}
        ):
            raise ValueError("invalid isolation schema")

        if (
            isolation["status"] != "NOT_ATTESTED"
            or isolation["evidence_artifact_ids"] != []
        ):
            raise ValueError(
                "isolation cannot be marked attested without "
                "an implemented OS evidence verifier"
            )

        correctness = report["correctness"]

        if (
            type(correctness) is not dict
            or set(correctness) != {"status"}
            or correctness["status"] != "NOT_EVALUATED"
        ):
            raise ValueError(
                "correctness cannot be marked verified "
                "by a supervisor execution report"
            )

        containment = report["containment"]

        if (
            type(containment) is not dict
            or set(containment) != _CONTAINMENT_FIELDS
        ):
            raise ValueError("invalid containment schema")

        _validate_containment(
            termination_verified=containment["termination_verified"],
            cgroup_removed=containment["cgroup_removed"],
            cleanup_error=containment["cleanup_error"],
            orphan_cgroup_path=containment["orphan_cgroup_path"],
            resource_usage_error=containment["resource_usage_error"],
            workspace_cleanup_error=containment["workspace_cleanup_error"],
            execution_status=execution["status"],
        )

        if type(execution["status"]) is not str:
            raise TypeError("execution.status must be an exact string")

        worker = _validate_worker_payload(report["worker_payload"])

        if (
            canonicalize_to_bytes(worker)
            != canonicalize_to_bytes(report["worker_payload"])
        ):
            raise ValueError(
                "worker payload is not a valid immutable JSON snapshot"
            )

        return report
