"""Independent structural verifier for FRONTIER supervisor report v2.

This module intentionally does not import the supervisor codec or artifact-store
implementation. It independently parses, canonicalizes, validates report
semantics, and binds stream hashes to the exact stdout/stderr bytes supplied
by the caller.

STRUCTURAL_PASS is not an authenticated supervisor attestation, proof of OS
isolation, proof that cgroup observations came from a trusted kernel source,
or proof of software correctness.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from typing import Any


CANONICAL_VERSION = "FRONTIER-CANON-1"
REPORT_SCHEMA = "FRONTIER-SUPERVISOR-REPORT-2"

MAX_STREAM_BYTES = 64 * 1024 * 1024
MAX_REPORT_BYTES = 2 * 1024 * 1024
MAX_WORKER_PAYLOAD_BYTES = 1024 * 1024

RUN_ID_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}", re.ASCII)
HASH_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
TIME_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z",
    re.ASCII,
)

RESERVED_WORKER_KEYS = {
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

RESOURCE_KEYS = {"memory_bytes", "cpu_time_ms"}

EXECUTION_STATUSES = {
    "CONTAINMENT_FAILED",
    "CLEANUP_FAILED",
    "TIMED_OUT",
    "OUTPUT_LIMIT_EXCEEDED",
    "ISOLATION_EVIDENCE_FAILED",
    "EXITED",
}

ROOT_KEYS = {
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

CONTAINMENT_KEYS = {
    "termination_verified",
    "cgroup_removed",
    "cleanup_error",
    "orphan_cgroup_path",
    "resource_usage_error",
    "workspace_cleanup_error",
}


def _json_string(value: str) -> str:
    try:
        value.encode("utf-8", "strict")
    except UnicodeEncodeError as exc:
        raise ValueError("non-scalar Unicode string") from exc

    pieces = ['"']

    for char in value:
        n = ord(char)

        if char == '"':
            pieces.append('\\"')
        elif char == "\\":
            pieces.append("\\\\")
        elif n < 32:
            pieces.append("\\u" + format(n, "04x"))
        else:
            pieces.append(char)

    pieces.append('"')
    return "".join(pieces)


def _canonical(value: Any) -> str:
    kind = type(value)

    if value is None:
        return "null"

    if kind is bool:
        return "true" if value else "false"

    if kind is int:
        return str(value)

    if kind is float:
        raise ValueError("float is prohibited")

    if kind is str:
        return _json_string(value)

    if kind is list:
        return "[" + ",".join(
            _canonical(item) for item in value
        ) + "]"

    if kind is dict:
        names = list(value.keys())

        if any(type(key) is not str for key in names):
            raise ValueError("object keys must be exact strings")

        for name in names:
            name.encode("utf-8", "strict")

        names.sort()

        return "{" + ",".join(
            _json_string(name) + ":" + _canonical(value[name])
            for name in names
        ) + "}"

    raise ValueError(
        f"unsupported canonical JSON type: {kind.__name__}"
    )


def _loads(raw: bytes) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}

        for key, value in items:
            if key in out:
                raise ValueError(
                    f"duplicate object key: {key!r}"
                )

            out[key] = value

        return out

    def reject_constant(value: str) -> None:
        raise ValueError(
            "non-standard JSON constant: " + value
        )

    return json.loads(
        raw.decode("utf-8", "strict"),
        object_pairs_hook=pairs,
        parse_constant=reject_constant,
    )


def _check_timestamp(value: Any) -> None:
    if type(value) is not str or TIME_RE.fullmatch(value) is None:
        raise ValueError("invalid UTC timestamp format")

    datetime.fromisoformat(value[:-1] + "+00:00")


def _check_worker_payload(value: Any) -> None:
    if type(value) is not dict:
        raise ValueError(
            "worker_payload must be an exact object"
        )

    if any(
        type(key) is not str or key in RESERVED_WORKER_KEYS
        for key in value
    ):
        raise ValueError(
            "worker_payload contains reserved or invalid keys"
        )

    encoded = _canonical(value).encode("utf-8", "strict")

    if len(encoded) > MAX_WORKER_PAYLOAD_BYTES:
        raise ValueError(
            "worker_payload exceeds size limit"
        )


def _check_containment(
    containment: Any,
    execution_status: Any,
) -> None:
    if (
        type(containment) is not dict
        or set(containment) != CONTAINMENT_KEYS
    ):
        raise ValueError("containment schema mismatch")

    if (
        type(execution_status) is not str
        or execution_status not in EXECUTION_STATUSES
    ):
        raise ValueError("execution.status is invalid")

    terminated = containment["termination_verified"]
    removed = containment["cgroup_removed"]
    cleanup_error = containment["cleanup_error"]
    orphan_path = containment["orphan_cgroup_path"]
    resource_error = containment["resource_usage_error"]
    workspace_error = containment["workspace_cleanup_error"]

    if type(terminated) is not bool or type(removed) is not bool:
        raise ValueError(
            "containment booleans must be exact bool values"
        )

    for name, value in (
        ("cleanup_error", cleanup_error),
        ("orphan_cgroup_path", orphan_path),
        ("resource_usage_error", resource_error),
        ("workspace_cleanup_error", workspace_error),
    ):
        if value is not None and (
            type(value) is not str or not value.strip()
        ):
            raise ValueError(
                f"containment.{name} must be null or "
                "a non-empty exact string"
            )

    if removed:
        if not terminated:
            raise ValueError(
                "cgroup removed without verified termination"
            )

        if cleanup_error is not None or orphan_path is not None:
            raise ValueError(
                "successful cgroup removal cannot have "
                "cleanup error or orphan path"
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
        if cleanup_error is None or orphan_path is None:
            raise ValueError(
                "unremoved cgroup requires cleanup_error "
                "and orphan_cgroup_path"
            )

        expected_status = (
            "CLEANUP_FAILED"
            if terminated
            else "CONTAINMENT_FAILED"
        )

        if execution_status != expected_status:
            raise ValueError(
                f"unremoved cgroup requires execution status "
                f"{expected_status}"
            )


def _report_artifact_id(raw: bytes) -> str:
    return hashlib.sha256(
        b"FRONTIER\x00supervisor-report\x00"
        + CANONICAL_VERSION.encode("ascii")
        + b"\x00"
        + raw
    ).hexdigest()


def verify_supervisor_report(
    report_bytes: bytes,
    stdout_bytes: bytes,
    stderr_bytes: bytes,
) -> dict[str, Any]:
    """Return independently computed structural validation, never an attestation."""

    try:
        if (
            type(report_bytes) is not bytes
            or len(report_bytes) > MAX_REPORT_BYTES
        ):
            raise ValueError(
                "report must be exact bytes within size limit"
            )

        if (
            type(stdout_bytes) is not bytes
            or type(stderr_bytes) is not bytes
        ):
            raise ValueError(
                "stdout/stderr evidence must be exact bytes"
            )

        if (
            len(stdout_bytes) > MAX_STREAM_BYTES
            or len(stderr_bytes) > MAX_STREAM_BYTES
        ):
            raise ValueError(
                "stream evidence exceeds size limit"
            )

        report = _loads(report_bytes)

        if (
            _canonical(report).encode("utf-8", "strict")
            != report_bytes
        ):
            raise ValueError(
                "report is not canonical FRONTIER-CANON-1"
            )

        if type(report) is not dict or set(report) != ROOT_KEYS:
            raise ValueError("report root schema mismatch")

        if report["schema"] != REPORT_SCHEMA:
            raise ValueError("unknown report schema")

        if (
            type(report["run_id"]) is not str
            or RUN_ID_RE.fullmatch(report["run_id"]) is None
        ):
            raise ValueError("invalid run_id")

        _check_timestamp(report["timestamp"])

        execution = report["execution"]

        if (
            type(execution) is not dict
            or set(execution) != {
                "exit_code",
                "outcome",
                "status",
            }
        ):
            raise ValueError("execution schema mismatch")

        code = execution["exit_code"]

        if (
            type(code) is not int
            or not -(2**31) <= code <= (2**32 - 1)
        ):
            raise ValueError("invalid process exit code")

        expected_outcome = (
            "EXITED_ZERO"
            if code == 0
            else "EXITED_NONZERO"
        )

        if execution["outcome"] != expected_outcome:
            raise ValueError(
                "execution outcome does not match exit code"
            )

        if type(execution["status"]) is not str:
            raise ValueError(
                "execution.status must be an exact string"
            )

        streams = report["streams"]

        if (
            type(streams) is not dict
            or set(streams) != {"stdout", "stderr"}
        ):
            raise ValueError("streams schema mismatch")

        for name, raw in (
            ("stdout", stdout_bytes),
            ("stderr", stderr_bytes),
        ):
            entry = streams[name]

            if (
                type(entry) is not dict
                or set(entry) != {"sha256", "length_bytes"}
            ):
                raise ValueError(
                    f"{name} stream schema mismatch"
                )

            digest = entry["sha256"]

            if (
                type(digest) is not str
                or HASH_RE.fullmatch(digest) is None
            ):
                raise ValueError(
                    f"{name} SHA-256 format invalid"
                )

            if digest != hashlib.sha256(raw).hexdigest():
                raise ValueError(
                    f"{name} hash does not match supplied raw bytes"
                )

            if (
                type(entry["length_bytes"]) is not int
                or entry["length_bytes"] != len(raw)
            ):
                raise ValueError(
                    f"{name} length does not match supplied raw bytes"
                )

        metrics = report["resource_usage"]

        if type(metrics) is not dict:
            raise ValueError(
                "resource_usage must be an exact object"
            )

        for key, value in metrics.items():
            if (
                type(key) is not str
                or key not in RESOURCE_KEYS
                or type(value) is not int
                or value < 0
            ):
                raise ValueError(
                    "resource_usage contains invalid metric"
                )

        isolation = report["isolation"]

        if (
            type(isolation) is not dict
            or set(isolation) != {
                "status",
                "evidence_artifact_ids",
            }
        ):
            raise ValueError("isolation schema mismatch")

        if (
            isolation["status"] != "NOT_ATTESTED"
            or isolation["evidence_artifact_ids"] != []
        ):
            raise ValueError(
                "isolation claim exceeds independently verified evidence"
            )

        correctness = report["correctness"]

        if (
            type(correctness) is not dict
            or set(correctness) != {"status"}
            or correctness["status"] != "NOT_EVALUATED"
        ):
            raise ValueError(
                "execution report cannot certify program correctness"
            )

        _check_worker_payload(report["worker_payload"])

        _check_containment(
            report["containment"],
            execution["status"],
        )

        return {
            "schema": "FRONTIER-STRUCTURAL-VERIFICATION-2",
            "status": "STRUCTURAL_PASS",
            "trust_status": "UNAUTHENTICATED",
            "verification_scope": (
                "REPORT_SCHEMA_STREAM_BINDING_AND_"
                "REPORTED_CONTAINMENT_INVARIANTS"
            ),
            "report_sha256": hashlib.sha256(
                report_bytes
            ).hexdigest(),
            "report_artifact_id": _report_artifact_id(
                report_bytes
            ),
            "checks": [
                "canonical_encoding",
                "duplicate_key_rejection",
                "exact_report_schema",
                "execution_semantics",
                "stdout_raw_byte_binding",
                "stderr_raw_byte_binding",
                "resource_metric_schema",
                "isolation_not_overclaimed",
                "correctness_not_overclaimed",
                "worker_payload_schema",
                "containment_invariants",
            ],
            "limitations": [
                "does_not_authenticate_supervisor_identity",
                "does_not_prove_os_isolation",
                "does_not_prove_process_observation_origin",
                "does_not_prove_cgroup_empty_observation_origin",
                "does_not_prove_cgroup_kill_execution",
                "does_not_prove_program_correctness",
            ],
        }

    except Exception as exc:
        return {
            "schema": "FRONTIER-STRUCTURAL-VERIFICATION-2",
            "status": "REJECTED",
            "trust_status": "UNAUTHENTICATED",
            "verification_scope": (
                "REPORT_SCHEMA_STREAM_BINDING_AND_"
                "REPORTED_CONTAINMENT_INVARIANTS"
            ),
            "reason": f"{type(exc).__name__}: {exc}",
        }
