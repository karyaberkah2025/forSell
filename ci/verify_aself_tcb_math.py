#!/usr/bin/env python3
"""Real deployment acceptance for polynomial verification inside aSelf Lane P.

This command intentionally has no host-process fallback. It runs the same
polynomial worker used by production CEGIS through LanePExecutor, then checks
the returned certificate independently in the host supervisor.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile

from engine.artifact_store import ContentAddressedArtifactStore, canonicalize_to_bytes, parse_json_strict
from engine.exact_math import verify_polynomial_identity_certificate
from engine.lane_p import LanePExecutor


def _node(op: str, value=None, *args):
    if op == "const":
        return {"op": op, "value": value}
    if op == "var":
        return {"op": op, "name": value}
    return {"op": op, "args": list(args)}


def run_acceptance() -> dict:
    if os.environ.get("FORESELL_REQUIRE_TCB_MATH") != "1":
        raise RuntimeError(
            "set FORESELL_REQUIRE_TCB_MATH=1; host-only execution is not an acceptance path"
        )

    x = _node("var", "x")
    two = _node("const", 2)
    left = _node(
        "add", None,
        _node("mul", None, x, x),
        _node("mul", None, two, x),
    )
    right = _node(
        "mul", None,
        x,
        _node("add", None, x, two),
    )
    source_path = Path(__file__).resolve().parents[1] / "engine" / "polynomial_tcb_worker.py"
    source = source_path.read_text(encoding="utf-8")

    with tempfile.TemporaryDirectory(prefix="forsell-tcb-math-") as temporary:
        store = ContentAddressedArtifactStore(Path(temporary) / "artifacts")
        try:
            job = LanePExecutor.from_host(
                store, workspace_root=Path(temporary) / "workspaces",
            ).execute(
                source,
                canonicalize_to_bytes({"left": left, "right": right}),
            )
            result = job.result
            if (
                result.execution_status != "EXITED"
                or result.exit_code != 0
                or result.timed_out
                or result.output_limit_exceeded
                or result.isolation_status != "VERIFIED"
                or result.termination_verified is not True
                or result.cgroup_removed is not True
                or result.cleanup_error is not None
                or type(result.tcb_attestation_artifact_id) is not str
                or len(result.tcb_attestation_artifact_id) != 64
            ):
                raise RuntimeError(
                    "aSelf Lane P did not return a complete attested execution: "
                    + repr({
                        "execution_status": result.execution_status,
                        "exit_code": result.exit_code,
                        "isolation_status": result.isolation_status,
                        "termination_verified": result.termination_verified,
                        "cgroup_removed": result.cgroup_removed,
                        "cleanup_error": result.cleanup_error,
                        "tcb_attestation_artifact_id": result.tcb_attestation_artifact_id,
                    })
                )

            certificate = parse_json_strict(result.stdout)
            if (
                type(certificate) is not dict
                or certificate.get("schema") != "FORESELL-POLYNOMIAL-IDENTITY-CERTIFICATE-1"
                or certificate.get("identity") is not True
                or not verify_polynomial_identity_certificate(left, right, certificate)
            ):
                raise RuntimeError("aSelf Lane P polynomial certificate failed independent verification")

            return {
                "schema": "FORESELL-ASELF-TCB-MATH-ACCEPTANCE-1",
                "status": "VERIFIED",
                "execution_location": "aSelf_TCB_Lane_P",
                "claim": "x*x + 2*x = x*(x+2) over Q",
                "proof_scope": "exact polynomial identity over the rational field Q",
                "worker_execution_status": result.execution_status,
                "worker_exit_code": result.exit_code,
                "isolation_status": result.isolation_status,
                "termination_verified": result.termination_verified,
                "cgroup_removed": result.cgroup_removed,
                "source_artifact_id": job.source_artifact_id,
                "input_artifact_id": job.input_artifact_id,
                "report_artifact_id": result.report_artifact_id,
                "verification_artifact_id": result.verification_artifact_id,
                "os_evidence_artifact_id": result.os_evidence_artifact_id,
                "tcb_attestation_artifact_id": result.tcb_attestation_artifact_id,
                "certificate_normalization_digest": certificate["normalization_digest"],
                "host_independent_certificate_check": True,
            }
        finally:
            store.close()


def main() -> int:
    try:
        report = run_acceptance()
    except Exception as exc:
        print(json.dumps({
            "schema": "FORESELL-ASELF-TCB-MATH-ACCEPTANCE-1",
            "status": "NOT_VERIFIED",
            "error_type": type(exc).__name__,
            "reason": str(exc)[:2_000],
        }, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False))
        return 1
    print(json.dumps(report, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
