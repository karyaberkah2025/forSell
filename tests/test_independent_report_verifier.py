import hashlib
import unittest

from verification import independent_report_verifier as verifier


def make_report(stdout=b"worker-output", stderr=b""):
    return {
        "schema": verifier.REPORT_SCHEMA,
        "run_id": "run-001",
        "timestamp": "2026-12-05T00:00:00Z",
        "execution": {
            "exit_code": 0,
            "outcome": "EXITED_ZERO",
            "status": "EXITED",
        },
        "streams": {
            "stdout": {
                "sha256": hashlib.sha256(stdout).hexdigest(),
                "length_bytes": len(stdout),
            },
            "stderr": {
                "sha256": hashlib.sha256(stderr).hexdigest(),
                "length_bytes": len(stderr),
            },
        },
        "resource_usage": {"memory_bytes": 1024, "cpu_time_ms": 12},
        "isolation": {"status": "NOT_ATTESTED", "evidence_artifact_ids": []},
        "correctness": {"status": "NOT_EVALUATED"},
        "worker_payload": {"result": "candidate"},
        "containment": {
            "termination_verified": True,
            "cgroup_removed": True,
            "cleanup_error": None,
            "orphan_cgroup_path": None,
            "resource_usage_error": None,
            "workspace_cleanup_error": None,
        },
    }


def encode(report):
    return verifier._canonical(report).encode("utf-8")


class IndependentReportVerifierTests(unittest.TestCase):
    def test_valid_report_passes_only_structural_scope(self):
        stdout, stderr = b"worker-output", b""
        result = verifier.verify_supervisor_report(
            encode(make_report(stdout, stderr)), stdout, stderr
        )
        self.assertEqual(result["status"], "STRUCTURAL_PASS")
        self.assertEqual(result["trust_status"], "UNAUTHENTICATED")
        self.assertIn("stdout_raw_byte_binding", result["checks"])
        self.assertIn("does_not_prove_os_isolation", result["limitations"])

    def test_stdout_mismatch_is_rejected(self):
        report = encode(make_report())
        result = verifier.verify_supervisor_report(report, b"tampered", b"")
        self.assertEqual(result["status"], "REJECTED")
        self.assertIn("stdout hash", result["reason"])

    def test_noncanonical_json_is_rejected(self):
        import json
        report = json.dumps(make_report(), indent=2).encode()
        result = verifier.verify_supervisor_report(report, b"worker-output", b"")
        self.assertEqual(result["status"], "REJECTED")
        self.assertIn("not canonical", result["reason"])

    def test_duplicate_json_keys_are_rejected(self):
        raw = b'{"schema":"wrong","schema":"wrong"}'
        result = verifier.verify_supervisor_report(raw, b"", b"")
        self.assertEqual(result["status"], "REJECTED")
        self.assertIn("duplicate object key", result["reason"])

    def test_isolation_claim_cannot_be_promoted_to_attested(self):
        report = make_report()
        report["isolation"]["status"] = "PASS"
        result = verifier.verify_supervisor_report(encode(report), b"worker-output", b"")
        self.assertEqual(result["status"], "REJECTED")
        self.assertIn("isolation claim exceeds", result["reason"])

    def test_correctness_claim_cannot_be_promoted(self):
        report = make_report()
        report["correctness"]["status"] = "PASS"
        result = verifier.verify_supervisor_report(encode(report), b"worker-output", b"")
        self.assertEqual(result["status"], "REJECTED")
        self.assertIn("cannot certify program correctness", result["reason"])

    def test_removed_cgroup_requires_verified_termination(self):
        report = make_report()
        report["containment"]["termination_verified"] = False
        result = verifier.verify_supervisor_report(encode(report), b"worker-output", b"")
        self.assertEqual(result["status"], "REJECTED")
        self.assertIn("cgroup removed without verified termination", result["reason"])

    def test_worker_payload_cannot_override_reserved_fields(self):
        report = make_report()
        report["worker_payload"] = {"exit_code": 0}
        result = verifier.verify_supervisor_report(encode(report), b"worker-output", b"")
        self.assertEqual(result["status"], "REJECTED")
        self.assertIn("reserved or invalid keys", result["reason"])

    def test_canonical_encoder_rejects_floats(self):
        with self.assertRaises(ValueError):
            verifier._canonical({"unsafe": 0.1})


if __name__ == "__main__":
    unittest.main()
