from __future__ import annotations

from decimal import Decimal
from fractions import Fraction
import hashlib
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from engine.artifact_store import ContentAddressedArtifactStore, canonicalize_to_bytes
from engine.exact_math import (
    MAX_DECIMAL_PRECISION,
    ExactMathError,
    Lean4MathlibBackend,
    calculate_decimal,
    create_polynomial_identity_certificate,
    evaluate_rational,
    render_lean4_polynomial_theorem,
    verify_polynomial_identity_certificate,
    verify_lean_execution_receipt,
)
from engine.experiment_runner import (
    ArtifactReference,
    ExperimentRequest,
    ExperimentRunner,
    decode_experiment_result,
    experiment_result_to_json,
)
from engine.graph_memory import GraphMemory


def constant(value: str) -> dict:
    return {"op": "const", "value": value}


def variable(name: str) -> dict:
    return {"op": "var", "name": name}


def binary(operation: str, left: dict, right: dict) -> dict:
    return {"op": operation, "args": [left, right]}


class ExactRationalTests(unittest.TestCase):
    def test_exact_fraction_arithmetic_never_passes_through_binary_float(self):
        expression = binary(
            "add",
            constant("1/3"),
            constant("1/6"),
        )
        result = evaluate_rational(expression)
        self.assertEqual(result, Fraction(1, 2))
        self.assertEqual(result.numerator, 1)
        self.assertEqual(result.denominator, 2)

    def test_exact_variable_substitution_and_negative_integer_power(self):
        expression = binary(
            "pow",
            variable("x"),
            constant("-2"),
        )
        self.assertEqual(
            evaluate_rational(expression, {"x": "3/2"}),
            Fraction(4, 9),
        )

    def test_rational_division_by_zero_is_rejected(self):
        with self.assertRaises(ExactMathError):
            evaluate_rational(binary("div", constant("1"), constant("0")))

    def test_rational_parser_rejects_unknown_or_malformed_nodes(self):
        with self.assertRaises(ExactMathError):
            evaluate_rational({"op": [], "value": "1"})
        with self.assertRaises(ExactMathError):
            evaluate_rational({"op": "add", "args": [constant("1")]})
        with self.assertRaises(ExactMathError):
            evaluate_rational({"op": "var", "name": "x; theorem bad := by sorry"})

    def test_rational_growth_is_bounded(self):
        enormous = str(2 ** 14_000)
        with self.assertRaises(ExactMathError):
            evaluate_rational(constant(enormous))


class ArbitraryPrecisionDecimalTests(unittest.TestCase):
    def test_pi_is_computed_to_one_hundred_decimal_digits(self):
        result = calculate_decimal("pi", precision=100)
        expected_prefix = (
            "3.141592653589793238462643383279502884197169399375105820974944592307"
        )
        self.assertTrue(str(result).startswith(expected_prefix), str(result))
        self.assertEqual(len(str(result).replace(".", "")), 100)

    def test_square_root_uses_declared_high_precision_context(self):
        result = calculate_decimal("sqrt", ["2"], precision=100)
        self.assertTrue(
            str(result).startswith(
                "1.414213562373095048801688724209698078569671875376948073176679737990"
            ),
            str(result),
        )
        self.assertEqual(len(str(result).replace(".", "")), 100)

    def test_decimal_division_records_rounding_and_precision(self):
        from engine.exact_math import decimal_result

        result = decimal_result(
            "div", ["1", "7"], precision=80, rounding="ROUND_HALF_EVEN"
        )
        self.assertIsInstance(result["value"], Decimal)
        self.assertEqual(result["precision"], 80)
        self.assertEqual(result["rounding"], "ROUND_HALF_EVEN")
        self.assertTrue(str(result["value"]).startswith("0.142857142857142857142857"))

    def test_decimal_domain_errors_and_precision_budgets_fail_closed(self):
        with self.assertRaises(ExactMathError):
            calculate_decimal("sqrt", ["-1"], precision=50)
        with self.assertRaises(ExactMathError):
            calculate_decimal("ln", ["0"], precision=50)
        with self.assertRaises(ExactMathError):
            calculate_decimal("div", ["1", "0"], precision=50)
        with self.assertRaises(ExactMathError):
            calculate_decimal("pi", precision=13_001)
        with self.assertRaises(ExactMathError):
            calculate_decimal("add", [0.1, "0.2"], precision=50)

    def test_decimal_precision_ceiling_matches_rational_bit_budget_number(self):
        self.assertEqual(MAX_DECIMAL_PRECISION, 13_000)
        result = calculate_decimal("pi", precision=MAX_DECIMAL_PRECISION)
        significant_digits = len(result.as_tuple().digits)
        self.assertEqual(significant_digits, 13_000)
        with self.assertRaises(ExactMathError):
            calculate_decimal("pi", precision=13_001)

    def test_chudnovsky_pi_and_decimal_results_are_not_float_values(self):
        from engine.experiment_runner import encode_experiment_result

        result = calculate_decimal("pi", precision=80)
        encoded = encode_experiment_result({"pi": result})
        self.assertIn("decimal", encoded["value"]["items"][0][1]["kind"])
        self.assertIsInstance(result, Decimal)


class PolynomialCertificateTests(unittest.TestCase):
    def setUp(self):
        x = variable("x")
        one = constant("1")
        two = constant("2")
        self.left = binary(
            "add",
            binary("add", binary("mul", x, x), binary("mul", two, x)),
            one,
        )
        self.right = binary(
            "pow",
            binary("add", x, one),
            constant("2"),
        )

    def test_exact_polynomial_identity_produces_reproducible_certificate(self):
        first = create_polynomial_identity_certificate(self.left, self.right)
        second = create_polynomial_identity_certificate(self.left, self.right)
        self.assertTrue(first["identity"])
        self.assertEqual(first["status"], "proved_by_exact_normalization")
        self.assertEqual(first, second)
        self.assertTrue(verify_polynomial_identity_certificate(
            self.left, self.right, first
        ))

    def test_certificate_tampering_is_rejected(self):
        certificate = create_polynomial_identity_certificate(self.left, self.right)
        tampered = dict(certificate)
        tampered["identity"] = False
        self.assertFalse(verify_polynomial_identity_certificate(
            self.left, self.right, tampered
        ))
        tampered = dict(certificate)
        tampered["normalization_digest"] = "0" * 64
        self.assertFalse(verify_polynomial_identity_certificate(
            self.left, self.right, tampered
        ))

    def test_non_identity_is_never_reported_as_proved(self):
        wrong = binary("add", self.right, constant("1"))
        certificate = create_polynomial_identity_certificate(self.left, wrong)
        self.assertFalse(certificate["identity"])
        self.assertEqual(certificate["status"], "not_proved")
        self.assertFalse(verify_polynomial_identity_certificate(
            self.left, wrong, certificate
        ))

    def test_polynomial_division_is_limited_to_nonzero_rational_constants(self):
        expression = binary("div", variable("x"), variable("x"))
        with self.assertRaises(ExactMathError):
            create_polynomial_identity_certificate(expression, constant("1"))

    def test_polynomial_explosion_is_bounded(self):
        x = variable("x")
        # The polynomial degree limit prevents unbounded expression growth.
        expression = x
        for _ in range(8):
            expression = binary("pow", expression, constant("2"))
        with self.assertRaises(ExactMathError):
            create_polynomial_identity_certificate(expression, constant("0"))


class Lean4AdapterTests(unittest.TestCase):
    def test_lean_theorem_is_generated_from_safe_ast_not_user_source(self):
        left = binary("mul", variable("customer_variable"), constant("2/3"))
        right = binary("div", binary("mul", constant("2"), variable("customer_variable")),
                       constant("3"))
        source = render_lean4_polynomial_theorem(left, right)
        self.assertTrue(source.startswith("import Mathlib\n"))
        self.assertIn("forsell_v0 : ℚ", source)
        self.assertIn(" := by\n  ring\n", source)
        self.assertNotIn("customer_variable", source)
        self.assertNotIn("sorry", source)
        self.assertNotIn("eval", source)

    def test_lean_adapter_reports_missing_toolchain_without_claiming_proof(self):
        timeout_seconds = 20 if os.environ.get("FORESELL_REQUIRE_LEAN") == "1" else 2
        backend = Lean4MathlibBackend(timeout_seconds=timeout_seconds)
        result = backend.verify(
            binary("add", variable("x"), constant("1")),
            binary("add", constant("1"), variable("x")),
        )
        if os.environ.get("FORESELL_REQUIRE_LEAN") == "1":
            self.assertEqual(result["status"], "proved", result)
            self.assertTrue(result["proved"])
            execution_receipt = result["execution_receipt"]
            self.assertEqual(
                execution_receipt["schema"], "FORESELL-LEAN-EXECUTION-RECEIPT-1"
            )
            self.assertEqual(
                execution_receipt["generated_source_sha256"], result["source_digest"]
            )
            self.assertEqual(execution_receipt["lean_version"], result["version"])
            self.assertTrue(execution_receipt["kernel_checked"])
            self.assertFalse(execution_receipt["kernel_enforced_sandbox"])
            self.assertEqual(len(execution_receipt["receipt_sha256"]), 64)
            receipt_payload = {
                key: value for key, value in execution_receipt.items()
                if key != "receipt_sha256"
            }
            self.assertEqual(
                execution_receipt["receipt_sha256"],
                hashlib.sha256(canonicalize_to_bytes(receipt_payload)).hexdigest(),
            )
            self.assertTrue(
                verify_lean_execution_receipt(
                    execution_receipt,
                    expected_source_digest=result["source_digest"],
                )
            )
            tampered_receipt = dict(execution_receipt)
            tampered_receipt["stdout_sha256"] = "0" * 64
            self.assertFalse(verify_lean_execution_receipt(tampered_receipt))
            self.assertFalse(verify_lean_execution_receipt([]))
        elif shutil.which("lean") is None:
            self.assertEqual(result["status"], "backend_unavailable")
            self.assertFalse(result["proved"])
        else:
            self.assertIn(result["status"], {"proved", "rejected", "backend_error",
                                             "unsupported_toolchain", "timed_out"})
            self.assertIs(type(result["proved"]), bool)


class ExperimentRunnerExactMathTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.store = ContentAddressedArtifactStore(root / "artifacts")
        self.graph = GraphMemory(root / "memory.sqlite3")
        self.runner = ExperimentRunner(self.store, self.graph)

    def tearDown(self):
        self.graph.close()
        self.store.close()
        self.temp.cleanup()

    def run_method(self, method, payload, parameters=None):
        artifact_id = self.store.put(
            "experiment.input", canonicalize_to_bytes(payload)
        )
        request = ExperimentRequest(
            name="exact math integration test",
            method=method,
            inputs=(ArtifactReference("experiment.input", artifact_id),),
            parameters=parameters or {},
        )
        return self.runner.run(request)

    def test_exact_rational_is_registered_persisted_and_round_trips(self):
        execution = self.run_method(
            "math.exact_rational.v1",
            {"expression": binary("add", constant("1/3"), constant("1/6"))},
        )
        self.assertEqual(execution.status, "succeeded", execution.error)
        self.assertEqual(execution.result["value"], Fraction(1, 2))
        artifact = decode_experiment_result(
            self.store.get("experiment.result", execution.result_artifact_id)
        )
        self.assertEqual(artifact["value"], Fraction(1, 2))
        self.assertTrue(execution.graph_persisted, execution.graph_error)

    def test_high_precision_decimal_is_registered_persisted_and_round_trips(self):
        execution = self.run_method(
            "math.decimal.high_precision.v1",
            {"values": [{"$decimal": "0.1"}, {"$decimal": "0.2"}]},
            {"operation": "add", "precision": 100},
        )
        self.assertEqual(execution.status, "succeeded", execution.error)
        self.assertEqual(execution.result["value"], Decimal("0.3"))
        artifact = decode_experiment_result(
            self.store.get("experiment.result", execution.result_artifact_id)
        )
        self.assertEqual(artifact["value"], Decimal("0.3"))
        json_value = experiment_result_to_json(execution.result)
        self.assertEqual(json_value["value"], {"$decimal": "0.3"})

    def test_polynomial_proof_and_independent_certificate_verification_methods(self):
        left = binary(
            "add",
            binary("mul", variable("x"), variable("x")),
            binary("mul", constant("2"), variable("x")),
        )
        left = binary("add", left, constant("1"))
        right = binary("pow", binary("add", variable("x"), constant("1")), constant("2"))
        proof_run = self.run_method(
            "math.proof.polynomial_identity.v1",
            {"left": left, "right": right},
        )
        self.assertEqual(proof_run.status, "succeeded", proof_run.error)
        self.assertTrue(proof_run.result["identity"])
        verified_run = self.run_method(
            "math.proof.verify_certificate.v1",
            {
                "left": left,
                "right": right,
                "certificate": proof_run.result,
            },
        )
        self.assertEqual(verified_run.status, "succeeded", verified_run.error)
        self.assertTrue(verified_run.result["verified"])

    def test_lean_backend_is_a_registered_managed_proof_capability(self):
        left = binary("add", variable("x"), constant("1"))
        right = binary("add", constant("1"), variable("x"))
        execution = self.run_method(
            "math.proof.lean4_mathlib.v1", {"left": left, "right": right}
        )
        self.assertEqual(execution.status, "succeeded", execution.error)
        self.assertIn(
            execution.result["status"],
            {"backend_unavailable", "proved", "rejected", "backend_error",
             "unsupported_toolchain", "timed_out"},
        )
        receipt = self.store.get("experiment.execution", execution.execution_artifact_id)
        self.assertEqual(
            receipt["worker_isolation"]["profile"], "managed_external_proof_process"
        )
        self.assertFalse(receipt["worker_isolation"]["isolated"])
        self.assertEqual(
            receipt["worker_isolation"]["profile"],
            "managed_external_proof_process",
        )
        if "execution_supervision" in execution.result:
            if "execution_receipt" in execution.result:
                execution_receipt = execution.result["execution_receipt"]
                self.assertEqual(
                    execution_receipt["schema"], "FORESELL-LEAN-EXECUTION-RECEIPT-1"
                )
                self.assertEqual(
                    execution_receipt["generated_source_sha256"],
                    execution.result["source_digest"],
                )
                self.assertFalse(execution_receipt["kernel_enforced_sandbox"])
            elif os.environ.get("FORESELL_REQUIRE_LEAN") == "1":
                self.fail("required Lean execution did not produce an immutable receipt")
            self.assertEqual(
                execution.result["execution_supervision"]["profile"],
                "lean-process-group-bounded-output-v1",
            )
            self.assertFalse(execution.result["execution_supervision"]["kernel_enforced"])
            self.assertFalse(execution.result["execution_supervision"]["filesystem_isolation"])
            self.assertFalse(execution.result["execution_supervision"]["network_isolation"])
            self.assertFalse(execution.result["execution_supervision"]["cgroup_limits_enforced"])
        else:
            self.assertEqual(execution.result["status"], "backend_unavailable")
        self.assertEqual(
            receipt["execution_policy"],
            "managed_external_lean_proof_process_generated_ast_no_shell_timeout",
        )
        if os.environ.get("FORESELL_REQUIRE_LEAN") == "1":
            self.assertEqual(execution.result["status"], "proved", execution.result)
            self.assertTrue(execution.result["proved"])
            self.assertEqual(execution.result["tool_mode"], "lake_env_lean")
        elif execution.result["status"] != "proved":
            self.assertFalse(execution.result["proved"])

    def test_unknown_proof_or_arbitrary_code_method_remains_blocked(self):
        execution = self.run_method(
            "lean.execute_source.v1",
            {"source": "theorem bad : False := by sorry"},
        )
        self.assertEqual(execution.status, "failed")
        self.assertIn("arbitrary imports", execution.error["message"])


if __name__ == "__main__":
    unittest.main()
