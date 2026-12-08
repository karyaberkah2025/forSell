from __future__ import annotations

from decimal import Decimal
from fractions import Fraction
import tempfile
import unittest
from pathlib import Path

from engine.artifact_store import ContentAddressedArtifactStore, canonicalize_to_bytes
from engine.clinical_pharmacy_methods import (
    ClinicalPharmacyMethodError,
    diagnostic_accuracy_2x2,
    one_compartment_iv_bolus,
)
from engine.experiment_runner import ArtifactReference, ExperimentRequest, ExperimentRunner
from engine.graph_memory import GraphMemory


class DiagnosticAccuracyTests(unittest.TestCase):
    def test_metrics_are_exact_and_keep_reference_standard_scope(self):
        result = diagnostic_accuracy_2x2({
            "true_positive": 90,
            "false_positive": 10,
            "false_negative": 10,
            "true_negative": 90,
        })
        self.assertEqual(result["sensitivity"], Fraction(9, 10))
        self.assertEqual(result["specificity"], Fraction(9, 10))
        self.assertEqual(result["positive_predictive_value"], Fraction(9, 10))
        self.assertEqual(result["negative_predictive_value"], Fraction(9, 10))
        self.assertEqual(result["positive_likelihood_ratio"], Fraction(9))
        self.assertEqual(result["negative_likelihood_ratio"], Fraction(1, 9))
        self.assertTrue(result["exact"])
        self.assertIn("does not diagnose", result["limitations"][2])

    def test_zero_denominators_are_explicitly_undefined(self):
        # Sensitivity is defined as 0/5 = 0 here; PPV is undefined because
        # there are no positive test results, and LR+ is undefined because
        # the false-positive rate is zero.
        result = diagnostic_accuracy_2x2({
            "true_positive": 0,
            "false_positive": 0,
            "false_negative": 5,
            "true_negative": 10,
        })
        self.assertEqual(result["sensitivity"], Fraction(0, 1))
        self.assertIsNone(result["positive_predictive_value"])
        self.assertIsNone(result["positive_likelihood_ratio"])

        # With no reference-positive observations, the sensitivity denominator
        # itself is zero and the metric must be undefined rather than fabricated.
        no_reference_positives = diagnostic_accuracy_2x2({
            "true_positive": 0,
            "false_positive": 5,
            "false_negative": 0,
            "true_negative": 10,
        })
        self.assertIsNone(no_reference_positives["sensitivity"])
        self.assertEqual(no_reference_positives["positive_predictive_value"], Fraction(0, 1))

    def test_rejects_boolean_counts_and_empty_table(self):
        with self.assertRaises(ClinicalPharmacyMethodError):
            diagnostic_accuracy_2x2({
                "true_positive": True, "false_positive": 0,
                "false_negative": 0, "true_negative": 1,
            })
        with self.assertRaises(ClinicalPharmacyMethodError):
            diagnostic_accuracy_2x2({
                "true_positive": 0, "false_positive": 0,
                "false_negative": 0, "true_negative": 0,
            })


class PharmacokineticModelTests(unittest.TestCase):
    def test_iv_bolus_model_matches_closed_form_values(self):
        result = one_compartment_iv_bolus({
            "dose_mg": "100",
            "volume_distribution_L": "10",
            "clearance_L_per_hour": "1",
            "time_hours": "2",
        })
        self.assertEqual(result["elimination_rate_per_hour"], Decimal("0.1"))
        self.assertEqual(result["initial_concentration_mg_per_L"], Decimal("10"))
        self.assertAlmostEqual(
            float(result["concentration_at_time_mg_per_L"]),
            10 * (2.718281828459045 ** -0.2),
            places=12,
        )
        self.assertEqual(result["auc_zero_to_infinity_mg_hour_per_L"], Decimal("100"))
        self.assertAlmostEqual(float(result["elimination_half_life_hours"]), 6.9314718056, places=9)
        self.assertEqual(result["model"], "one_compartment_iv_bolus_first_order_elimination")

    def test_rejects_nonpositive_parameters_and_unknown_fields(self):
        payload = {
            "dose_mg": "100",
            "volume_distribution_L": "10",
            "clearance_L_per_hour": "1",
            "time_hours": "2",
        }
        invalid = dict(payload, clearance_L_per_hour="0")
        with self.assertRaises(ClinicalPharmacyMethodError):
            one_compartment_iv_bolus(invalid)
        invalid = dict(payload, patient_name="not-accepted")
        with self.assertRaises(ClinicalPharmacyMethodError):
            one_compartment_iv_bolus(invalid)


class IsolatedRegistryIntegrationTests(unittest.TestCase):
    def test_clinical_and_pharmacy_methods_execute_in_isolated_worker_and_graph(self):
        jobs = (
            (
                "clinical.diagnostic_accuracy_2x2.v1",
                {
                    "true_positive": 90, "false_positive": 10,
                    "false_negative": 10, "true_negative": 90,
                },
                "sensitivity",
                Fraction(9, 10),
            ),
            (
                "pharmacy.one_compartment_iv_bolus.v1",
                {
                    "dose_mg": "100", "volume_distribution_L": "10",
                    "clearance_L_per_hour": "1", "time_hours": "2",
                },
                "auc_zero_to_infinity_mg_hour_per_L",
                Decimal("100"),
            ),
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with ContentAddressedArtifactStore(root / "artifacts") as store:
                memory = GraphMemory(root / "graph.sqlite3")
                try:
                    runner = ExperimentRunner(store, memory)
                    for method, payload, field, expected in jobs:
                        input_id = store.put(
                            "experiment.input", canonicalize_to_bytes(payload)
                        )
                        execution = runner.run(ExperimentRequest(
                            name="isolated cross-domain research",
                            method=method,
                            inputs=(ArtifactReference("experiment.input", input_id),),
                            parameters={},
                        ))
                        self.assertEqual(execution.status, "succeeded", execution.error)
                        self.assertEqual(execution.result[field], expected)
                        receipt = store.get("experiment.execution", execution.execution_artifact_id)
                        self.assertTrue(receipt["worker_isolation"]["isolated"])
                        self.assertTrue(execution.graph_persisted, execution.graph_error)
                    self.assertEqual(memory.verify_event_chain(), ())
                finally:
                    memory.close()


if __name__ == "__main__":
    unittest.main()
