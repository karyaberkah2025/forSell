from __future__ import annotations

from decimal import Decimal
from fractions import Fraction
import tempfile
import unittest
from pathlib import Path

from engine.artifact_store import ContentAddressedArtifactStore, canonicalize_to_bytes
from engine.experiment_runner import ArtifactReference, ExperimentRequest, ExperimentRunner
from engine.scientific_methods import (
    ScientificMethodError,
    clinical_binary_outcome_effect,
    dijkstra_shortest_path,
    dna_sequence_qc,
    dilution,
    exponential_growth,
    ideal_gas_law,
    molarity,
    newton_second_law,
    rational_determinant,
    rational_matrix_multiply,
    rational_solve_linear_system,
    topological_sort,
    water_balance,
)
from engine.graph_memory import GraphMemory


class ExactLinearAlgebraTests(unittest.TestCase):
    def test_rational_matrix_product_is_exact(self):
        result = rational_matrix_multiply({
            "left": [["1/2", "1"], ["2", "3"]],
            "right": [["2"], ["1/3"]],
        })
        self.assertEqual(result["matrix"], [[Fraction(4, 3)], [Fraction(5, 1)]])
        self.assertTrue(result["exact"])

    def test_rational_determinant_is_exact(self):
        result = rational_determinant({"matrix": [["1/2", "2"], ["3", "4"]]})
        self.assertEqual(result["determinant"], Fraction(-4))

    def test_exact_matrix_operations_reject_intermediate_rational_growth(self):
        large = str(1 << 7_000)
        with self.assertRaises(ScientificMethodError):
            rational_matrix_multiply({
                "left": [[large]],
                "right": [[large]],
            })
        with self.assertRaises(ScientificMethodError):
            rational_determinant({
                "matrix": [[large, "0"], ["0", large]],
            })

    def test_rational_linear_solver_verifies_zero_residual(self):
        result = rational_solve_linear_system({
            "matrix": [["2", "1"], ["1", "-1"]],
            "vector": ["5", "1"],
        })
        self.assertEqual(result["solution"], [Fraction(2), Fraction(1)])
        self.assertEqual(result["residual"], [Fraction(0), Fraction(0)])

    def test_singular_exact_system_is_rejected(self):
        with self.assertRaises(ScientificMethodError):
            rational_solve_linear_system({
                "matrix": [["1", "2"], ["2", "4"]],
                "vector": ["3", "6"],
            })


class DomainMethodTests(unittest.TestCase):
    def test_ideal_gas_law_solves_pressure_with_si_units(self):
        result = ideal_gas_law({
            "pressure_pa": "0", "volume_m3": "0.02494338785445972",
            "amount_mol": "1", "temperature_k": "300",
            "solve_for": "pressure_pa",
        })
        self.assertAlmostEqual(float(result["pressure_pa"]), 100000.0, delta=1.0)
        self.assertIn("ideal gas", result["assumptions"])

    def test_newton_second_law(self):
        result = newton_second_law({
            "mass_kg": "2", "acceleration_m_s2": "3",
            "force_n": "0", "solve_for": "force_n",
        })
        self.assertEqual(result["force_n"], Decimal(6))

    def test_chemistry_molarity_and_dilution(self):
        concentration = molarity({"amount_mol": "0.5", "volume_l": "1"})
        self.assertEqual(concentration["molarity_mol_l"], Decimal("0.5"))
        dilution_result = dilution({
            "initial_concentration_mol_l": "1",
            "initial_volume_l": "0.1",
            "final_concentration_mol_l": "0.1",
        })
        self.assertEqual(dilution_result["final_volume_l"], Decimal("1"))
        self.assertEqual(dilution_result["diluent_volume_l"], Decimal("0.9"))

    def test_biological_exponential_growth_model(self):
        result = exponential_growth({
            "initial_population": "10", "rate_per_time": "0.1", "time": "10",
        })
        self.assertAlmostEqual(float(result["predicted_population"]), 27.182818, places=5)
        self.assertIn("no carrying-capacity limit", result["assumptions"])

    def test_dna_sequence_quality_and_reverse_complement(self):
        result = dna_sequence_qc({"sequence": "acgtn"})
        self.assertEqual(result["length"], 5)
        self.assertEqual(result["ambiguous_bases"], 1)
        self.assertEqual(result["reverse_complement"], "NACGT")
        self.assertEqual(result["gc_fraction"], Decimal("0.5"))

    def test_dna_sequence_rejects_unsupported_symbols(self):
        with self.assertRaises(ScientificMethodError):
            dna_sequence_qc({"sequence": "ACGTXYZ"})

    def test_water_balance_conserves_control_volume(self):
        result = water_balance({
            "storage_start_m3": "10", "precipitation_m3": "5",
            "inflow_m3": "2", "evaporation_m3": "1",
            "outflow_m3": "4", "withdrawal_m3": "2",
        })
        self.assertEqual(result["storage_end_m3"], Decimal(10))
        self.assertEqual(result["mass_balance_residual_m3"], Decimal(0))

    def test_clinical_effects_are_descriptive_and_unadjusted(self):
        result = clinical_binary_outcome_effect({
            "treatment_events": 10, "treatment_non_events": 90,
            "control_events": 20, "control_non_events": 80,
        })
        self.assertAlmostEqual(result["risk_difference"], -0.1)
        self.assertAlmostEqual(result["risk_ratio"], 0.5)
        self.assertIn("no causal claim", result["analysis_scope"])

    def test_dijkstra_returns_shortest_weighted_path(self):
        result = dijkstra_shortest_path({
            "nodes": ["s", "a", "b", "t"],
            "edges": [
                {"source": "s", "target": "a", "weight": "1"},
                {"source": "a", "target": "t", "weight": "2"},
                {"source": "s", "target": "b", "weight": "1"},
                {"source": "b", "target": "t", "weight": "5"},
            ],
            "start": "s", "target": "t",
        })
        self.assertEqual(result["path"], ["s", "a", "t"])
        self.assertEqual(result["distance"], Decimal(3))

    def test_dijkstra_rejects_negative_weights(self):
        with self.assertRaises(ScientificMethodError):
            dijkstra_shortest_path({
                "nodes": ["a", "b"],
                "edges": [{"source": "a", "target": "b", "weight": "-1"}],
                "start": "a", "target": "b",
            })

    def test_topological_sort_and_cycle_rejection(self):
        result = topological_sort({
            "nodes": ["c", "a", "b"],
            "edges": [
                {"source": "a", "target": "b", "weight": "1"},
                {"source": "b", "target": "c", "weight": "1"},
            ],
        })
        self.assertEqual(result["order"], ["a", "b", "c"])
        with self.assertRaises(ScientificMethodError):
            topological_sort({
                "nodes": ["a", "b"],
                "edges": [
                    {"source": "a", "target": "b", "weight": "1"},
                    {"source": "b", "target": "a", "weight": "1"},
                ],
            })


class ScientificRunnerIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.store = ContentAddressedArtifactStore(root / "artifacts")
        self.graph = GraphMemory(root / "graph.sqlite3")
        self.runner = ExperimentRunner(self.store, self.graph)

    def tearDown(self):
        self.graph.close()
        self.store.close()
        self.temp.cleanup()

    def test_scientific_methods_are_registered_and_persist_provenance(self):
        self.assertIn("math.rational_solve_linear_system.v1", self.runner.methods())
        self.assertIn("physics.ideal_gas_law.v1", self.runner.methods())
        self.assertIn("chemistry.molarity.v1", self.runner.methods())
        self.assertIn("biology.exponential_growth.v1", self.runner.methods())
        self.assertIn("bioinformatics.dna_sequence_qc.v1", self.runner.methods())
        self.assertIn("environment.water_balance.v1", self.runner.methods())
        self.assertIn("clinical.binary_outcome_effect.v1", self.runner.methods())
        self.assertIn("cs.dijkstra_shortest_path.v1", self.runner.methods())
        payload = {"matrix": [["2", "1"], ["1", "-1"]], "vector": ["5", "1"]}
        artifact_id = self.store.put("experiment.input", canonicalize_to_bytes(payload))
        execution = self.runner.run(ExperimentRequest(
            name="exact scientific solver",
            method="math.rational_solve_linear_system.v1",
            inputs=(ArtifactReference("experiment.input", artifact_id),),
            parameters={},
        ))
        self.assertEqual(execution.status, "succeeded", execution.error)
        self.assertEqual(execution.result["solution"], [Fraction(2), Fraction(1)])
        self.assertTrue(execution.graph_persisted, execution.graph_error)
        self.assertEqual(self.graph.verify_event_chain(), ())
        self.assertEqual(self.graph.verify_projection(), ())


if __name__ == "__main__":
    unittest.main()
