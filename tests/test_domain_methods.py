from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from engine.artifact_store import ContentAddressedArtifactStore, canonicalize_to_bytes
from engine.bioinformatics_methods import BioinformaticsMethodError, translate_cds
from engine.chemistry_methods import ChemistryMethodError, balance_reaction
from engine.experiment_runner import ArtifactReference, ExperimentRequest, ExperimentRunner
from engine.graph_memory import GraphMemory


class ExactStoichiometryTests(unittest.TestCase):
    def test_balances_water_formation_and_rechecks_every_element(self):
        result = balance_reaction({
            "reactants": [
                {"formula": "H2", "composition": {"H": 2}},
                {"formula": "O2", "composition": {"O": 2}},
            ],
            "products": [
                {"formula": "H2O", "composition": {"H": 2, "O": 1}},
            ],
        })
        self.assertTrue(result["balanced"])
        self.assertEqual(result["equation"], "2 H2 + O2 -> 2 H2O")
        self.assertEqual(result["reactant_coefficients"], [2, 1])
        self.assertEqual(result["product_coefficients"], [2])
        self.assertEqual(result["element_atom_totals"], {
            "H": {"reactants": 4, "products": 4},
            "O": {"reactants": 2, "products": 2},
        })

    def test_balances_iron_oxide_formation_with_exact_minimal_coefficients(self):
        result = balance_reaction({
            "reactants": [
                {"formula": "Fe", "composition": {"Fe": 1}},
                {"formula": "O2", "composition": {"O": 2}},
            ],
            "products": [
                {"formula": "Fe2O3", "composition": {"Fe": 2, "O": 3}},
            ],
        })
        self.assertEqual(result["equation"], "4 Fe + 3 O2 -> 2 Fe2O3")

    def test_rejects_ambiguous_non_unique_or_non_positive_balances(self):
        ambiguous = {
            "reactants": [
                {"formula": "H2-a", "composition": {"H": 2}},
                {"formula": "H2-b", "composition": {"H": 2}},
            ],
            "products": [
                {"formula": "H2", "composition": {"H": 2}},
            ],
        }
        impossible = {
            "reactants": [{"formula": "H2", "composition": {"H": 2}}],
            "products": [{"formula": "O2", "composition": {"O": 2}}],
        }
        with self.assertRaises(ChemistryMethodError):
            balance_reaction(ambiguous)
        with self.assertRaises(ChemistryMethodError):
            balance_reaction(impossible)

    def test_rejects_malformed_composition_and_oversized_atom_counts(self):
        with self.assertRaises(ChemistryMethodError):
            balance_reaction({
                "reactants": [{"formula": "H2", "composition": {"hydrogen": 2}}],
                "products": [{"formula": "H2", "composition": {"H": 2}}],
            })
        with self.assertRaises(ChemistryMethodError):
            balance_reaction({
                "reactants": [{"formula": "H", "composition": {"H": 1_000_001}}],
                "products": [{"formula": "H2", "composition": {"H": 2}}],
            })


class CodingSequenceTranslationTests(unittest.TestCase):
    def test_translates_standard_cds_and_reports_terminal_stop_separately(self):
        result = translate_cds({"sequence": "ATGGCTTAA"})
        self.assertEqual(result["protein_sequence"], "MA")
        self.assertEqual(result["protein_length"], 2)
        self.assertEqual(result["terminal_stop_codon"], "TAA")
        self.assertEqual(result["genetic_code"], 1)

    def test_optional_reading_frame_and_missing_start_stop_controls(self):
        result = translate_cds({
            "sequence": "AATGGCTTAA",
            "frame": 1,
            "require_start": True,
            "require_terminal_stop": True,
        })
        self.assertEqual(result["protein_sequence"], "MA")
        with self.assertRaises(BioinformaticsMethodError):
            translate_cds({"sequence": "ATGGCTTAA", "frame": 1})

    def test_rejects_internal_stop_ambiguous_bases_and_incomplete_codons(self):
        for sequence in ("ATGTAGGCTTAA", "ATGGCNTAA", "ATGGCTTA"):
            with self.subTest(sequence=sequence):
                with self.assertRaises(BioinformaticsMethodError):
                    translate_cds({"sequence": sequence})


class DomainMethodRunnerTests(unittest.TestCase):
    def test_chemistry_and_bioinformatics_methods_use_the_isolated_registry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with ContentAddressedArtifactStore(root / "artifacts") as store:
                memory = GraphMemory(root / "graph.sqlite3")
                try:
                    runner = ExperimentRunner(store, memory)
                    jobs = (
                        (
                            "chemistry.balance_reaction.v1",
                            {
                                "reactants": [
                                    {"formula": "H2", "composition": {"H": 2}},
                                    {"formula": "O2", "composition": {"O": 2}},
                                ],
                                "products": [
                                    {"formula": "H2O", "composition": {"H": 2, "O": 1}},
                                ],
                            },
                            "equation",
                            "2 H2 + O2 -> 2 H2O",
                        ),
                        (
                            "bioinformatics.translate_cds.v1",
                            {"sequence": "ATGGCTTAA"},
                            "protein_sequence",
                            "MA",
                        ),
                    )
                    for method, payload, field, expected in jobs:
                        input_id = store.put(
                            "experiment.input", canonicalize_to_bytes(payload)
                        )
                        execution = runner.run(ExperimentRequest(
                            name="isolated domain research",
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
