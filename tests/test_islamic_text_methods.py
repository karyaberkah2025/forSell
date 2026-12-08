from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from engine.artifact_store import ContentAddressedArtifactStore, canonicalize_to_bytes
from engine.experiment_runner import ArtifactReference, ExperimentRequest, ExperimentRunner


class IslamicTextMethodIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = ContentAddressedArtifactStore(Path(self.temp.name) / "artifacts")
        self.runner = ExperimentRunner(self.store)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def execute(self, method, payload):
        artifact_id = self.store.put("experiment.input", canonicalize_to_bytes(payload))
        return self.runner.run(ExperimentRequest(
            name="source-bounded Islamic text analysis",
            method=method,
            inputs=(ArtifactReference("experiment.input", artifact_id),),
            parameters={},
        ))

    def test_quran_arabic_text_statistics_runs_through_experiment_runner(self):
        execution = self.execute("quran.arabic_text_statistics.v1", {
            "verse_key": "1:1",
            "arabic_text": "بِسْمِ اللَّهِ الرَّحْمَٰنِ الرَّحِيمِ",
            "source_uri": "https://api.quran.com/api/v4/verses/by_key/1:1",
            "source_edition": "Quran Foundation Arabic text API",
        })
        self.assertEqual(execution.status, "succeeded", execution.error)
        self.assertEqual(execution.result["method"], "quran.arabic_text_statistics.v1")
        self.assertEqual(execution.result["verse_key"], "1:1")
        self.assertGreater(execution.result["arabic_letter_count"], 0)
        self.assertGreater(execution.result["token_count"], 0)
        self.assertEqual(len(execution.result["raw_text_sha256"]), 64)
        self.assertEqual(
            execution.result["interpretation_status"],
            "descriptive_counts_only",
        )
        self.assertIn(
            "Numerical patterns do not establish a scientific mechanism",
            execution.result["limitations"][-1],
        )

    def test_hadith_isnad_audit_preserves_multiple_grades_without_authenticating(self):
        execution = self.execute("hadith.isnad_structure_audit.v1", {
            "collection": "Sahih al-Bukhari",
            "hadith_number": "1",
            "source_uri": "https://sunnah.com/bukhari:1",
            "narrators": ["Narrator A", "Narrator B", "Narrator A"],
            "grade_records": [
                {
                    "grader": "Grader One",
                    "grade": "sahih",
                    "source_uri": "https://sunnah.com/bukhari:1",
                },
                {
                    "grader": "Grader Two",
                    "grade": "hasan",
                    "source_uri": "https://example.org/edition/hadith-1",
                },
            ],
        })
        self.assertEqual(execution.status, "succeeded", execution.error)
        self.assertEqual(execution.result["narrator_count"], 3)
        self.assertEqual(execution.result["repeated_exact_names"][0]["name"], "Narrator A")
        self.assertEqual(len(execution.result["grade_attributions"]), 2)
        self.assertEqual(execution.result["authenticity_assessment"], "not_performed")
        self.assertEqual(
            execution.result["chain_structure_status"],
            "structured_names_supplied_not_independently_verified",
        )

    def test_methods_are_in_the_fixed_experiment_registry(self):
        methods = set(self.runner.methods())
        self.assertIn("quran.arabic_text_statistics.v1", methods)
        self.assertIn("hadith.isnad_structure_audit.v1", methods)

    def test_quran_method_rejects_non_https_source_and_hadith_method_rejects_empty_chain(self):
        bad_quran = self.execute("quran.arabic_text_statistics.v1", {
            "verse_key": "1:1",
            "arabic_text": "بسم الله",
            "source_uri": "http://untrusted.example/verse",
            "source_edition": "unspecified",
        })
        self.assertEqual(bad_quran.status, "failed")
        self.assertIn("HTTPS", bad_quran.error["message"])

        bad_hadith = self.execute("hadith.isnad_structure_audit.v1", {
            "collection": "Sahih al-Bukhari",
            "hadith_number": "1",
            "source_uri": "https://sunnah.com/bukhari:1",
            "narrators": [],
            "grade_records": [],
        })
        self.assertEqual(bad_hadith.status, "failed")
        self.assertIn("1 to 128", bad_hadith.error["message"])


if __name__ == "__main__":
    unittest.main()
