from __future__ import annotations

import unittest

from engine.islamic_scholarship import catalog_search, catalog_works, register_scholar_opinion
from engine.research_domains import (
    domain_system_instructions,
    identify_research_domains,
    research_domain_context,
)


class IslamicScholarshipTests(unittest.TestCase):
    def test_hadith_and_scholar_queries_route_to_distinct_profiles(self):
        domains = set(identify_research_domains(
            "Kajian hadis, sanad, syarah dan pendapat ulama tentang madu"
        ))
        self.assertIn("hadith_studies", domains)
        self.assertIn("islamic_scholarship", domains)
        self.assertIn("pharmacy", domains)

    def test_quranic_scientific_claims_keep_scripture_and_empirical_evidence_separate(self):
        context = research_domain_context(
            "Hipotesis Al-Qur'an dan hadis tentang madu untuk kesehatan",
            "Tafsir, syarah hadis, farmasi dan uji klinis",
        )
        instructions = domain_system_instructions(context)
        self.assertIn("named scholar", instructions)
        self.assertIn("not empirical validation", instructions)
        self.assertIn("named grader", instructions)
        self.assertIn("clinical", instructions)

    def test_catalog_returns_classical_and_modern_named_scholarly_works(self):
        works = catalog_works()
        self.assertGreaterEqual(len(works), 10)
        result = catalog_search("tafsir Ibn Kathir and al-Tabari")
        self.assertGreaterEqual(len(result.records), 1)
        self.assertTrue(all(
            record.source_type.endswith("_bibliography")
            for record in result.records
        ))
        self.assertTrue(all(
            record.source_metadata["full_text_verified"] is False
            for record in result.records
        ))
        self.assertTrue(all(record.abstract is None for record in result.records))

    def test_broad_quranic_topic_still_surfaces_scholar_catalog(self):
        result = catalog_search("Al-Qur'an and honey")
        self.assertEqual(len(result.records), len(catalog_works()))
        self.assertTrue(any("Ibn Kathir" in record.title for record in result.records))

    def test_registered_scholar_position_requires_exact_locator_and_source(self):
        record = register_scholar_opinion(
            scholar="Named scholar",
            work="Named work",
            position_summary="Bounded position summary",
            source_uri="https://example.org/source",
            edition="Verified edition",
            locator="vol. 2, p. 15",
            disagreement_note="Other scholars differ",
        )
        self.assertEqual(record["evidence_type"], "scholarly_interpretation")
        self.assertFalse(record["text_verified"])
        self.assertEqual(
            record["position_status"],
            "user_attested_not_independently_verified",
        )
        self.assertEqual(record["empirical_validation_status"], "not_assessed")
        with self.assertRaises(ValueError):
            register_scholar_opinion(
                scholar="Scholar", work="Work", position_summary="Position",
                source_uri="https://example.org", edition="Edition", locator="",
            )


if __name__ == "__main__":
    unittest.main()
