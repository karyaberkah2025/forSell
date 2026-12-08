from __future__ import annotations

import unittest

from engine.experiment_runner import _default_method_registry
from engine.research_domains import (
    _DOMAIN_METHODS,
    domain_system_instructions,
    identify_research_domains,
    research_domain_context,
)


class ResearchDomainProfileTests(unittest.TestCase):
    def test_quranic_studies_are_separated_from_empirical_claims(self):
        context = research_domain_context(
            "Hipotesis penelitian Alqur'an tentang madu dan kesehatan",
            "Kajian ayat, tafsir, bahasa Arab dan bukti farmasi",
        )
        domains = {item["domain_id"] for item in context["domains"]}
        self.assertIn("quranic_studies", domains)
        self.assertIn("pharmacy", domains)
        instructions = domain_system_instructions(context)
        self.assertIn("does not by itself establish an empirical", instructions)
        self.assertIn("Do not attribute hadith to the Qur'an", instructions)

    def test_quran_and_hadith_profiles_expose_registered_executable_method_ids(self):
        context = research_domain_context(
            "Qur'an Arabic text and hadith isnad analysis",
        )
        profiles = {item["domain_id"]: item for item in context["domains"]}
        self.assertIn(
            "quran.arabic_text_statistics.v1",
            profiles["quranic_studies"]["method_ids"],
        )
        self.assertIn(
            "hadith.isnad_structure_audit.v1",
            profiles["hadith_studies"]["method_ids"],
        )

    def test_indonesian_physics_and_computer_science_terms_are_recognized(self):
        domains = set(identify_research_domains(
            "Riset ilmu komputer dan fisika tentang simulasi sistem kompleks"
        ))
        self.assertIn("computer_science", domains)
        self.assertIn("physics", domains)

    def test_pharmacy_requires_translational_and_safety_evidence(self):
        context = research_domain_context(
            "Hipotesis farmasi obat herbal",
            "Uji farmakologi, toksisitas dan keamanan klinis",
        )
        instructions = domain_system_instructions(context)
        self.assertIn("in-vitro, animal, docking", instructions)
        self.assertIn("Do not recommend patient treatment or dosing", instructions)

    def test_mathematics_and_astronomy_can_be_joint_domains(self):
        domains = set(identify_research_domains(
            "Fibonacci sequence in astronomy and orbital periodicity"
        ))
        self.assertIn("mathematics", domains)
        self.assertIn("astronomy", domains)

    def test_statistics_medicine_and_biomedical_sciences_are_distinct_domains(self):
        domains = set(identify_research_domains(
            "Analisis statistik biostatistika untuk penelitian kedokteran dan uji klinis"
        ))
        self.assertIn("statistics", domains)
        self.assertIn("medicine", domains)

    def test_every_advertised_domain_method_is_in_the_real_execution_registry(self):
        registered = set(_default_method_registry())
        self.assertGreater(len(registered), 30)
        for domain_id, method_ids in _DOMAIN_METHODS.items():
            with self.subTest(domain=domain_id):
                self.assertTrue(method_ids)
                self.assertFalse(
                    set(method_ids) - registered,
                    msg=f"{domain_id} advertises methods that cannot execute: "
                    f"{sorted(set(method_ids) - registered)}",
                )

    def test_domain_profiles_expose_the_expanded_real_method_families(self):
        cases = {
            "mathematics": (
                "mathematics", "exact rational arithmetic, Lean theorem proof and polynomial calculus",
            ),
            "biology": ("biology and gene sequence analysis", "sequence translation"),
            "physics": ("physics", "ODE simulation"),
            "chemistry": ("chemistry", "reaction balancing"),
            "medicine": ("medicine", "diagnostic accuracy"),
            "pharmacy": ("pharmacy", "pharmacokinetic"),
            "computer_science": ("computer science", "graph algorithm"),
        }
        for domain_id, (question, scope) in cases.items():
            with self.subTest(domain=domain_id):
                context = research_domain_context(question, scope)
                profile = next(
                    item for item in context["domains"]
                    if item["domain_id"] == domain_id
                )
                self.assertTrue(profile["method_ids"])

    def test_domain_matching_does_not_treat_air_inside_chair_as_environment(self):
        domains = set(identify_research_domains("I want to repair a chair"))
        self.assertNotIn("environment", domains)

    def test_materials_science_is_detected_and_multiple_domains_remain_active(self):
        domains = set(identify_research_domains(
            "Nanomaterial corrosion study with statistical uncertainty analysis"
        ))
        self.assertIn("materials_science", domains)
        self.assertIn("statistics", domains)

    def test_unknown_scope_falls_back_to_general_science(self):
        self.assertEqual(
            identify_research_domains("An entirely uncategorized question"),
            ("general_science",),
        )


if __name__ == "__main__":
    unittest.main()
