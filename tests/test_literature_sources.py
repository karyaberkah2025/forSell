from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from engine.artifact_store import ContentAddressedArtifactStore
from engine.core import ResearchIntelligenceCore
from engine.graph_memory import GraphMemory
from engine.literature_sources import (
    LiteratureKnowledgeAcquirer,
    LiteratureRecord,
    LiteratureSearchResult,
    LiteratureSourceError,
    search_arxiv,
    search_clinical_trials,
    search_europe_pmc,
    search_openalex,
    search_pubchem_compound,
)


class _Response:
    def __init__(self, payload: bytes, status: int = 200):
        self.payload = payload
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None

    def read(self, maximum: int = -1):
        return self.payload[:maximum]


class LiteratureSourceAdapterTests(unittest.TestCase):
    def test_europe_pmc_search_parses_core_article_and_preserves_provenance(self):
        payload = {
            "hitCount": 23,
            "resultList": {
                "result": [{
                    "source": "MED",
                    "id": "123456",
                    "title": "  Example   biomedical result ",
                    "abstractText": "A structured abstract.",
                    "authorString": "Smith A, Jones B",
                    "journalTitle": "Journal of Tests",
                    "firstPublicationDate": "2025-02-03",
                    "doi": "10.1000/example",
                    "pubTypeList": {"pubType": ["Journal Article"]},
                }]
            },
        }
        opener = lambda *_args, **_kwargs: _Response(json.dumps(payload).encode("utf-8"))
        result = search_europe_pmc(
            'TITLE:"biomedical result"',
            max_results=10,
            sort_by_date=True,
            opener=opener,
        )
        self.assertEqual(result.total_hits, 23)
        self.assertEqual(len(result.records), 1)
        record = result.records[0]
        self.assertEqual(record.title, "Example biomedical result")
        self.assertEqual(record.authors, ("Smith A", "Jones B"))
        self.assertEqual(record.doi, "10.1000/example")
        self.assertIsNone(record.peer_reviewed)
        material = record.to_source_material(captured_at="2026-12-06T00:00:00Z")
        self.assertEqual(material.uri, record.uri)
        self.assertEqual(material.peer_reviewed, None)
        self.assertIn("FORESELL-LITERATURE-SOURCE-SNAPSHOT-1", material.content)

    def test_arxiv_search_parses_atom_and_keeps_preprint_status(self):
        xml = b"""<?xml version='1.0' encoding='UTF-8'?>
        <feed xmlns='http://www.w3.org/2005/Atom'
              xmlns:opensearch='http://a9.com/-/opensearch/1.1/'
              xmlns:arxiv='http://arxiv.org/schemas/atom'>
          <opensearch:totalResults>7</opensearch:totalResults>
          <entry>
            <id>http://arxiv.org/abs/2401.12345v2</id>
            <title>  A numerical method for fluids </title>
            <summary>  We study a numerical method. </summary>
            <published>2024-01-20T00:00:00Z</published>
            <author><name>Researcher One</name></author>
            <author><name>Researcher Two</name></author>
            <arxiv:doi>10.48550/arXiv.2401.12345</arxiv:doi>
          </entry>
        </feed>"""
        opener = lambda *_args, **_kwargs: _Response(xml)
        result = search_arxiv(
            "all:fluid",
            max_results=5,
            sort_by_date=True,
            min_interval_seconds=0,
            opener=opener,
        )
        self.assertEqual(result.total_hits, 7)
        record = result.records[0]
        self.assertEqual(record.record_id, "2401.12345v2")
        self.assertEqual(record.authors, ("Researcher One", "Researcher Two"))
        self.assertEqual(record.source_type, "preprint")
        self.assertIsNone(record.peer_reviewed)
        self.assertEqual(record.doi, "10.48550/arXiv.2401.12345")

    def test_clinical_trials_v2_parses_registry_metadata_without_claiming_peer_review(self):
        payload = {
            "totalCount": 8,
            "studies": [{
                "protocolSection": {
                    "identificationModule": {
                        "nctId": "NCT01234567",
                        "briefTitle": "A study of a candidate intervention",
                    },
                    "statusModule": {
                        "overallStatus": "COMPLETED",
                        "studyFirstPostDateStruct": {"date": "2024-05-12"},
                        "startDateStruct": {"date": "2024-06"},
                        "completionDateStruct": {"date": "2025-03"},
                    },
                    "descriptionModule": {
                        "briefSummary": "A registry summary for a controlled study.",
                    },
                    "designModule": {
                        "studyType": "INTERVENTIONAL",
                        "phases": ["PHASE2"],
                    },
                    "conditionsModule": {"conditions": ["Condition A"]},
                    "armsInterventionsModule": {
                        "interventions": [{"name": "Candidate compound"}],
                    },
                    "outcomesModule": {
                        "primaryOutcomes": [{"measure": "Change in endpoint score"}],
                    },
                    "sponsorCollaboratorsModule": {
                        "leadSponsor": {"name": "Example University"},
                    },
                },
                "hasResults": True,
            }],
        }
        captured = {}

        def opener(request, **_kwargs):
            captured["url"] = request.full_url
            return _Response(json.dumps(payload).encode("utf-8"))

        result = search_clinical_trials(
            "condition A intervention", max_results=5, opener=opener
        )
        self.assertEqual(result.total_hits, 8)
        self.assertEqual(result.provider, "ClinicalTrials.gov")
        record = result.records[0]
        self.assertEqual(record.record_id, "NCT01234567")
        self.assertEqual(record.registry_status, "COMPLETED")
        self.assertEqual(record.study_type, "INTERVENTIONAL")
        self.assertEqual(record.phases, ("PHASE2",))
        self.assertEqual(record.conditions, ("Condition A",))
        self.assertEqual(record.interventions, ("Candidate compound",))
        self.assertEqual(record.primary_outcomes, ("Change in endpoint score",))
        self.assertEqual(record.start_date, "2024-06")
        self.assertEqual(record.completion_date, "2025-03")
        self.assertTrue(record.results_available)
        self.assertIsNone(record.peer_reviewed)
        self.assertIn("query.term=condition", captured["url"])
        material = record.to_source_material(captured_at="2026-12-07T00:00:00Z")
        self.assertIn('"registry_status":"COMPLETED"', material.content)
        self.assertIn('"peer_reviewed":null', material.content)

    def test_clinical_trials_api_malformed_records_and_limits_fail_closed(self):
        with self.assertRaises(LiteratureSourceError):
            search_clinical_trials(
                "trial", opener=lambda *_a, **_k: _Response(b"{broken")
            )
        with self.assertRaises(LiteratureSourceError):
            search_clinical_trials(
                "trial",
                opener=lambda *_a, **_k: _Response(
                    json.dumps({"totalCount": 1, "studies": [{}]}).encode()
                ),
            )
        with self.assertRaises(ValueError):
            search_clinical_trials("trial", max_results=1_001)

    def test_api_malformed_payloads_fail_closed(self):
        with self.assertRaises(LiteratureSourceError):
            search_europe_pmc("cancer", opener=lambda *_a, **_k: _Response(b"{bad json"))
        with self.assertRaises(LiteratureSourceError):
            search_arxiv(
                "all:physics",
                min_interval_seconds=0,
                opener=lambda *_a, **_k: _Response(b"<broken"),
            )

    def test_openalex_reconstructs_abstract_and_keeps_peer_review_unknown(self):
        payload = {
            "meta": {"count": 27},
            "results": [{
                "id": "https://openalex.org/W123",
                "doi": "https://doi.org/10.1234/example",
                "title": "A test paper",
                "publication_year": 2025,
                "type": "article",
                "authorships": [{
                    "author": {"display_name": "A. Researcher"},
                }],
                "primary_location": {"landing_page_url": "https://example.org/paper"},
                "open_access": {"is_oa": True},
                "cited_by_count": 4,
                "abstract_inverted_index": {
                    "hypothesis": [0],
                    "testing": [1],
                    "methods": [2],
                },
            }],
        }
        result = search_openalex(
            "hypothesis testing",
            opener=lambda request, timeout: _Response(
                json.dumps(payload).encode("utf-8")
            ),
        )
        self.assertEqual(result.total_hits, 27)
        self.assertEqual(len(result.records), 1)
        record = result.records[0]
        self.assertEqual(record.abstract, "hypothesis testing methods")
        self.assertEqual(record.authors, ("A. Researcher",))
        self.assertIsNone(record.peer_reviewed)
        self.assertEqual(record.source_metadata["peer_review_status"], "not_inferred")

    def test_pubchem_resolves_compound_identity_without_claiming_efficacy(self):
        payload = {
            "PropertyTable": {
                "Properties": [{
                    "CID": 2244,
                    "IUPACName": "2-acetoxybenzoic acid",
                    "MolecularFormula": "C9H8O4",
                    "MolecularWeight": "180.16",
                    "CanonicalSMILES": "CC(=O)OC1=CC=CC=C1C(=O)O",
                    "InChIKey": "BSYNRYMUTXBXSQ-UHFFFAOYSA-N",
                }]
            }
        }
        result = search_pubchem_compound(
            "aspirin",
            opener=lambda request, timeout: _Response(
                json.dumps(payload).encode("utf-8")
            ),
        )
        self.assertEqual(result.provider, "PubChem")
        self.assertEqual(result.records[0].record_id, "2244")
        self.assertEqual(
            result.records[0].source_metadata["molecular_formula"], "C9H8O4"
        )
        self.assertIn(
            "no pharmacological efficacy",
            result.records[0].source_metadata["evidence_scope"],
        )
        self.assertIsNone(result.records[0].peer_reviewed)

    def test_query_and_limit_validation(self):
        with self.assertRaises(ValueError):
            search_europe_pmc(" ")
        with self.assertRaises(ValueError):
            search_europe_pmc("gene", max_results=1_001)
        with self.assertRaises(ValueError):
            search_arxiv("all:physics", max_results=2_001)
        with self.assertRaises(ValueError):
            search_arxiv("all:physics", min_interval_seconds=100)


    def test_literature_acquirer_persists_source_artifacts_and_graph_links(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with ContentAddressedArtifactStore(root / "artifacts") as store:
                memory = GraphMemory(root / "graph.sqlite3")
                try:
                    record = LiteratureRecord(
                        provider="Europe PMC",
                        record_id="MED:98765",
                        title="A verified test source",
                        abstract="A short abstract for provenance integration.",
                        authors=("Researcher A",),
                        journal="Journal of Reproducible Tests",
                        published_at="2025-06-01",
                        doi="10.1234/test",
                        uri="https://europepmc.org/article/MED/98765",
                        source_type="Journal Article",
                        peer_reviewed=None,
                    )

                    def epmc(query, **options):
                        self.assertEqual(query, "water microbiology")
                        self.assertTrue(options["sort_by_date"])
                        return LiteratureSearchResult(
                            provider="Europe PMC",
                            query=query,
                            total_hits=14,
                            records=(record,),
                            captured_at="2026-12-06T00:00:00Z",
                        )

                    def arxiv_failure(query, **options):
                        raise TimeoutError("arXiv unavailable")

                    def openalex_empty(query, **options):
                        return LiteratureSearchResult(
                            provider="OpenAlex", query=query, total_hits=0,
                            records=(), captured_at="2026-12-06T00:00:00Z",
                        )

                    def clinical_trials_empty(query, **options):
                        return LiteratureSearchResult(
                            provider="ClinicalTrials.gov",
                            query=query,
                            total_hits=0,
                            records=(),
                            captured_at="2026-12-06T00:00:00Z",
                        )

                    report = LiteratureKnowledgeAcquirer(
                        max_results_per_provider=5,
                        europe_pmc_search=epmc,
                        arxiv_search=arxiv_failure,
                        clinical_trials_search=clinical_trials_empty,
                        openalex_search=openalex_empty,
                    ).acquire(
                        "water microbiology",
                        artifact_store=store,
                        graph_memory=memory,
                    )
                    self.assertEqual(report.total_hits, 14)
                    self.assertEqual(len(report.source_node_ids), 1)
                    self.assertEqual(len(report.search_node_ids), 3)
                    self.assertEqual(report.errors[0]["provider"], "arXiv")
                    source_node = memory.get_node(report.source_node_ids[0])
                    self.assertEqual(source_node.node_type, "literature_source")
                    self.assertEqual(source_node.content["doi"], "10.1234/test")
                    self.assertEqual(source_node.content["peer_reviewed"], None)
                    self.assertEqual(
                        store.get(
                            "research.literature_record",
                            source_node.content["source_artifact_id"],
                        )["record_id"],
                        "MED:98765",
                    )
                    epmc_search_node = next(
                        node_id for node_id in report.search_node_ids
                        if memory.get_node(node_id).content["provider"] == "Europe PMC"
                    )
                    edges = memory.neighbors(epmc_search_node, "RETURNS_SOURCE")
                    self.assertEqual(len(edges), 1)
                    self.assertEqual(edges[0].target_id, report.source_node_ids[0])
                    self.assertEqual(memory.verify_event_chain(), ())
                    self.assertEqual(memory.verify_projection(), ())
                finally:
                    memory.close()


    def test_islamic_source_scopes_survive_acquisition_into_graph_and_artifacts(self):
        from unittest.mock import patch

        captured = "2026-12-08T00:00:00Z"

        def no_records(provider):
            def search(query, **_options):
                return LiteratureSearchResult(
                    provider=provider, query=query, total_hits=0,
                    records=(), captured_at=captured,
                )
            return search

        def make_record(provider, record_id, source_type, metadata):
            return LiteratureRecord(
                provider=provider, record_id=record_id, title=record_id,
                abstract="provider source text", authors=(), journal=None,
                published_at=None, doi=None, uri="https://example.org/" + record_id,
                source_type=source_type, peer_reviewed=None, source_metadata=metadata,
            )

        quran_text = make_record(
            "Quran Foundation", "2:255", "quran_primary_text_search_result",
            {"content_scope": "Qur'an primary text; verse key and Arabic text preserved"},
        )
        quran_hadith = make_record(
            "Quran Foundation", "hadith:31:en", "hadith_primary_text",
            {
                "source_scope": "Quran Foundation hadith references linked to ayah 2:255",
                "grade_scope": "transcribed source-provided gradings; not independently adjudicated",
                "grades": [{"graded_by": "Source grader", "grade": "Sahih"}],
            },
        )
        def tafsir_record(resource_id):
            return make_record(
                "Quran Foundation", f"tafsir:{resource_id}:2:255",
                "tafsir_secondary_interpretation",
                {
                    "resource_id": resource_id,
                    "source_scope": "named Tafsir resource; interpretation, not empirical evidence",
                },
            )
        sunnah_hadith = make_record(
            "Sunnah.com", "sunnah:bukhari:5688", "hadith_primary_text",
            {
                "source_scope": "exact collection-number lookup; provider text transcription",
                "grade_scope": "source-provided grader attributions; no independent grading performed",
                "grades": [{"graded_by": "Named grader", "grade": "Sahih"}],
            },
        )

        class QuranClient:
            def search(self, query, **_options):
                return LiteratureSearchResult(
                    "Quran Foundation", query, 1, (quran_text,), captured,
                )

            def hadiths_by_ayah(self, ayah_key, **_options):
                return LiteratureSearchResult(
                    "Quran Foundation Hadith", ayah_key, 1, (quran_hadith,), captured,
                )

            def tafsir_by_ayah(self, ayah_key, resource_id):
                return LiteratureSearchResult(
                    "Quran Foundation Tafsir", ayah_key, 1,
                    (tafsir_record(resource_id),), captured,
                )

        class SunnahClient:
            def lookup_references(self, references):
                self.references = references
                return LiteratureSearchResult(
                    "Sunnah.com", ",".join(references), 1, (sunnah_hadith,), captured,
                )

        sunnah_client = SunnahClient()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with ContentAddressedArtifactStore(root / "artifacts") as store:
                memory = GraphMemory(root / "graph.sqlite3")
                try:
                    acquirer = LiteratureKnowledgeAcquirer(
                        europe_pmc_search=no_records("Europe PMC"),
                        arxiv_search=no_records("arXiv"),
                        clinical_trials_search=no_records("ClinicalTrials.gov"),
                        openalex_search=no_records("OpenAlex"),
                    )
                    with (
                        patch("engine.quran_sources.quran_search_from_environment",
                              return_value=QuranClient()),
                        patch("engine.hadith_sources.sunnah_com_from_environment",
                              return_value=sunnah_client),
                        patch("engine.islamic_scholarship.catalog_search",
                              return_value=LiteratureSearchResult(
                                  "forSell Islamic Scholarship Catalog", "Qur'an tafsir", 0, (), captured,
                              )),
                    ):
                        report = acquirer.acquire(
                            "Qur'anic study and hadith reference Bukhari 5688 for ayah 2:255",
                            scope="Quranic studies, tafsir and hadith criticism",
                            artifact_store=store,
                            graph_memory=memory,
                        )

                    self.assertEqual(set(sunnah_client.references), {"bukhari:5688"})
                    self.assertEqual(len(report.source_node_ids), 5)
                    by_type = {}
                    for node_id in report.source_node_ids:
                        node = memory.get_node(node_id)
                        by_type[(node.content["provider"], node.content["source_type"], node.content["record_id"])] = node
                        payload = store.get(
                            "research.literature_record",
                            node.content["source_artifact_id"],
                        )
                        self.assertEqual(payload["content_scope"], node.content["content_scope"])
                    self.assertIn("Arabic text", by_type[("Quran Foundation", "quran_primary_text_search_result", "2:255")].content["content_scope"])
                    self.assertIn("not independently adjudicated",
                                  by_type[("Quran Foundation", "hadith_primary_text", "hadith:31:en")].content["content_scope"])
                    self.assertIn("no independent grading performed",
                                  by_type[("Sunnah.com", "hadith_primary_text", "sunnah:bukhari:5688")].content["content_scope"])
                    self.assertIn("interpretation, not empirical evidence",
                                  by_type[("Quran Foundation", "tafsir_secondary_interpretation", "tafsir:169:2:255")].content["content_scope"])
                    self.assertIn(
                        ("Quran Foundation Tafsir", "tafsir_secondary_interpretation", "tafsir:168:2:255"),
                        by_type,
                    )
                    self.assertEqual(memory.verify_event_chain(), ())
                    self.assertEqual(memory.verify_projection(), ())
                finally:
                    memory.close()


    def test_literature_routing_uses_scope_when_question_is_short(self):
        from unittest.mock import patch

        def no_records(provider):
            def search(query, **_options):
                return LiteratureSearchResult(
                    provider=provider, query=query, total_hits=0,
                    records=(), captured_at="2026-12-07T00:00:00Z",
                )
            return search

        quran_calls = {"search": [], "hadith": [], "tafsir": []}

        class QuranClient:
            def search(self, query, **_options):
                quran_calls["search"].append(query)
                return LiteratureSearchResult(
                    provider="Quran Foundation", query=query, total_hits=0,
                    records=(), captured_at="2026-12-07T00:00:00Z",
                )

            def hadiths_by_ayah(self, ayah_key, **_options):
                quran_calls["hadith"].append(ayah_key)
                return LiteratureSearchResult(
                    provider="Quran Foundation Hadith", query=ayah_key, total_hits=0,
                    records=(), captured_at="2026-12-07T00:00:00Z",
                )

            def tafsir_by_ayah(self, ayah_key, resource_id):
                quran_calls["tafsir"].append((ayah_key, resource_id))
                return LiteratureSearchResult(
                    provider="Quran Foundation Tafsir", query=ayah_key, total_hits=0,
                    records=(), captured_at="2026-12-07T00:00:00Z",
                )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with ContentAddressedArtifactStore(root / "artifacts") as store:
                memory = GraphMemory(root / "graph.sqlite3")
                try:
                    acquirer = LiteratureKnowledgeAcquirer(
                        europe_pmc_search=no_records("Europe PMC"),
                        arxiv_search=no_records("arXiv"),
                        clinical_trials_search=no_records("ClinicalTrials.gov"),
                        openalex_search=no_records("OpenAlex"),
                    )
                    with patch(
                        "engine.quran_sources.quran_search_from_environment",
                        return_value=QuranClient(),
                    ), patch(
                        "engine.islamic_scholarship.catalog_search",
                        return_value=LiteratureSearchResult(
                            provider="forSell Islamic Scholarship Catalog",
                            query="What is being tested?",
                            total_hits=0, records=(),
                            captured_at="2026-12-07T00:00:00Z",
                        ),
                    ) as catalog:
                        report = acquirer.acquire(
                            "What is being tested?",
                            scope="Quranic studies and tafsir source review for ayah 2:255 with hadith references",
                            artifact_store=store,
                            graph_memory=memory,
                        )
                    self.assertTrue(catalog.called)
                    providers = {
                        memory.get_node(node_id).content["provider"]
                        for node_id in report.search_node_ids
                    }
                    self.assertIn("forSell Islamic Scholarship Catalog", providers)
                    self.assertIn("Quran Foundation", providers)
                    self.assertIn("Quran Foundation Hadith", providers)
                    self.assertIn("Quran Foundation Tafsir", providers)
                    self.assertTrue(any("2:255" in query for query in quran_calls["search"]))
                    self.assertEqual(quran_calls["hadith"], ["2:255"])
                    self.assertEqual(set(quran_calls["tafsir"]), {("2:255", 169), ("2:255", 168)})
                    self.assertEqual(memory.verify_event_chain(), ())
                    self.assertEqual(memory.verify_projection(), ())
                finally:
                    memory.close()

    def test_clinical_trial_registry_record_is_persisted_and_linked_to_workspace_graph(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with ContentAddressedArtifactStore(root / "artifacts") as store:
                memory = GraphMemory(root / "graph.sqlite3")
                try:
                    record = LiteratureRecord(
                        provider="ClinicalTrials.gov",
                        record_id="NCT01234567",
                        title="A registered controlled study",
                        abstract="Registry summary.",
                        authors=(),
                        journal=None,
                        published_at="2025-01-01",
                        doi=None,
                        uri="https://clinicaltrials.gov/study/NCT01234567",
                        source_type="clinical_trial_registry",
                        peer_reviewed=None,
                        registry_status="COMPLETED",
                        study_type="INTERVENTIONAL",
                        phases=("PHASE2",),
                        conditions=("Condition A",),
                        interventions=("Candidate compound",),
                        primary_outcomes=("Primary outcome measure",),
                        start_date="2025-02",
                        completion_date="2025-12",
                        lead_sponsor="Example University",
                        results_available=True,
                    )

                    def no_records(provider):
                        def search(query, **_options):
                            return LiteratureSearchResult(
                                provider=provider,
                                query=query,
                                total_hits=0,
                                records=(),
                                captured_at="2026-12-07T00:00:00Z",
                            )
                        return search

                    def clinical_trials(query, **_options):
                        return LiteratureSearchResult(
                            provider="ClinicalTrials.gov",
                            query=query,
                            total_hits=1,
                            records=(record,),
                            captured_at="2026-12-07T00:00:00Z",
                        )

                    report = LiteratureKnowledgeAcquirer(
                        europe_pmc_search=no_records("Europe PMC"),
                        arxiv_search=no_records("arXiv"),
                        clinical_trials_search=clinical_trials,
                        openalex_search=no_records("OpenAlex"),
                    ).acquire(
                        "Condition A candidate compound",
                        artifact_store=store,
                        graph_memory=memory,
                    )
                    self.assertEqual(len(report.source_node_ids), 1)
                    node_id = report.source_node_ids[0]
                    node = memory.get_node(node_id)
                    self.assertEqual(node.content["provider"], "ClinicalTrials.gov")
                    self.assertEqual(node.content["registry_status"], "COMPLETED")
                    self.assertEqual(node.content["phases"], ["PHASE2"])
                    self.assertEqual(node.content["peer_reviewed"], None)
                    context = ResearchIntelligenceCore._knowledge_context_record(node)
                    self.assertEqual(
                        context["content"]["registry_status"], "COMPLETED"
                    )
                    self.assertEqual(context["content"]["conditions"], ["Condition A"])
                    self.assertEqual(
                        context["content"]["primary_outcomes"],
                        ["Primary outcome measure"],
                    )
                    search_nodes = [
                        memory.get_node(item) for item in report.search_node_ids
                    ]
                    clinical_search = next(
                        item for item in search_nodes
                        if item.content["provider"] == "ClinicalTrials.gov"
                    )
                    self.assertEqual(
                        clinical_search.content["source_scope"],
                        "clinical trial registry metadata only",
                    )
                    stored = store.get(
                        "research.literature_record",
                        node.content["source_artifact_id"],
                    )
                    self.assertEqual(stored["record_id"], "NCT01234567")
                    self.assertEqual(stored["lead_sponsor"], "Example University")
                    self.assertEqual(memory.verify_event_chain(), ())
                    self.assertEqual(memory.verify_projection(), ())
                finally:
                    memory.close()


if __name__ == "__main__":
    unittest.main()
