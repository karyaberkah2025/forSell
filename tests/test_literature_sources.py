from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from engine.artifact_store import ContentAddressedArtifactStore
from engine.graph_memory import GraphMemory
from engine.literature_sources import (
    LiteratureKnowledgeAcquirer,
    LiteratureRecord,
    LiteratureSearchResult,
    LiteratureSourceError,
    search_arxiv,
    search_europe_pmc,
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

    def test_api_malformed_payloads_fail_closed(self):
        with self.assertRaises(LiteratureSourceError):
            search_europe_pmc("cancer", opener=lambda *_a, **_k: _Response(b"{bad json"))
        with self.assertRaises(LiteratureSourceError):
            search_arxiv(
                "all:physics",
                min_interval_seconds=0,
                opener=lambda *_a, **_k: _Response(b"<broken"),
            )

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

                    report = LiteratureKnowledgeAcquirer(
                        max_results_per_provider=5,
                        europe_pmc_search=epmc,
                        arxiv_search=arxiv_failure,
                    ).acquire(
                        "water microbiology",
                        artifact_store=store,
                        graph_memory=memory,
                    )
                    self.assertEqual(report.total_hits, 14)
                    self.assertEqual(len(report.source_node_ids), 1)
                    self.assertEqual(len(report.search_node_ids), 1)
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
                    edges = memory.neighbors(report.search_node_ids[0], "RETURNS_SOURCE")
                    self.assertEqual(len(edges), 1)
                    self.assertEqual(edges[0].target_id, report.source_node_ids[0])
                    self.assertEqual(memory.verify_event_chain(), ())
                    self.assertEqual(memory.verify_projection(), ())
                finally:
                    memory.close()


if __name__ == "__main__":
    unittest.main()
