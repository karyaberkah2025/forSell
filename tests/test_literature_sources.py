from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from engine.literature_sources import (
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


if __name__ == "__main__":
    unittest.main()
