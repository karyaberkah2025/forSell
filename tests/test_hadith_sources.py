from __future__ import annotations

import json
import unittest
from urllib.parse import parse_qs, urlparse

from engine.hadith_sources import SunnahComHadithSource


class _Response:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode("utf-8")
        self.status = 200

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None

    def read(self, maximum=-1):
        return self.payload[:maximum]


class SunnahComHadithSourceTests(unittest.TestCase):
    def test_exact_reference_lookup_preserves_collection_and_grader_provenance(self):
        requests = []
        payload = {
            "count": 1,
            "missing": [],
            "data": [{
                "collection": "bukhari",
                "bookNumber": "76",
                "chapterId": "15",
                "hadithNumber": "5688",
                "hadith": [{
                    "lang": "en",
                    "chapterNumber": "15",
                    "chapterTitle": "Medicine",
                    "urn": 5688,
                    "body": "Hadith text",
                    "grades": [{
                        "graded_by": "Named grader",
                        "grade": "Sahih",
                    }],
                }],
            }],
        }

        def opener(request, timeout):
            requests.append(request)
            return _Response(payload)

        source = SunnahComHadithSource("api-key", opener=opener)
        result = source.lookup_references(("bukhari:5688",))
        self.assertEqual(result.provider, "Sunnah.com")
        self.assertEqual(result.records[0].record_id, "sunnah:5688")
        self.assertEqual(result.records[0].source_metadata["collection"], "bukhari")
        self.assertEqual(
            result.records[0].source_metadata["grades"][0]["graded_by"],
            "Named grader",
        )
        self.assertEqual(requests[0].get_header("X-api-key"), "api-key")
        self.assertEqual(
            parse_qs(urlparse(requests[0].full_url).query)["refs"],
            ["bukhari:5688"],
        )

    def test_invalid_references_are_rejected_before_network_access(self):
        source = SunnahComHadithSource("api-key")
        with self.assertRaises(ValueError):
            source.lookup_references(("https://evil.example",))
        with self.assertRaises(ValueError):
            source.lookup_references(())


if __name__ == "__main__":
    unittest.main()
