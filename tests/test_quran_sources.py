from __future__ import annotations

import json
import unittest
from urllib.parse import parse_qs

from engine.quran_sources import QuranFoundationSearch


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


class _Opener:
    def __init__(self):
        self.requests = []
        self.responses = [
            {"access_token": "test-token", "expires_in": 3600},
            {
                "pagination": {"total_records": 1},
                "result": {
                    "verses": [{
                        "result_type": "ayah",
                        "key": "16:69",
                        "name": "A verse search match",
                        "arabic": "نص عربي",
                    }]
                },
            },
        ]

    def __call__(self, request, timeout):
        self.requests.append(request)
        return _Response(self.responses.pop(0))


class QuranFoundationSearchTests(unittest.TestCase):
    def test_search_uses_current_oauth_and_preserves_verse_provenance(self):
        opener = _Opener()
        client = QuranFoundationSearch(
            client_id="client-id",
            client_secret="client-secret",
            opener=opener,
        )
        result = client.search("honey", max_results=10, translation_ids=(131,))
        self.assertEqual(result.provider, "Quran Foundation")
        self.assertEqual(result.total_hits, 1)
        self.assertEqual(result.records[0].record_id, "16:69")
        self.assertEqual(result.records[0].source_type, "quran_primary_text_search_result")
        self.assertEqual(result.records[0].source_metadata["arabic_text"], "نص عربي")
        self.assertEqual(
            parse_qs(opener.requests[0].data.decode("ascii"))["scope"],
            ["search"],
        )
        self.assertIn("/api/v1/search?", opener.requests[1].full_url)
        self.assertEqual(opener.requests[1].get_header("X-auth-token"), "test-token")
        self.assertEqual(opener.requests[1].get_header("X-client-id"), "client-id")

    def test_token_is_cached_for_subsequent_searches(self):
        opener = _Opener()
        client = QuranFoundationSearch(
            client_id="client-id",
            client_secret="client-secret",
            opener=opener,
        )
        client.search("mercy")
        opener.responses.append({
            "pagination": {"total_records": 0},
            "result": {"verses": []},
        })
        client.search("justice")
        self.assertEqual(len(opener.requests), 3)

    def test_content_api_hadith_retrieval_preserves_each_grader(self):
        opener = _Opener()
        opener.responses = [
            {"access_token": "content-token", "expires_in": 3600},
            {
                "hadiths": [{
                    "urn": 201,
                    "collection": "bukhari",
                    "bookNumber": "1",
                    "chapterId": "1",
                    "hadithNumber": "1",
                    "name": "Sahih al-Bukhari",
                    "hadith": [{
                        "lang": "en",
                        "chapterNumber": "1",
                        "chapterTitle": "Revelation",
                        "body": "Narrated Umar...",
                        "urn": 31,
                        "grades": [{
                            "graded_by": "Scholar A",
                            "grade": "Sahih",
                        }, {
                            "graded_by": "Scholar B",
                            "grade": "Hasan",
                        }],
                    }],
                }],
                "page": 1, "limit": 5, "has_more": False,
                "language": "en", "direction": "ltr",
            },
        ]
        client = QuranFoundationSearch(
            client_id="client-id", client_secret="client-secret", opener=opener,
        )
        result = client.hadiths_by_ayah("16:69", language="en", limit=5)
        record = result.records[0]
        self.assertEqual(record.record_id, "hadith:31:en")
        self.assertEqual(record.source_type, "hadith_primary_text")
        self.assertEqual(record.source_metadata["collection"], "bukhari")
        self.assertEqual(len(record.source_metadata["grades"]), 2)
        self.assertEqual(
            record.source_metadata["grade_scope"],
            "transcribed source-provided gradings; not independently adjudicated",
        )
        self.assertIn("/content/api/v4/hadith_references/by_ayah/16:69/hadiths",
                      opener.requests[1].full_url)
        self.assertEqual(
            parse_qs(opener.requests[0].data.decode("ascii"))["scope"],
            ["content.hadith.read"],
        )

    def test_content_api_tafsir_retrieval_preserves_named_commentary(self):
        opener = _Opener()
        opener.responses = [
            {"access_token": "tafsir-token", "expires_in": 3600},
            {"tafsir": {
                "resource_id": 169,
                "resource_name": "Tafsir Ibn Kathir",
                "language_id": 38,
                "slug": "tafsir-ibn-kathir",
                "translated_name": {
                    "name": "Tafsir Ibn Kathir",
                    "language_name": "english",
                },
                "text": "<p>Commentary text</p>",
                "verses": {"16:69": {"id": 123}},
            }},
        ]
        client = QuranFoundationSearch(
            client_id="client-id", client_secret="client-secret", opener=opener,
        )
        result = client.tafsir_by_ayah("16:69", 169)
        record = result.records[0]
        self.assertEqual(record.source_type, "tafsir_secondary_interpretation")
        self.assertEqual(record.source_metadata["resource_name"], "Tafsir Ibn Kathir")
        self.assertEqual(record.source_metadata["language"], "english")
        self.assertEqual(
            parse_qs(opener.requests[0].data.decode("ascii"))["scope"],
            ["content.tafsirs.read"],
        )

    def test_content_api_rejects_invalid_ayah_and_tafsir_id(self):
        client = QuranFoundationSearch(client_id="id", client_secret="secret")
        with self.assertRaises(ValueError):
            client.hadiths_by_ayah("16-69")
        with self.assertRaises(ValueError):
            client.tafsir_by_ayah("16:69", 0)

    def test_environment_and_input_contracts_are_strict(self):
        with self.assertRaises(ValueError):
            QuranFoundationSearch(
                client_id="id", client_secret="secret", environment="legacy"
            )
        client = QuranFoundationSearch(client_id="id", client_secret="secret")
        with self.assertRaises(ValueError):
            client.search("x", max_results=51)


if __name__ == "__main__":
    unittest.main()
