from __future__ import annotations

import json
import unittest
from urllib.parse import parse_qs, urlparse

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
