from __future__ import annotations

import io
import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from engine.source_verification import CrossrefDOIVerifier
from engine.obsidian_cli import _registry_policy_failure


class CrossrefVerifierTests(unittest.TestCase):
    def setUp(self):
        self.verifier = CrossrefDOIVerifier(timeout=1)

    def response(self, payload):
        return io.BytesIO(json.dumps(payload).encode("utf-8"))

    def test_verifies_registered_doi_and_matching_publisher(self):
        payload = {"message": {
            "DOI": "10.1234/example",
            "publisher": "Example Press",
            "title": ["A verified title"],
            "type": "journal-article",
        }}
        with patch("engine.source_verification.urlopen", return_value=self.response(payload)):
            result = self.verifier.verify({
                "doi": "https://doi.org/10.1234/example",
                "publisher": "Example Press",
            })
        self.assertEqual(result["status"], "registry_match")
        self.assertTrue(result["publisher_match"])
        self.assertEqual(result["metadata_scope"], "doi_registration_only")

    def test_detects_publisher_mismatch(self):
        payload = {"message": {"DOI": "10.1234/example", "publisher": "Registered Press"}}
        with patch("engine.source_verification.urlopen", return_value=self.response(payload)):
            result = self.verifier.verify({
                "doi": "10.1234/example", "publisher": "Claimed Press",
            })
        self.assertEqual(result["status"], "publisher_mismatch")
        self.assertFalse(result["publisher_match"])

    def test_reports_unregistered_doi_and_network_unavailability(self):
        not_found = HTTPError("https://api.crossref.org", 404, "Not Found", {}, None)
        with patch("engine.source_verification.urlopen", side_effect=not_found):
            result = self.verifier.verify({"doi": "10.1234/missing"})
        self.assertEqual(result["status"], "doi_not_registered")
        with patch("engine.source_verification.urlopen", side_effect=URLError("offline")):
            result = self.verifier.verify({"doi": "10.1234/example"})
        self.assertEqual(result["status"], "registry_unavailable")

    def test_strict_registry_policy_fails_closed_when_registry_is_unavailable(self):
        self.assertTrue(_registry_policy_failure(
            ["registry_unavailable"], "strict", True
        ))
        self.assertFalse(_registry_policy_failure(
            ["registry_unavailable"], "permissive", True
        ))
        self.assertFalse(_registry_policy_failure(
            ["not_checked"], "offline", False
        ))
        self.assertTrue(_registry_policy_failure(
            ["doi_not_registered"], "permissive", True
        ))
        self.assertTrue(_registry_policy_failure(
            ["missing_doi"], "strict", True
        ))
        self.assertFalse(_registry_policy_failure(
            ["registry_match"], "strict", True
        ))

    def test_rejects_missing_and_malformed_doi_without_network(self):
        with patch("engine.source_verification.urlopen") as request:
            self.assertEqual(self.verifier.verify({})["status"], "missing_doi")
            self.assertEqual(
                self.verifier.verify({"doi": "not-a-doi"})["status"],
                "invalid_doi_format",
            )
            request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
