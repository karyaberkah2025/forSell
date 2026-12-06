"""Registry-backed source metadata checks using the public Crossref REST API.

This verifies DOI registration metadata only. It does not certify peer review,
methodological quality, the contents of a fetched document, or scientific truth.
"""
from __future__ import annotations

import json
import re
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen
from typing import Any


class CrossrefDOIVerifier:
    """Verify a source DOI against Crossref and compare publisher metadata."""

    def __init__(self, timeout: float = 8.0):
        if type(timeout) not in (int, float) or timeout <= 0:
            raise ValueError("timeout must be positive")
        self._timeout = timeout

    @staticmethod
    def _normalize_doi(value: str) -> str:
        doi = value.strip()
        for prefix in ("https://doi.org/", "http://doi.org/", "doi:"):
            if doi.casefold().startswith(prefix):
                doi = doi[len(prefix):]
                break
        return doi.casefold().strip()

    def verify(self, source: dict[str, Any]) -> dict[str, Any]:
        doi = source.get("doi")
        if type(doi) is not str or not doi.strip():
            return {"status": "missing_doi", "registry": "crossref"}
        normalized = self._normalize_doi(doi)
        if re.fullmatch(r"10\.\d{4,9}/\S+", normalized) is None:
            return {"status": "invalid_doi_format", "registry": "crossref"}
        request = Request(
            "https://api.crossref.org/works/" + quote(normalized, safe="/"),
            headers={
                "Accept": "application/json",
                "User-Agent": "forSell-KnowledgeValidation/1.0",
            },
        )
        try:
            with urlopen(request, timeout=self._timeout) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            if exc.code == 404:
                return {"status": "doi_not_registered", "registry": "crossref"}
            return {
                "status": "registry_unavailable",
                "registry": "crossref",
                "http_status": exc.code,
            }
        except (URLError, TimeoutError, OSError, UnicodeDecodeError, json.JSONDecodeError):
            return {"status": "registry_unavailable", "registry": "crossref"}

        message = payload.get("message") if type(payload) is dict else None
        if type(message) is not dict:
            return {"status": "invalid_registry_response", "registry": "crossref"}
        registered_doi = message.get("DOI")
        if type(registered_doi) is not str or self._normalize_doi(registered_doi) != normalized:
            return {"status": "registry_doi_mismatch", "registry": "crossref"}
        registered_publisher = message.get("publisher")
        supplied_publisher = source.get("publisher")
        publisher_match = None
        if type(supplied_publisher) is str and type(registered_publisher) is str:
            publisher_match = supplied_publisher.casefold().strip() == registered_publisher.casefold().strip()
        status = "registry_match" if publisher_match is not False else "publisher_mismatch"
        return {
            "status": status,
            "registry": "crossref",
            "registered_doi": registered_doi,
            "registered_publisher": registered_publisher,
            "publisher_match": publisher_match,
            "title": (message.get("title") or [None])[0],
            "type": message.get("type"),
            "published_print": message.get("published-print"),
            "published_online": message.get("published-online"),
            "metadata_scope": "doi_registration_only",
        }
