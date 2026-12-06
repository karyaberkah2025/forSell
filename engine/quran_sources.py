"""Authenticated Quran Foundation search adapter.

Uses the current OAuth2 Search API. Legacy unauthenticated Quran.com API v4
endpoints are intentionally not used.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
import os
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


class QuranSourceError(RuntimeError):
    """Quran Foundation API or response contract error."""


_MAX_RESPONSE_BYTES = 2 * 1024 * 1024


class QuranFoundationSearch:
    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str,
        environment: str = "production",
        timeout_seconds: int = 20,
        opener=None,
    ):
        if type(client_id) is not str or not client_id.strip() or len(client_id) > 1024:
            raise ValueError("Quran Foundation client_id is required")
        if type(client_secret) is not str or not client_secret.strip() or len(client_secret) > 4096:
            raise ValueError("Quran Foundation client_secret is required")
        if environment not in {"production", "prelive"}:
            raise ValueError("environment must be production or prelive")
        if type(timeout_seconds) is not int or not 5 <= timeout_seconds <= 60:
            raise ValueError("timeout_seconds must be in [5, 60]")
        self.client_id = client_id
        self._client_secret = client_secret
        self.environment = environment
        self.timeout_seconds = timeout_seconds
        self._opener = opener or urlopen
        if environment == "prelive":
            self._oauth_base = "https://prelive-oauth2.quran.foundation"
            self._api_base = "https://apis-prelive.quran.foundation"
        else:
            self._oauth_base = "https://oauth2.quran.foundation"
            self._api_base = "https://apis.quran.foundation"
        self._token: str | None = None
        self._token_expiry = 0.0

    def _request(self, request: Request) -> dict[str, Any]:
        try:
            with self._opener(request, timeout=self.timeout_seconds) as response:
                status = getattr(response, "status", 200)
                if status != 200:
                    raise QuranSourceError("Quran Foundation returned HTTP " + str(status))
                raw = response.read(_MAX_RESPONSE_BYTES + 1)
        except QuranSourceError:
            raise
        except HTTPError as exc:
            raise QuranSourceError("Quran Foundation HTTP " + str(exc.code)) from exc
        except (URLError, TimeoutError, OSError) as exc:
            raise QuranSourceError("Quran Foundation request failed: " + type(exc).__name__) from exc
        if len(raw) > _MAX_RESPONSE_BYTES:
            raise QuranSourceError("Quran Foundation response exceeds the 2 MiB limit")
        try:
            result = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise QuranSourceError("Quran Foundation returned invalid JSON") from exc
        if type(result) is not dict:
            raise QuranSourceError("Quran Foundation response must be a JSON object")
        return result

    def _access_token(self) -> str:
        import time

        if self._token and time.time() < self._token_expiry - 60:
            return self._token
        credentials = base64.b64encode(
            (self.client_id + ":" + self._client_secret).encode("utf-8")
        ).decode("ascii")
        body = urlencode({
            "grant_type": "client_credentials",
            "scope": "search",
        }).encode("ascii")
        request = Request(
            self._oauth_base + "/oauth2/token",
            data=body,
            headers={
                "Authorization": "Basic " + credentials,
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
                "User-Agent": "forSell-ResearchCore/0.1",
            },
            method="POST",
        )
        token_payload = self._request(request)
        token = token_payload.get("access_token")
        expires = token_payload.get("expires_in", 3600)
        if type(token) is not str or not token or type(expires) is not int or expires < 60:
            raise QuranSourceError("Quran Foundation returned an invalid OAuth token")
        self._token = token
        self._token_expiry = time.time() + expires
        return token

    def search(self, query: str, *, max_results: int = 20,
               translation_ids: tuple[int, ...] = ()) -> dict[str, Any]:
        if type(query) is not str or not query.strip() or len(query) > 512:
            raise ValueError("Quran search query must be 1 to 512 characters")
        if type(max_results) is not int or not 1 <= max_results <= 50:
            raise ValueError("max_results must be in [1, 50]")
        if type(translation_ids) is not tuple or len(translation_ids) > 20 or any(
            type(item) is not int or item < 1 for item in translation_ids
        ):
            raise ValueError("translation_ids must be a tuple of positive integer IDs")
        parameters = {
            "mode": "advanced",
            "query": query.strip(),
            "page": "1",
            "size": str(max_results),
            "get_text": "1",
            "highlight": "0",
        }
        if translation_ids:
            parameters["translation_ids"] = ",".join(str(item) for item in translation_ids)
        request = Request(
            self._api_base + "/api/v1/search?" + urlencode(parameters),
            headers={
                "x-auth-token": self._access_token(),
                "x-client-id": self.client_id,
                "Accept": "application/json",
                "User-Agent": "forSell-ResearchCore/0.1",
            },
            method="GET",
        )
        payload = self._request(request)
        result = payload.get("result", {})
        verses = result.get("verses", []) if type(result) is dict else []
        if type(verses) is not list:
            raise QuranSourceError("Quran search response has an invalid verses list")
        records = []
        for verse in verses:
            if type(verse) is not dict:
                continue
            key = verse.get("key")
            if type(key) not in (str, int):
                continue
            records.append({
                "provider": "Quran Foundation",
                "record_id": str(key),
                "title": "Qur'an " + str(key),
                "verse_key": str(key),
                "arabic": verse.get("arabic"),
                "text": verse.get("name"),
                "uri": "https://quran.com/" + str(key),
                "source_type": "quran_primary_text_search_result",
                "peer_reviewed": None,
                "captured_at": datetime.now(timezone.utc).isoformat(),
                "content_scope": (
                    "Quran Foundation Search API result; preserve Arabic source text, "
                    "translation/index match and verse key separately"
                ),
            })
        pagination = payload.get("pagination", {})
        total = pagination.get("total_records", len(records)) if type(pagination) is dict else len(records)
        if type(total) is not int or total < 0:
            total = len(records)
        from engine.literature_sources import LiteratureRecord, LiteratureSearchResult

        captured_at = datetime.now(timezone.utc).isoformat()
        literature_records = tuple(
            LiteratureRecord(
                provider="Quran Foundation",
                record_id=record["record_id"],
                title=record["title"],
                abstract=record.get("text") or record.get("arabic"),
                authors=(),
                journal=None,
                published_at=None,
                doi=None,
                uri=record["uri"],
                source_type="quran_primary_text_search_result",
                peer_reviewed=None,
                source_metadata={
                    "verse_key": record["verse_key"],
                    "arabic_text": record.get("arabic"),
                    "matched_text": record.get("text"),
                    "content_scope": record["content_scope"],
                    "source_scope": "quran_search_results_not_tafsir_or_fatwa",
                },
            )
            for record in records
        )
        return LiteratureSearchResult(
            provider="Quran Foundation",
            query=query.strip(),
            total_hits=total,
            records=literature_records,
            captured_at=captured_at,
        )


def quran_search_from_environment(*, opener=None, timeout_seconds: int = 20):
    client_id = os.environ.get("QF_CLIENT_ID", "")
    client_secret = os.environ.get("QF_CLIENT_SECRET", "")
    if not client_id or not client_secret:
        raise QuranSourceError(
            "QF_CLIENT_ID and QF_CLIENT_SECRET are required; request the Quran Foundation Search scope"
        )
    environment = os.environ.get("QF_ENV", "production")
    return QuranFoundationSearch(
        client_id=client_id,
        client_secret=client_secret,
        environment=environment,
        timeout_seconds=timeout_seconds,
        opener=opener,
    )
