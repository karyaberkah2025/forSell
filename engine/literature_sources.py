"""Primary-source literature adapters for Europe PMC and arXiv.

The adapters retrieve bibliographic metadata and abstracts/preprint summaries only.
They preserve provider identifiers and source URLs; an article's peer-review status
is never inferred from database inclusion or preprint availability.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import math
import re
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
import xml.etree.ElementTree as ET

from engine.artifact_store import canonicalize_to_bytes


class LiteratureSourceError(RuntimeError):
    """A literature API request or response violated the adapter contract."""


_MAX_RESPONSE_BYTES = 12 * 1024 * 1024
_EPMC_ENDPOINT = "https://www.ebi.ac.uk/europepmc/webservices/rest/search"
_ARXIV_ENDPOINT = "https://export.arxiv.org/api/query"
_ATOM = "{http://www.w3.org/2005/Atom}"
_ARXIV = "{http://arxiv.org/schemas/atom}"
_ARXIV_CALL_LOCK = threading.Lock()
_ARXIV_LAST_CALL = 0.0


@dataclass(frozen=True, slots=True)
class LiteratureRecord:
    provider: str
    record_id: str
    title: str
    abstract: str | None
    authors: tuple[str, ...]
    journal: str | None
    published_at: str | None
    doi: str | None
    uri: str
    source_type: str
    peer_reviewed: bool | None = None

    def to_source_material(self, *, captured_at: str | None = None):
        """Convert provider metadata to the immutable Research Core source contract."""
        from engine.core import SourceMaterial

        captured = captured_at or datetime.now(timezone.utc).isoformat()
        payload = {
            "schema": "FORESELL-LITERATURE-SOURCE-SNAPSHOT-1",
            "provider": self.provider,
            "record_id": self.record_id,
            "title": self.title,
            "abstract": self.abstract,
            "authors": list(self.authors),
            "journal": self.journal,
            "published_at": self.published_at,
            "doi": self.doi,
            "uri": self.uri,
            "source_type": self.source_type,
            "peer_reviewed": self.peer_reviewed,
            "content_scope": "bibliographic metadata and abstract/summary only",
        }
        return SourceMaterial(
            uri=self.uri,
            media_type="application/json",
            captured_at=captured,
            content=canonicalize_to_bytes(payload).decode("utf-8"),
            publisher=self.provider,
            authors=self.authors,
            published_at=self.published_at,
            doi=self.doi,
            source_type=self.source_type,
            peer_reviewed=self.peer_reviewed,
            independence_group=self.provider + ":" + self.record_id,
        )


@dataclass(frozen=True, slots=True)
class LiteratureSearchResult:
    provider: str
    query: str
    total_hits: int
    records: tuple[LiteratureRecord, ...]
    captured_at: str


def _validate_query(query: Any) -> str:
    if type(query) is not str or not query.strip() or len(query) > 2_000:
        raise ValueError("literature query must be a non-empty string up to 2000 characters")
    if any(ord(char) < 32 for char in query):
        raise ValueError("literature query contains control characters")
    return query.strip()


def _http_get(url: str, *, timeout_seconds: int, user_agent: str,
              opener=None) -> bytes:
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise ValueError("timeout_seconds must be in [1, 60]")
    if type(user_agent) is not str or not user_agent.strip() or len(user_agent) > 256:
        raise ValueError("user_agent must be a non-empty string up to 256 characters")
    request = Request(url, headers={
        "Accept": "application/json, application/atom+xml, application/xml",
        "User-Agent": user_agent,
    }, method="GET")
    open_url = opener or urlopen
    try:
        with open_url(request, timeout=timeout_seconds) as response:
            status = getattr(response, "status", 200)
            if status != 200:
                raise LiteratureSourceError("literature API returned HTTP " + str(status))
            content = response.read(_MAX_RESPONSE_BYTES + 1)
    except LiteratureSourceError:
        raise
    except (HTTPError, URLError, TimeoutError, OSError) as exc:
        raise LiteratureSourceError(
            "literature API request failed: " + type(exc).__name__
        ) from exc
    if len(content) > _MAX_RESPONSE_BYTES:
        raise LiteratureSourceError("literature API response exceeds the 12 MiB limit")
    if not content:
        raise LiteratureSourceError("literature API returned an empty response")
    return content


def _epmc_record(raw: Any) -> LiteratureRecord:
    if type(raw) is not dict:
        raise LiteratureSourceError("Europe PMC result record must be an object")
    source = raw.get("source")
    record_id = raw.get("id")
    title = raw.get("title")
    if any(type(value) is not str or not value.strip()
           for value in (source, record_id, title)):
        raise LiteratureSourceError("Europe PMC record is missing source, id or title")
    authors_string = raw.get("authorString")
    if type(authors_string) is not str:
        authors_string = ""
    authors = tuple(
        item.strip() for item in authors_string.split(",") if item.strip()
    )
    doi = raw.get("doi")
    if type(doi) is not str or not doi.strip():
        doi = None
    pub_type_container = raw.get("pubTypeList")
    pub_types = (
        pub_type_container.get("pubType", [])
        if type(pub_type_container) is dict else []
    )
    if type(pub_types) is not list:
        pub_types = []
    source_type = "; ".join(
        item.strip() for item in pub_types if type(item) is str and item.strip()
    ) or "publication"
    journal = raw.get("journalTitle")
    if type(journal) is not str or not journal.strip():
        journal_info = raw.get("journalInfo")
        journal_data = (
            journal_info.get("journal")
            if type(journal_info) is dict else None
        )
        journal = (
            journal_data.get("title")
            if type(journal_data) is dict else None
        )
    if type(journal) is not str or not journal.strip():
        journal = None
    published_at = raw.get("firstPublicationDate") or raw.get("pubYear")
    if type(published_at) not in (str, int):
        published_at = None
    abstract = raw.get("abstractText")
    if type(abstract) is not str or not abstract.strip():
        abstract = None
    return LiteratureRecord(
        provider="Europe PMC",
        record_id=source + ":" + record_id,
        title=re.sub(r"\s+", " ", title).strip(),
        abstract=abstract,
        authors=authors,
        journal=journal,
        published_at=str(published_at) if published_at is not None else None,
        doi=doi,
        uri=f"https://europepmc.org/article/{source}/{record_id}",
        source_type=source_type,
        peer_reviewed=None,
    )


def search_europe_pmc(
    query: str,
    *,
    max_results: int = 25,
    sort_by_date: bool = False,
    timeout_seconds: int = 20,
    user_agent: str = "forSell-ResearchCore/0.1",
    opener=None,
) -> LiteratureSearchResult:
    """Search Europe PMC metadata/abstract records (resultType=core)."""
    normalized_query = _validate_query(query)
    if type(max_results) is not int or not 1 <= max_results <= 1_000:
        raise ValueError("max_results must be in [1, 1000]")
    if type(sort_by_date) is not bool:
        raise TypeError("sort_by_date must be boolean")
    params = {
        "query": normalized_query,
        "resultType": "core",
        "format": "json",
        "pageSize": max_results,
    }
    if sort_by_date:
        params["sort"] = "P_PDATE_D desc"
    url = _EPMC_ENDPOINT + "?" + urlencode(params)
    raw = _http_get(
        url, timeout_seconds=timeout_seconds, user_agent=user_agent, opener=opener,
    )
    try:
        payload = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LiteratureSourceError("Europe PMC returned malformed JSON") from exc
    if type(payload) is not dict or type(payload.get("resultList")) is not dict:
        raise LiteratureSourceError("Europe PMC response is missing resultList")
    records_raw = payload["resultList"].get("result")
    if type(records_raw) is not list:
        raise LiteratureSourceError("Europe PMC resultList.result must be a list")
    total_hits = payload.get("hitCount", len(records_raw))
    if type(total_hits) not in (int, str) or not str(total_hits).isdigit():
        raise LiteratureSourceError("Europe PMC hitCount is malformed")
    records = tuple(_epmc_record(item) for item in records_raw)
    return LiteratureSearchResult(
        provider="Europe PMC",
        query=normalized_query,
        total_hits=int(total_hits),
        records=records,
        captured_at=datetime.now(timezone.utc).isoformat(),
    )


def _arxiv_record(raw: ET.Element) -> LiteratureRecord:
    title = raw.findtext(_ATOM + "title")
    record_uri = raw.findtext(_ATOM + "id")
    published = raw.findtext(_ATOM + "published")
    summary = raw.findtext(_ATOM + "summary")
    if any(type(value) is not str or not value.strip()
           for value in (title, record_uri, published)):
        raise LiteratureSourceError("arXiv Atom entry is missing title, id or published date")
    authors = tuple(
        author.findtext(_ATOM + "name", default="").strip()
        for author in raw.findall(_ATOM + "author")
        if author.findtext(_ATOM + "name", default="").strip()
    )
    doi = raw.findtext(_ARXIV + "doi")
    if type(doi) is not str or not doi.strip():
        doi = None
    record_id = record_uri.rstrip("/").split("/")[-1]
    return LiteratureRecord(
        provider="arXiv",
        record_id=record_id,
        title=re.sub(r"\s+", " ", title).strip(),
        abstract=re.sub(r"\s+", " ", summary).strip() if summary else None,
        authors=authors,
        journal=None,
        published_at=published,
        doi=doi,
        uri="https://arxiv.org/abs/" + record_id,
        source_type="preprint",
        peer_reviewed=None,
    )


def search_arxiv(
    query: str,
    *,
    max_results: int = 25,
    sort_by_date: bool = False,
    timeout_seconds: int = 30,
    user_agent: str = "forSell-ResearchCore/0.1",
    min_interval_seconds: float = 3.0,
    opener=None,
) -> LiteratureSearchResult:
    """Search arXiv Atom API with a polite default 3-second call interval."""
    global _ARXIV_LAST_CALL
    normalized_query = _validate_query(query)
    if type(max_results) is not int or not 1 <= max_results <= 2_000:
        raise ValueError("max_results must be in [1, 2000]")
    if type(sort_by_date) is not bool:
        raise TypeError("sort_by_date must be boolean")
    if (type(min_interval_seconds) not in (int, float)
            or not math.isfinite(float(min_interval_seconds))
            or not 0 <= float(min_interval_seconds) <= 60):
        raise ValueError("min_interval_seconds must be finite and in [0, 60]")
    params = {
        "search_query": normalized_query,
        "start": 0,
        "max_results": max_results,
    }
    if sort_by_date:
        params.update({"sortBy": "lastUpdatedDate", "sortOrder": "descending"})
    url = _ARXIV_ENDPOINT + "?" + urlencode(params)
    with _ARXIV_CALL_LOCK:
        delay = float(min_interval_seconds) - (time.monotonic() - _ARXIV_LAST_CALL)
        if delay > 0:
            time.sleep(delay)
        raw = _http_get(
            url, timeout_seconds=timeout_seconds, user_agent=user_agent, opener=opener,
        )
        _ARXIV_LAST_CALL = time.monotonic()
    if b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper():
        raise LiteratureSourceError("arXiv XML document types and entities are not accepted")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise LiteratureSourceError("arXiv returned malformed Atom XML") from exc
    entries = root.findall(_ATOM + "entry")
    total_text = root.findtext("{http://a9.com/-/opensearch/1.1/}totalResults")
    try:
        total_hits = int(total_text) if total_text is not None else len(entries)
    except ValueError as exc:
        raise LiteratureSourceError("arXiv totalResults field is malformed") from exc
    records = tuple(_arxiv_record(item) for item in entries)
    return LiteratureSearchResult(
        provider="arXiv",
        query=normalized_query,
        total_hits=total_hits,
        records=records,
        captured_at=datetime.now(timezone.utc).isoformat(),
    )
