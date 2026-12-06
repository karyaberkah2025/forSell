"""Sunnah.com exact-reference hadith retrieval.

The official API requires an API key. It exposes collection/reference lookup,
not general full-text search; this adapter deliberately does not pretend otherwise.
"""
from __future__ import annotations

import json
import os
from urllib.parse import urlencode
from datetime import datetime, timezone

from engine.literature_sources import (
    LiteratureRecord,
    LiteratureSearchResult,
    LiteratureSourceError,
    _http_get,
)


def extract_hadith_references(query: str) -> tuple[str, ...]:
    """Extract only explicit collection-number citations; never guess hadith numbers."""
    import re

    if type(query) is not str or len(query) > 20_000:
        raise ValueError("query must be a string up to 20,000 characters")
    aliases = {
        "bukhari": "bukhari", "muslim": "muslim",
        "abudawud": "abudawud", "abu dawud": "abudawud",
        "tirmidhi": "tirmidhi", "at-tirmidhi": "tirmidhi",
        "nasai": "nasai", "nasa'i": "nasai",
        "ibnmajah": "ibnmajah", "ibn majah": "ibnmajah",
        "malik": "malik", "ahmad": "ahmad", "darimi": "darimi",
    }
    pattern = re.compile(
        r"\\b(bukhari|muslim|abudawud|abu\\s+dawud|tirmidhi|at-tirmidhi|"
        r"nasai|nasa'i|ibn\\s*majah|ibnmajah|malik|ahmad|darimi)"
        r"\\s*(?:hadith|hadis|no\\.?|number)?\\s*[:#-]?\\s*([0-9]+[a-z]?)",
        re.IGNORECASE,
    )
    found = []
    for match in pattern.finditer(query):
        key = match.group(1).casefold()
        key = key.replace("'", "")
        if key == "abu dawud":
            key = "abu dawud"
        if key in aliases:
            found.append(aliases[key] + ":" + match.group(2))
    return tuple(dict.fromkeys(found))[:20]


class SunnahComHadithSource:
    def __init__(self, api_key: str, *, timeout_seconds: int = 20, opener=None):
        if type(api_key) is not str or not api_key.strip() or len(api_key) > 2048:
            raise ValueError("Sunnah.com API key is required")
        if type(timeout_seconds) is not int or not 5 <= timeout_seconds <= 60:
            raise ValueError("timeout_seconds must be in [5, 60]")
        self._api_key = api_key
        self.timeout_seconds = timeout_seconds
        self._opener = opener

    def lookup_references(self, references: tuple[str, ...]) -> LiteratureSearchResult:
        import re

        if type(references) is not tuple or not 1 <= len(references) <= 20:
            raise ValueError("references must be a tuple containing 1 to 20 references")
        for reference in references:
            if type(reference) is not str or not re.fullmatch(
                r"[a-z][a-z0-9_-]{1,39}:[A-Za-z0-9.-]{1,40}",
                reference,
            ):
                raise ValueError("hadith references must use collection:number format")
        query = urlencode({"refs": ",".join(references)})
        payload = json.loads(_http_get(
            "https://api.sunnah.com/v1/hadiths/refs?" + query,
            timeout_seconds=self.timeout_seconds,
            user_agent="forSell-ResearchCore/0.1",
            headers={"X-API-Key": self._api_key, "Accept": "application/json"},
            opener=self._opener,
        ).decode("utf-8"))
        if type(payload) is not dict or type(payload.get("data")) is not list:
            raise LiteratureSourceError("Sunnah.com returned an invalid reference response")
        records = []
        for item in payload["data"]:
            if type(item) is not dict:
                continue
            collection = item.get("collection")
            number = item.get("hadithNumber")
            if type(collection) is not str or type(number) is not str:
                continue
            translations = item.get("hadith", [])
            if type(translations) is not list:
                translations = []
            for translated in translations:
                if type(translated) is not dict:
                    continue
                grades = translated.get("grades", [])
                if type(grades) is not list:
                    grades = []
                grade_records = [
                    {"graded_by": grade.get("graded_by"), "grade": grade.get("grade")}
                    for grade in grades if type(grade) is dict
                ]
                urn = translated.get("urn")
                records.append(LiteratureRecord(
                    provider="Sunnah.com",
                    record_id=(
                        "sunnah:" + str(urn) if type(urn) is int
                        else "sunnah:" + collection + ":" + number
                    ),
                    title=collection + " " + number,
                    abstract=translated.get("body") if type(translated.get("body")) is str else None,
                    authors=(),
                    journal=None,
                    published_at=None,
                    doi=None,
                    uri="https://sunnah.com/" + collection + ":" + number,
                    source_type="hadith_primary_text",
                    peer_reviewed=None,
                    source_metadata={
                        "collection": collection,
                        "book_number": item.get("bookNumber"),
                        "chapter_id": item.get("chapterId"),
                        "hadith_number": number,
                        "hadith_urn": urn,
                        "language": translated.get("lang"),
                        "chapter_title": translated.get("chapterTitle"),
                        "grades": grade_records,
                        "grade_scope": (
                            "source-provided grader attributions; no independent grading performed"
                        ),
                    },
                ))
        return LiteratureSearchResult(
            provider="Sunnah.com",
            query="Hadith references: " + ", ".join(references),
            total_hits=len(records),
            records=tuple(records),
            captured_at=datetime.now(timezone.utc).isoformat(),
        )


def sunnah_com_from_environment(*, timeout_seconds: int = 20, opener=None):
    api_key = os.environ.get("SUNNAH_COM_API_KEY", "")
    if not api_key:
        raise RuntimeError(
            "SUNNAH_COM_API_KEY is required; request access from the official Sunnah.com API"
        )
    return SunnahComHadithSource(
        api_key, timeout_seconds=timeout_seconds, opener=opener,
    )
