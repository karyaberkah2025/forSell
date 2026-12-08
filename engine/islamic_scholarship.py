"""Curated Islamic scholarship bibliography and provenance-aware source records.

This module indexes works and scholars as discovery metadata only. It does not
invent quotations, page numbers, fatwas, consensus, or scientific conclusions.
Full-text interpretation must be retrieved from a named edition and cited.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
from typing import Any

from engine.literature_sources import LiteratureRecord, LiteratureSearchResult


@dataclass(frozen=True, slots=True)
class IslamicScholarWork:
    scholar: str
    work: str
    genre: str
    period: str
    tradition_or_method: str
    source_type: str
    discovery_uri: str
    scope_note: str


_CATALOG = (
    IslamicScholarWork(
        "Muhammad ibn Jarir al-Tabari", "Jami' al-bayan 'an ta'wil ay al-Qur'an",
        "tafsir", "classical", "riwayah, language and transmitted reports",
        "classical_tafsir_bibliography", "https://archive.org/search?query=Jami%20al-bayan%20al-Tabari",
        "Bibliographic discovery record; verify edition, isnad discussion and exact passage.",
    ),
    IslamicScholarWork(
        "Isma'il ibn Kathir", "Tafsir al-Qur'an al-'Azim",
        "tafsir", "classical", "Qur'an, hadith and transmitted exegesis",
        "classical_tafsir_bibliography", "https://quran.com/tafsirs",
        "Use the named resource/edition; distinguish quoted reports from the mufassir's evaluation.",
    ),
    IslamicScholarWork(
        "Muhammad al-Qurtubi", "Al-Jami' li-ahkam al-Qur'an",
        "tafsir_and_legal_exegesis", "classical", "legal, linguistic and transmitted exegesis",
        "classical_tafsir_bibliography", "https://archive.org/search?query=al-Jami%20al-Qurtubi",
        "Legal and exegetical discussion; not a modern experimental science source.",
    ),
    IslamicScholarWork(
        "Fakhr al-Din al-Razi", "Mafatih al-ghayb",
        "tafsir", "classical", "theological, linguistic and philosophical analysis",
        "classical_tafsir_bibliography", "https://archive.org/search?query=Mafatih%20al-ghayb%20al-Razi",
        "Record argument and interpretive context; do not retrofit modern theories into it.",
    ),
    IslamicScholarWork(
        "Jalal al-Din al-Mahalli and Jalal al-Din al-Suyuti",
        "Tafsir al-Jalalayn", "tafsir", "classical",
        "concise linguistic and transmitted exegesis",
        "classical_tafsir_bibliography", "https://quran.com/tafsirs",
        "Identify which edition/translation is used and preserve verse-level references.",
    ),
    IslamicScholarWork(
        "Muhammad Shafi", "Ma'arif al-Qur'an",
        "tafsir", "modern", "traditional Sunni exegesis and legal discussion",
        "modern_tafsir_bibliography", "https://quran.com/tafsirs",
        "Verify translator, volume and page before attributing a detailed view.",
    ),
    IslamicScholarWork(
        "Abul A'la Maududi", "Tafhim al-Qur'an",
        "tafsir", "modern", "thematic, social and political exegesis",
        "modern_tafsir_bibliography", "https://archive.org/search?query=Tafhim%20al-Quran",
        "A particular exegetical approach; not a consensus statement.",
    ),
    IslamicScholarWork(
        "Muhammad al-Tahir ibn Ashur", "Al-Tahrir wa al-tanwir",
        "tafsir", "modern", "linguistic, maqasidi and contextual exegesis",
        "modern_tafsir_bibliography", "https://archive.org/search?query=al-Tahrir%20wa%20al-tanwir",
        "Record maqasid arguments separately from empirical hypotheses.",
    ),
    IslamicScholarWork(
        "Ibn Hajar al-'Asqalani", "Fath al-bari bi-sharh Sahih al-Bukhari",
        "hadith_commentary", "classical", "hadith commentary, transmission and jurisprudence",
        "classical_hadith_commentary_bibliography", "https://archive.org/search?query=Fath%20al-Bari",
        "Commentary on Sahih al-Bukhari; cite hadith number and exact commentary edition/page.",
    ),
    IslamicScholarWork(
        "Yahya ibn Sharaf al-Nawawi", "Al-Minhaj fi sharh Sahih Muslim",
        "hadith_commentary", "classical", "hadith commentary and jurisprudential analysis",
        "classical_hadith_commentary_bibliography", "https://archive.org/search?query=Sharh%20Sahih%20Muslim%20Nawawi",
        "Commentary on Sahih Muslim; preserve source hadith and commentator's own view separately.",
    ),
    IslamicScholarWork(
        "Ibn Rushd", "Bidayat al-mujtahid wa nihayat al-muqtasid",
        "comparative_fiqh", "classical", "comparative jurisprudence and disagreement analysis",
        "classical_fiqh_bibliography", "https://archive.org/search?query=Bidayat%20al-Mujtahid",
        "Useful for mapping juristic disagreement; not a natural-science evidence source.",
    ),
    IslamicScholarWork(
        "Abu Ishaq al-Shatibi", "Al-Muwafaqat",
        "usul_al_fiqh_and_maqasid", "classical", "legal theory and objectives of Islamic law",
        "classical_fiqh_bibliography", "https://archive.org/search?query=al-Muwafaqat%20al-Shatibi",
        "Normative/legal reasoning; distinguish its premises from empirical claims.",
    ),
)


def catalog_works() -> tuple[IslamicScholarWork, ...]:
    return _CATALOG


def catalog_search(query: str, *, max_results: int = 12) -> LiteratureSearchResult:
    if type(query) is not str or not query.strip() or len(query) > 512:
        raise ValueError("query must be 1 to 512 characters")
    if type(max_results) is not int or not 1 <= max_results <= 50:
        raise ValueError("max_results must be in [1, 50]")
    stopwords = {
        "a", "an", "and", "or", "the", "of", "for", "to", "in", "on",
        "dan", "atau", "yang", "tentang", "untuk", "dengan", "pada", "dari",
    }
    broad_topic_terms = {
        "quran", "qur'an", "al-qur'an", "alquran", "honey", "madu",
        "islam", "islamic", "tafsir", "hadith", "hadis", "fiqh",
        "scholar", "scholars", "ulama",
    }
    tokens = tuple(
        token for token in query.casefold().split()
        if len(token) > 2 and token not in stopwords and token not in broad_topic_terms
    )
    ranked = []
    for work in _CATALOG:
        # Rank only on bibliographic identity and genre. Scope notes are
        # explanatory metadata, not evidence that a work is about every
        # incidental topic mentioned in a note.
        haystack = " ".join((
            work.scholar, work.work, work.genre,
        )).casefold()
        score = sum(token in haystack for token in tokens)
        if score:
            ranked.append((score, work))
    ranked.sort(key=lambda item: (-item[0], item[1].scholar, item[1].work))
    selected = (
        [item[1] for item in ranked[:max_results]]
        if ranked
        else list(_CATALOG[:max_results])
    )
    captured = datetime.now(timezone.utc).isoformat()
    records = tuple(
        LiteratureRecord(
            provider="forSell Islamic Scholarship Catalog",
            record_id="islamic-work:" + hashlib.sha256(
                (work.scholar + "|" + work.work).encode("utf-8")
            ).hexdigest(),
            title=work.work + " — " + work.scholar,
            abstract=None,
            authors=(work.scholar,),
            journal=None,
            published_at=None,
            doi=None,
            uri=work.discovery_uri,
            source_type=work.source_type,
            peer_reviewed=None,
            source_metadata={
                "scholar": work.scholar,
                "work": work.work,
                "genre": work.genre,
                "period": work.period,
                "tradition_or_method": work.tradition_or_method,
                "scope_note": work.scope_note,
                "record_status": "bibliographic_discovery_only",
                "full_text_verified": False,
                "quotation_present": False,
                "edition_page_required": True,
            },
        )
        for work in selected
    )
    return LiteratureSearchResult(
        provider="forSell Islamic Scholarship Catalog",
        query=query.strip(),
        total_hits=len(records),
        records=records,
        captured_at=captured,
    )


def register_scholar_opinion(
    *,
    scholar: str,
    work: str,
    position_summary: str,
    source_uri: str,
    edition: str,
    locator: str,
    school_or_method: str | None = None,
    disagreement_note: str | None = None,
) -> dict[str, Any]:
    """Validate a user-researched scholarly position with explicit textual provenance."""
    fields = {
        "scholar": scholar, "work": work, "position_summary": position_summary,
        "source_uri": source_uri, "edition": edition, "locator": locator,
    }
    for name, value in fields.items():
        if type(value) is not str or not value.strip() or len(value) > 4000:
            raise ValueError(name + " must be a non-empty string of at most 4000 characters")
    if not source_uri.startswith(("https://", "http://")):
        raise ValueError("source_uri must be an HTTP(S) reference")
    if school_or_method is not None and (type(school_or_method) is not str or len(school_or_method) > 500):
        raise ValueError("school_or_method must be a string of at most 500 characters")
    if disagreement_note is not None and (type(disagreement_note) is not str or len(disagreement_note) > 2000):
        raise ValueError("disagreement_note must be a string of at most 2000 characters")
    return {
        "schema": "FORESELL-ISLAMIC-SCHOLAR-OPINION-1",
        **fields,
        "school_or_method": school_or_method,
        "disagreement_note": disagreement_note,
        "evidence_type": "scholarly_interpretation",
        "text_verified": False,
        "source_locator_provided": True,
        "position_status": "user_attested_not_independently_verified",
        "empirical_validation_status": "not_assessed",
        "captured_at": datetime.now(timezone.utc).isoformat(),
    }
