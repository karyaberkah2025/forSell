"""Source-bounded computational methods for Qur'anic and hadith textual research.

These methods analyze supplied, cited text and structured metadata. They do not
infer scientific truth from scripture, authenticate hadith, or replace tafsir,
takhrij, narrator criticism, or scholarly review.
"""
from __future__ import annotations

from collections import Counter
import hashlib
import re
import unicodedata
from typing import Any


_VERSE_KEY = re.compile(r"[1-9][0-9]{0,2}:[1-9][0-9]{0,2}", re.ASCII)
_ARABIC_LETTERS = re.compile(
    r"[\u0621-\u064A\u066E-\u06D3\u0750-\u077F\u08A0-\u08FF]+"
)
_NORMALIZATION_POLICY = "nfc_strip_tatweel_diacritics_preserve_letter_forms_v1"


class IslamicTextMethodError(ValueError):
    """A source-bounded Islamic text analysis input is invalid."""


def _bounded_text(value: Any, label: str, maximum: int) -> str:
    if type(value) is not str or not value.strip() or len(value) > maximum:
        raise IslamicTextMethodError(
            label + " must be a non-empty string of at most " + str(maximum) + " characters"
        )
    if any(unicodedata.category(char) == "Cc" and char not in "\n\r\t" for char in value):
        raise IslamicTextMethodError(label + " contains unsupported control characters")
    return value.strip()


def _https_source(value: Any, label: str = "source_uri") -> str:
    uri = _bounded_text(value, label, 2048)
    if not uri.startswith("https://") or any(char.isspace() for char in uri):
        raise IslamicTextMethodError(label + " must be an HTTPS source locator")
    return uri


def _normalise_arabic(text: str) -> str:
    nfc = unicodedata.normalize("NFC", text)
    return "".join(
        char for char in nfc
        if char != "\u0640" and unicodedata.category(char) != "Mn"
    )


def quran_arabic_text_statistics(payload: Any) -> dict[str, Any]:
    """Count Arabic text features for one explicitly sourced verse."""
    required = {"verse_key", "arabic_text", "source_uri", "source_edition"}
    if type(payload) is not dict or set(payload) != required:
        raise IslamicTextMethodError(
            "Qur'an text statistics require exactly verse_key, arabic_text, source_uri, source_edition"
        )
    verse_key = _bounded_text(payload["verse_key"], "verse_key", 16)
    if _VERSE_KEY.fullmatch(verse_key) is None:
        raise IslamicTextMethodError("verse_key must use surah:ayah notation")
    arabic_text = _bounded_text(payload["arabic_text"], "arabic_text", 16_384)
    source_uri = _https_source(payload["source_uri"])
    source_edition = _bounded_text(payload["source_edition"], "source_edition", 300)

    normalized = _normalise_arabic(arabic_text)
    tokens = _ARABIC_LETTERS.findall(normalized)
    letters = [char for token in tokens for char in token]
    token_counts = Counter(tokens)
    letter_counts = Counter(letters)
    if len(tokens) > 4096 or len(token_counts) > 2048:
        raise IslamicTextMethodError("verse exceeds the token or vocabulary budget")

    return {
        "method": "quran.arabic_text_statistics.v1",
        "evidence_type": "source_bounded_textual_linguistic_analysis",
        "verse_key": verse_key,
        "source_uri": source_uri,
        "source_edition": source_edition,
        "normalization_policy": _NORMALIZATION_POLICY,
        "raw_text_sha256": hashlib.sha256(arabic_text.encode("utf-8")).hexdigest(),
        "normalized_text_sha256": hashlib.sha256(normalized.encode("utf-8")).hexdigest(),
        "arabic_letter_count": len(letters),
        "token_count": len(tokens),
        "unique_token_count": len(token_counts),
        "letter_frequencies": dict(sorted(letter_counts.items())),
        "token_frequencies": dict(sorted(token_counts.items())),
        "interpretation_status": "descriptive_counts_only",
        "limitations": [
            "Counts apply only to the supplied verse text and named source edition.",
            "Diacritics and tatweel are removed; hamza and alif letter forms are preserved.",
            "Translation, tafsir, chronology, semantics and variant readings are not analyzed.",
            "Numerical patterns do not establish a scientific mechanism or theological conclusion.",
        ],
    }


def hadith_isnad_structure_audit(payload: Any) -> dict[str, Any]:
    """Audit a supplied structured narrator sequence without grading authenticity."""
    required = {
        "collection", "hadith_number", "source_uri", "narrators", "grade_records",
    }
    if type(payload) is not dict or set(payload) != required:
        raise IslamicTextMethodError(
            "hadith isnad audit requires exactly collection, hadith_number, source_uri, narrators, grade_records"
        )
    collection = _bounded_text(payload["collection"], "collection", 200)
    hadith_number = _bounded_text(payload["hadith_number"], "hadith_number", 64)
    source_uri = _https_source(payload["source_uri"])
    narrators = payload["narrators"]
    if type(narrators) is not list or not 1 <= len(narrators) <= 128:
        raise IslamicTextMethodError("narrators must be a list containing 1 to 128 names")
    normalized_names = []
    for index, narrator in enumerate(narrators):
        name = _bounded_text(narrator, "narrator[" + str(index) + "]", 300)
        normalized_names.append(unicodedata.normalize("NFC", name))
    duplicates = [
        {"name": name, "positions": [i + 1 for i, item in enumerate(normalized_names) if item == name]}
        for name, count in sorted(Counter(normalized_names).items()) if count > 1
    ]

    grade_records = payload["grade_records"]
    if type(grade_records) is not list or len(grade_records) > 32:
        raise IslamicTextMethodError("grade_records must be a list of at most 32 source attributions")
    normalized_grades = []
    for index, record in enumerate(grade_records):
        if type(record) is not dict or set(record) != {"grader", "grade", "source_uri"}:
            raise IslamicTextMethodError(
                "grade_records[" + str(index) + "] requires grader, grade and source_uri"
            )
        normalized_grades.append({
            "grader": _bounded_text(record["grader"], "grader", 200),
            "grade": _bounded_text(record["grade"], "grade", 200),
            "source_uri": _https_source(record["source_uri"], "grade source_uri"),
        })

    return {
        "method": "hadith.isnad_structure_audit.v1",
        "evidence_type": "source_bounded_hadith_metadata_audit",
        "collection": collection,
        "hadith_number": hadith_number,
        "source_uri": source_uri,
        "narrator_count": len(normalized_names),
        "chain_positions": [
            {"position": index + 1, "narrator": name}
            for index, name in enumerate(normalized_names)
        ],
        "repeated_exact_names": duplicates,
        "grade_attributions": normalized_grades,
        "chain_structure_status": "structured_names_supplied_not_independently_verified",
        "authenticity_assessment": "not_performed",
        "limitations": [
            "No narrator identity resolution, biography, chronology or meeting verification is performed.",
            "No jarh wa ta'dil or hadith authenticity grade is inferred.",
            "Source-provided grades remain separate attributions and may disagree.",
            "A structured chain is not proof of continuity or authenticity.",
        ],
    }


def _dispatch(method: str, inputs: tuple[Any, ...], parameters: dict[str, Any], seed: int | None):
    del parameters, seed
    if type(inputs) is not tuple or len(inputs) != 1:
        raise IslamicTextMethodError("Islamic text method requires exactly one input artifact")
    if method == "quran.arabic_text_statistics.v1":
        return quran_arabic_text_statistics(inputs[0])
    if method == "hadith.isnad_structure_audit.v1":
        return hadith_isnad_structure_audit(inputs[0])
    raise IslamicTextMethodError("unknown Islamic text method")


def registered_islamic_text_methods():
    """Return fixed, source-bounded Qur'an and hadith text methods."""
    identifiers = (
        "quran.arabic_text_statistics.v1",
        "hadith.isnad_structure_audit.v1",
    )
    return {
        identifier: (
            lambda inputs, parameters, seed, identifier=identifier:
            _dispatch(identifier, inputs, parameters, seed)
        )
        for identifier in identifiers
    }
