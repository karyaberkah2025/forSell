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
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen
import xml.etree.ElementTree as ET

from engine.artifact_store import canonicalize_to_bytes


class LiteratureSourceError(RuntimeError):
    """A literature API request or response violated the adapter contract."""


_MAX_RESPONSE_BYTES = 12 * 1024 * 1024
_EPMC_ENDPOINT = "https://www.ebi.ac.uk/europepmc/webservices/rest/search"
_ARXIV_ENDPOINT = "https://export.arxiv.org/api/query"
_CLINICAL_TRIALS_ENDPOINT = "https://clinicaltrials.gov/api/v2/studies"
_CLINICAL_TRIALS_FIELDS = ",".join((
    "NCTId", "BriefTitle", "BriefSummary", "OverallStatus", "StudyType",
    "Phase", "Condition", "InterventionName", "PrimaryOutcomeMeasure",
    "StudyFirstPostDate", "StartDate", "CompletionDate", "LeadSponsorName",
    "HasResults",
))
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
    registry_status: str | None = None
    study_type: str | None = None
    phases: tuple[str, ...] = ()
    conditions: tuple[str, ...] = ()
    interventions: tuple[str, ...] = ()
    primary_outcomes: tuple[str, ...] = ()
    start_date: str | None = None
    completion_date: str | None = None
    lead_sponsor: str | None = None
    results_available: bool | None = None
    source_metadata: dict[str, Any] | None = None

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
            "registry_status": self.registry_status,
            "study_type": self.study_type,
            "phases": list(self.phases),
            "conditions": list(self.conditions),
            "interventions": list(self.interventions),
            "primary_outcomes": list(self.primary_outcomes),
            "start_date": self.start_date,
            "completion_date": self.completion_date,
            "lead_sponsor": self.lead_sponsor,
            "results_available": self.results_available,
            "source_metadata": self.source_metadata,
            "content_scope": _literature_record_content_scope(self),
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


def _literature_record_content_scope(record: LiteratureRecord) -> str:
    """Return the exact evidentiary scope of a record, not a provider-wide guess."""
    metadata = record.source_metadata if type(record.source_metadata) is dict else {}
    source_type = record.source_type

    if source_type == "quran_primary_text_search_result":
        return (
            str(metadata.get("content_scope") or
                "Qur'an primary-text search result with explicit verse key; not tafsir or fatwa")
        )
    if source_type == "hadith_primary_text":
        source_scope = metadata.get("source_scope")
        grade_scope = metadata.get("grade_scope")
        details = [
            "primary hadith text transcribed by the named provider",
            str(source_scope) if type(source_scope) is str else None,
            str(grade_scope) if type(grade_scope) is str else
                "hadith grading is not independently adjudicated by forSell",
        ]
        return "; ".join(item for item in details if item)
    if source_type == "tafsir_secondary_interpretation":
        source_scope = metadata.get("source_scope")
        return (
            "secondary tafsir interpretation tied to its named resource and ayah; "
            + (source_scope if type(source_scope) is str else
               "not primary Qur'anic wording or empirical evidence")
        )
    if record.provider == "forSell Islamic Scholarship Catalog":
        return (
            "bibliographic discovery only; full text, edition, page and quoted passage "
            "have not been independently verified"
        )
    if record.provider == "PubChem":
        return (
            "chemical identity and database properties only; no pharmacological efficacy, "
            "dose, safety or clinical conclusion"
        )
    if record.provider == "ClinicalTrials.gov":
        return (
            "clinical-trial registry metadata and reported registry status only; "
            "not a peer-reviewed results audit"
        )

    for key in ("content_scope", "evidence_scope", "source_scope"):
        value = metadata.get(key)
        if type(value) is str and value.strip():
            return value[:2_000]
    return (
        "bibliographic metadata, abstracts/preprint summaries and registry metadata only; "
        "no full-text or independent result audit"
    )


def _literature_search_source_scope(result: LiteratureSearchResult) -> str:
    """Summarize exactly which source classes a search result returned."""
    source_types = sorted({
        record.source_type for record in result.records
        if type(record.source_type) is str and record.source_type
    })
    if result.provider == "Quran Foundation Hadith":
        return "Quran Foundation Content API hadith primary-text endpoint linked to an explicit ayah"
    if result.provider == "Quran Foundation Tafsir":
        return "Quran Foundation Content API named secondary tafsir endpoint; interpretation, not empirical evidence"
    if result.provider == "Quran Foundation":
        return "Qur'an primary-text search results; not tafsir or fatwa"
    if result.provider == "Sunnah.com":
        return "exact-reference hadith primary-text lookup; source-provided gradings are not independently adjudicated"
    if result.provider == "forSell Islamic Scholarship Catalog":
        return "bibliographic discovery catalogue only; not verified full-text scholarship"
    if result.provider == "PubChem":
        return "chemical identity and database property records only"
    if result.provider == "ClinicalTrials.gov":
        return "clinical trial registry metadata only"
    if source_types:
        return "registered literature provider results: " + ", ".join(source_types)
    return "provider search metadata; no records were returned"


def _validate_query(query: Any) -> str:
    if type(query) is not str or not query.strip() or len(query) > 2_000:
        raise ValueError("literature query must be a non-empty string up to 2000 characters")
    if any(ord(char) < 32 for char in query):
        raise ValueError("literature query contains control characters")
    return query.strip()


def _http_get(url: str, *, timeout_seconds: int, user_agent: str,
              opener=None, headers: dict[str, str] | None = None) -> bytes:
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise ValueError("timeout_seconds must be in [1, 60]")
    if type(user_agent) is not str or not user_agent.strip() or len(user_agent) > 256:
        raise ValueError("user_agent must be a non-empty string up to 256 characters")
    request_headers = {
        "Accept": "application/json, application/atom+xml, application/xml",
        "User-Agent": user_agent,
    }
    if headers is not None:
        if type(headers) is not dict or any(
            type(key) is not str or type(value) is not str
            or len(key) > 128 or len(value) > 4096
            for key, value in headers.items()
        ):
            raise ValueError("headers must be a bounded string-to-string dictionary")
        request_headers.update(headers)
    request = Request(url, headers=request_headers, method="GET")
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


def _nested_dict(parent: Any, key: str) -> dict[str, Any]:
    value = parent.get(key) if type(parent) is dict else None
    return value if type(value) is dict else {}


def _partial_date(module: dict[str, Any], key: str) -> str | None:
    structured = module.get(key)
    if type(structured) is dict:
        value = structured.get("date")
    else:
        value = structured
    return value if type(value) is str and value.strip() else None


def _string_tuple(value: Any, *, key: str | None = None) -> tuple[str, ...]:
    if type(value) is not list:
        return ()
    output = []
    for item in value:
        candidate = item.get(key) if key and type(item) is dict else item
        if type(candidate) is str and candidate.strip():
            output.append(re.sub(r"\s+", " ", candidate).strip())
    return tuple(output)


def _clinical_trial_record(raw: Any) -> LiteratureRecord:
    if type(raw) is not dict:
        raise LiteratureSourceError("ClinicalTrials.gov study record must be an object")
    protocol = _nested_dict(raw, "protocolSection")
    identity = _nested_dict(protocol, "identificationModule")
    status = _nested_dict(protocol, "statusModule")
    description = _nested_dict(protocol, "descriptionModule")
    design = _nested_dict(protocol, "designModule")
    conditions_module = _nested_dict(protocol, "conditionsModule")
    interventions_module = _nested_dict(protocol, "armsInterventionsModule")
    outcomes_module = _nested_dict(protocol, "outcomesModule")
    sponsor_module = _nested_dict(protocol, "sponsorCollaboratorsModule")
    lead_sponsor = _nested_dict(sponsor_module, "leadSponsor")

    nct_id = identity.get("nctId")
    title = identity.get("briefTitle") or identity.get("officialTitle")
    if (type(nct_id) is not str or re.fullmatch(r"NCT[0-9]{8}", nct_id) is None
            or type(title) is not str or not title.strip()):
        raise LiteratureSourceError("ClinicalTrials.gov record is missing a valid NCT ID or title")

    phases = _string_tuple(design.get("phases"))
    conditions = _string_tuple(conditions_module.get("conditions"))
    interventions = _string_tuple(interventions_module.get("interventions"), key="name")
    primary_outcomes = _string_tuple(outcomes_module.get("primaryOutcomes"), key="measure")

    registry_status = status.get("overallStatus")
    study_type = design.get("studyType")
    sponsor_name = lead_sponsor.get("name")
    for label, value in (
        ("overall status", registry_status),
        ("study type", study_type),
        ("lead sponsor", sponsor_name),
    ):
        if value is not None and (type(value) is not str or len(value) > 2_000):
            raise LiteratureSourceError("ClinicalTrials.gov " + label + " is malformed")

    first_posted = _partial_date(status, "studyFirstPostDateStruct")
    first_submitted = _partial_date(status, "studyFirstSubmitDateStruct")
    if first_posted is None:
        first_posted = status.get("studyFirstPostDate")
    if first_submitted is None:
        first_submitted = status.get("studyFirstSubmitDate")
    published_at = first_posted or first_submitted
    start_date = _partial_date(status, "startDateStruct")
    completion_date = _partial_date(status, "completionDateStruct")
    brief_summary = description.get("briefSummary")
    if type(brief_summary) is not str or not brief_summary.strip():
        brief_summary = None
    if brief_summary is not None:
        brief_summary = re.sub(r"\s+", " ", brief_summary).strip()
    has_results = raw.get("hasResults")
    if type(has_results) is not bool:
        has_results = None

    return LiteratureRecord(
        provider="ClinicalTrials.gov",
        record_id=nct_id,
        title=re.sub(r"\s+", " ", title).strip(),
        abstract=brief_summary,
        authors=(),
        journal=None,
        published_at=published_at if type(published_at) is str else None,
        doi=None,
        uri="https://clinicaltrials.gov/study/" + nct_id,
        source_type="clinical_trial_registry",
        # Registry presence does not imply peer review or completed results.
        peer_reviewed=None,
        registry_status=registry_status,
        study_type=study_type,
        phases=phases,
        conditions=conditions,
        interventions=interventions,
        primary_outcomes=primary_outcomes,
        start_date=start_date,
        completion_date=completion_date,
        lead_sponsor=sponsor_name,
        results_available=has_results,
    )


def search_clinical_trials(
    query: str,
    *,
    max_results: int = 25,
    timeout_seconds: int = 20,
    user_agent: str = "forSell-ResearchCore/0.1",
    opener=None,
) -> LiteratureSearchResult:
    """Search the ClinicalTrials.gov v2 registry; results remain registry records."""
    normalized_query = _validate_query(query)
    if type(max_results) is not int or not 1 <= max_results <= 1_000:
        raise ValueError("max_results must be in [1, 1000]")
    params = {
        "format": "json",
        "query.term": normalized_query,
        "pageSize": max_results,
        "countTotal": "true",
        "fields": _CLINICAL_TRIALS_FIELDS,
    }
    url = _CLINICAL_TRIALS_ENDPOINT + "?" + urlencode(params)
    raw_bytes = _http_get(
        url,
        timeout_seconds=timeout_seconds,
        user_agent=user_agent,
        opener=opener,
    )
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LiteratureSourceError("ClinicalTrials.gov returned malformed JSON") from exc
    if type(payload) is not dict:
        raise LiteratureSourceError("ClinicalTrials.gov response must be an object")
    raw_studies = payload.get("studies")
    total_hits = payload.get("totalCount")
    if type(raw_studies) is not list:
        raise LiteratureSourceError("ClinicalTrials.gov response is missing studies array")
    if type(total_hits) is not int or total_hits < 0:
        raise LiteratureSourceError("ClinicalTrials.gov totalCount must be a non-negative integer")
    if len(raw_studies) > max_results:
        raise LiteratureSourceError("ClinicalTrials.gov returned more studies than requested")
    records = tuple(_clinical_trial_record(item) for item in raw_studies)
    return LiteratureSearchResult(
        provider="ClinicalTrials.gov",
        query=normalized_query,
        total_hits=total_hits,
        records=records,
        captured_at=datetime.now(timezone.utc).isoformat(),
    )


def search_openalex(query: str, *, max_results: int = 12,
                    timeout_seconds: int = 20, opener=None) -> LiteratureSearchResult:
    """Search OpenAlex scholarly works and reconstruct available inverted-index abstracts."""
    normalized = _validate_query(query)
    if type(max_results) is not int or not 1 <= max_results <= 100:
        raise ValueError("max_results must be in [1, 100]")
    parameters = urlencode({
        "search": normalized,
        "per-page": max_results,
        "select": (
            "id,doi,title,publication_year,type,authorships,primary_location,"
            "open_access,cited_by_count,abstract_inverted_index"
        ),
    })
    payload = json.loads(_http_get(
        "https://api.openalex.org/works?" + parameters,
        timeout_seconds=timeout_seconds,
        user_agent="forSell-ResearchCore/0.1",
        opener=opener,
    ).decode("utf-8"))
    if type(payload) is not dict or type(payload.get("results")) is not list:
        raise LiteratureSourceError("OpenAlex returned an invalid works response")
    records = []
    for raw in payload["results"]:
        if type(raw) is not dict:
            continue
        work_id = raw.get("id")
        title = raw.get("title")
        if type(work_id) is not str or not work_id.startswith("https://openalex.org/"):
            continue
        if type(title) is not str or not title.strip():
            continue
        inverted = raw.get("abstract_inverted_index")
        abstract = None
        if type(inverted) is dict:
            positions = {}
            for token, indexes in inverted.items():
                if type(token) is not str or type(indexes) is not list:
                    continue
                for position in indexes:
                    if type(position) is int and 0 <= position <= 100_000:
                        positions[position] = token
            if positions:
                abstract = " ".join(positions[index] for index in sorted(positions))
        authorships = raw.get("authorships", [])
        authors = tuple(
            item.get("author", {}).get("display_name")
            for item in authorships[:100]
            if type(item) is dict
            and type(item.get("author")) is dict
            and type(item["author"].get("display_name")) is str
        ) if type(authorships) is list else ()
        doi = raw.get("doi")
        if type(doi) is not str:
            doi = None
        year = raw.get("publication_year")
        published = str(year) if type(year) is int and 1000 <= year <= 9999 else None
        records.append(LiteratureRecord(
            provider="OpenAlex",
            record_id=work_id.rsplit("/", 1)[-1],
            title=title.strip(),
            abstract=abstract,
            authors=authors,
            journal=None,
            published_at=published,
            doi=doi,
            uri=work_id,
            source_type="scholarly_work_metadata",
            peer_reviewed=None,
            source_metadata={
                "openalex_id": work_id,
                "work_type": raw.get("type"),
                "cited_by_count": raw.get("cited_by_count"),
                "open_access": raw.get("open_access"),
                "primary_location": raw.get("primary_location"),
                "peer_review_status": "not_inferred",
            },
        ))
    meta = payload.get("meta", {})
    total_hits = meta.get("count", len(records)) if type(meta) is dict else len(records)
    if type(total_hits) is not int or total_hits < 0:
        total_hits = len(records)
    return LiteratureSearchResult(
        provider="OpenAlex",
        query=normalized,
        total_hits=total_hits,
        records=tuple(records),
        captured_at=datetime.now(timezone.utc).isoformat(),
    )


def search_pubchem_compound(name: str, *, timeout_seconds: int = 20,
                             opener=None) -> LiteratureSearchResult:
    """Resolve a named compound to PubChem identity and deposited properties.

    These properties are chemical identity metadata, not evidence of therapeutic
    efficacy, clinical safety, or a validated pharmacological mechanism.
    """
    if type(name) is not str or not name.strip() or len(name) > 200:
        raise ValueError("compound name must be 1 to 200 characters")
    normalized = name.strip()
    properties = "IUPACName,MolecularFormula,MolecularWeight,CanonicalSMILES,InChIKey"
    url = (
        "https://pubchem.ncbi.nlm.nih.gov/rest/pug/compound/name/"
        + quote(normalized, safe="")
        + "/property/" + properties + "/JSON"
    )
    payload = json.loads(_http_get(
        url,
        timeout_seconds=timeout_seconds,
        user_agent="forSell-ResearchCore/0.1",
        opener=opener,
    ).decode("utf-8"))
    property_table = payload.get("PropertyTable", {}) if type(payload) is dict else {}
    raw_records = property_table.get("Properties", []) if type(property_table) is dict else []
    if type(raw_records) is not list:
        raise LiteratureSourceError("PubChem returned an invalid property record list")
    records = []
    for raw in raw_records[:20]:
        if type(raw) is not dict or type(raw.get("CID")) is not int:
            continue
        cid = raw["CID"]
        records.append(LiteratureRecord(
            provider="PubChem",
            record_id=str(cid),
            title="PubChem compound " + str(cid) + ": " + normalized,
            abstract=None,
            authors=(),
            journal=None,
            published_at=None,
            doi=None,
            uri="https://pubchem.ncbi.nlm.nih.gov/compound/" + str(cid),
            source_type="chemical_identity_record",
            peer_reviewed=None,
            source_metadata={
                "cid": cid,
                "iupac_name": raw.get("IUPACName"),
                "molecular_formula": raw.get("MolecularFormula"),
                "molecular_weight": raw.get("MolecularWeight"),
                "canonical_smiles": raw.get("CanonicalSMILES"),
                "inchikey": raw.get("InChIKey"),
                "evidence_scope": (
                    "PubChem chemical identity/properties only; no pharmacological efficacy, "
                    "clinical safety, dosage, or treatment conclusion"
                ),
            },
        ))
    return LiteratureSearchResult(
        provider="PubChem",
        query=normalized,
        total_hits=len(records),
        records=tuple(records),
        captured_at=datetime.now(timezone.utc).isoformat(),
    )


@dataclass(frozen=True, slots=True)
class LiteratureAcquisitionReport:
    query: str
    search_node_ids: tuple[str, ...]
    source_node_ids: tuple[str, ...]
    total_hits: int
    errors: tuple[dict[str, str], ...]
    captured_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "FORESELL-LITERATURE-ACQUISITION-1",
            "query": self.query,
            "search_node_ids": list(self.search_node_ids),
            "source_node_ids": list(self.source_node_ids),
            "source_count": len(self.source_node_ids),
            "total_hits": self.total_hits,
            "errors": list(self.errors),
            "captured_at": self.captured_at,
            "content_scope": (
                "bibliographic metadata, abstracts/preprint summaries and clinical-trial "
                "registry metadata only"
            ),
        }


class LiteratureKnowledgeAcquirer:
    """Search Europe PMC and arXiv, then persist immutable source records in Graph Memory."""

    def __init__(
        self,
        *,
        max_results_per_provider: int = 12,
        timeout_seconds: int = 20,
        europe_pmc_search=None,
        arxiv_search=None,
        clinical_trials_search=None,
        openalex_search=None,
    ):
        if type(max_results_per_provider) is not int or not 1 <= max_results_per_provider <= 100:
            raise ValueError("max_results_per_provider must be in [1, 100]")
        if type(timeout_seconds) is not int or not 5 <= timeout_seconds <= 60:
            raise ValueError("literature timeout_seconds must be in [5, 60]")
        self.max_results_per_provider = max_results_per_provider
        self.timeout_seconds = timeout_seconds
        self._europe_pmc_search = europe_pmc_search or search_europe_pmc
        self._arxiv_search = arxiv_search or search_arxiv
        self._clinical_trials_search = clinical_trials_search or search_clinical_trials
        self._openalex_search = openalex_search or search_openalex

    @staticmethod
    def _edge_id(source_id: str, target_id: str, relation: str) -> str:
        import hashlib

        payload = canonicalize_to_bytes([source_id, target_id, relation])
        return hashlib.sha256(b"FORESELL-LITERATURE-GRAPH-EDGE-1\0" + payload).hexdigest()

    def acquire(
        self, query: str, *, artifact_store, graph_memory, scope: str = "",
    ) -> LiteratureAcquisitionReport:
        """Search domain-relevant indexes using both the question and the research scope."""
        normalized_query = _validate_query(query)
        if type(scope) is not str or len(scope) > 4_000:
            raise ValueError("literature scope must be a string up to 4000 characters")
        if any(ord(char) < 32 for char in scope):
            raise ValueError("literature scope contains control characters")
        combined_query = _validate_query((normalized_query + " " + scope).strip()[:2_000])
        captured_at = datetime.now(timezone.utc).isoformat()
        search_node_ids: list[str] = []
        source_node_ids: list[str] = []
        total_hits = 0
        errors: list[dict[str, str]] = []

        searches = [
            (
                "OpenAlex",
                self._openalex_search,
                {"max_results": self.max_results_per_provider,
                 "timeout_seconds": self.timeout_seconds},
            ),
            (
                "Europe PMC",
                self._europe_pmc_search,
                {"max_results": self.max_results_per_provider,
                 "sort_by_date": True, "timeout_seconds": self.timeout_seconds},
            ),
            (
                "arXiv",
                self._arxiv_search,
                {"max_results": self.max_results_per_provider,
                 "sort_by_date": True, "timeout_seconds": max(20, self.timeout_seconds)},
            ),
            (
                "ClinicalTrials.gov",
                self._clinical_trials_search,
                {"max_results": self.max_results_per_provider,
                 "timeout_seconds": self.timeout_seconds},
            ),
        ]
        from engine.research_domains import identify_research_domains
        active_domains = set(identify_research_domains(normalized_query, scope))
        if {"quranic_studies", "hadith_studies", "islamic_scholarship"} & active_domains:
            from engine.islamic_scholarship import catalog_search
            searches.append((
                "forSell Islamic Scholarship Catalog",
                catalog_search,
                {"max_results": min(self.max_results_per_provider, 12)},
            ))
            try:
                from engine.quran_sources import quran_search_from_environment
                quran_client = quran_search_from_environment()
                searches.append((
                    "Quran Foundation",
                    quran_client.search,
                    {"max_results": self.max_results_per_provider},
                ))
                import re as _re
                ayah_keys = tuple(dict.fromkeys(
                    _re.findall(r"(?<![0-9])([1-9][0-9]{0,2}:[1-9][0-9]{0,2})(?![0-9])",
                                combined_query)
                ))[:5]
                for ayah_key in ayah_keys:
                    if {"hadith_studies", "quranic_studies"} & active_domains:
                        searches.append((
                            "Quran Foundation Hadith",
                            lambda _query, _ayah=ayah_key, **options:
                                quran_client.hadiths_by_ayah(_ayah, **options),
                            {"language": "en", "limit": 5},
                        ))
                    if "quranic_studies" in active_domains:
                        import os as _os
                        configured_ids = _os.environ.get("QF_TAFSIR_RESOURCE_IDS")
                        resource_ids = [169, 168] if configured_ids is None else []
                        for value in (configured_ids or "").split(","):
                            value = value.strip()
                            if value.isdigit() and int(value) > 0:
                                resource_ids.append(int(value))
                        for resource_id in tuple(dict.fromkeys(resource_ids))[:4]:
                            searches.append((
                                "Quran Foundation Tafsir",
                                lambda _query, _ayah=ayah_key, _resource=resource_id, **options:
                                    quran_client.tafsir_by_ayah(_ayah, _resource),
                                {},
                            ))
            except Exception as exc:
                errors.append({
                    "provider": "Quran Foundation Content",
                    "error_type": type(exc).__name__,
                    "message": str(exc)[:1_000],
                })
        if "pharmacy" in active_domains:
            import re as _re
            compound_match = _re.search(
                r"\b(?:compound|drug):\s*([A-Za-z0-9][A-Za-z0-9 -]{0,79})",
                combined_query,
                flags=_re.IGNORECASE,
            )
            if compound_match:
                compound_name = compound_match.group(1).strip().rstrip(" .,:;")
                searches.append((
                    "PubChem",
                    lambda _query, **options: search_pubchem_compound(
                        compound_name, **options,
                    ),
                    {"timeout_seconds": self.timeout_seconds},
                ))
        if "hadith_studies" in active_domains:
            from engine.hadith_sources import (
                extract_hadith_references,
                sunnah_com_from_environment,
            )
            references = extract_hadith_references(combined_query)
            if references:
                try:
                    sunnah_client = sunnah_com_from_environment(
                        timeout_seconds=self.timeout_seconds,
                    )
                    searches.append((
                        "Sunnah.com",
                        lambda _query, _refs=references, **options:
                            sunnah_client.lookup_references(_refs),
                        {},
                    ))
                except Exception as exc:
                    errors.append({
                        "provider": "Sunnah.com",
                        "error_type": type(exc).__name__,
                        "message": str(exc)[:1_000],
                    })
        for provider_name, search_function, options in searches:
            try:
                search_query = combined_query
                if provider_name == "arXiv":
                    escaped_query = combined_query.replace("\\", "\\\\").replace('"', '\\"')
                    search_query = 'all:"' + escaped_query + '"'
                result = search_function(search_query, **options)
            except Exception as exc:
                errors.append({
                    "provider": provider_name,
                    "error_type": type(exc).__name__,
                    "message": str(exc)[:1_000],
                })
                continue

            search_payload = {
                "schema": "FORESELL-LITERATURE-SEARCH-1",
                "provider": result.provider,
                "query": result.query,
                "total_hits": result.total_hits,
                "record_count": len(result.records),
                "captured_at": result.captured_at,
                "source_scope": _literature_search_source_scope(result),
                "source_types": sorted({
                    record.source_type for record in result.records
                    if type(record.source_type) is str and record.source_type
                }),
            }
            search_artifact_id = artifact_store.put(
                "research.literature_search", canonicalize_to_bytes(search_payload)
            )
            search_node_id = "literature-search:" + search_artifact_id
            with graph_memory.transaction():
                graph_memory.append_node(
                    search_node_id, "literature_search",
                    {**search_payload, "artifact_id": search_artifact_id},
                )
            search_node_ids.append(search_node_id)
            total_hits += result.total_hits

            for record in result.records:
                record_payload = {
                    "schema": "FORESELL-LITERATURE-RECORD-1",
                    "provider": record.provider,
                    "record_id": record.record_id,
                    "title": record.title,
                    "abstract": record.abstract,
                    "authors": list(record.authors),
                    "journal": record.journal,
                    "published_at": record.published_at,
                    "doi": record.doi,
                    "uri": record.uri,
                    "source_type": record.source_type,
                    "peer_reviewed": record.peer_reviewed,
                    "registry_status": record.registry_status,
                    "study_type": record.study_type,
                    "phases": list(record.phases),
                    "conditions": list(record.conditions),
                    "interventions": list(record.interventions),
                    "primary_outcomes": list(record.primary_outcomes),
                    "start_date": record.start_date,
                    "completion_date": record.completion_date,
                    "lead_sponsor": record.lead_sponsor,
                    "results_available": record.results_available,
                    "source_metadata": record.source_metadata,
                    "captured_at": result.captured_at,
                    "query": combined_query,
                    "content_scope": _literature_record_content_scope(record),
                }
                record_bytes = canonicalize_to_bytes(record_payload)
                artifact_id = artifact_store.put("research.literature_record", record_bytes)
                source_node_id = artifact_id
                with graph_memory.transaction():
                    graph_memory.append_node(
                        source_node_id, "literature_source",
                        {**record_payload, "source_artifact_id": artifact_id,
                         "literature_search_id": search_node_id},
                    )
                    graph_memory.append_edge(
                        self._edge_id(search_node_id, source_node_id, "RETURNS_SOURCE"),
                        search_node_id, source_node_id, "RETURNS_SOURCE",
                        {"artifact_id": artifact_id, "provider": provider_name},
                    )
                source_node_ids.append(source_node_id)

        return LiteratureAcquisitionReport(
            query=normalized_query,
            search_node_ids=tuple(search_node_ids),
            source_node_ids=tuple(source_node_ids),
            total_hits=total_hits,
            errors=tuple(errors),
            captured_at=captured_at,
        )
