"""Obsidian-compatible Markdown vault indexing backed by Research Core GraphMemory.

Implements a practical subset of Obsidian's open formats: Markdown notes,
frontmatter properties, wikilinks/embeds, tags, backlinks, and JSON Canvas 1.0.
It does not depend on or copy Obsidian's closed-source application.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Iterable

from engine.graph_memory import GraphEdge, GraphMemory


MAX_NOTE_BYTES = 8 * 1024 * 1024
_EXCLUDED_DIRS = {".obsidian", ".git", ".trash", "node_modules"}
_WIKILINK_RE = re.compile(r"(!?)\[\[([^\]\n]+)\]\]")
_TAG_RE = re.compile(r"(?<![\w])#([\w/-]*[A-Za-z_][\w/-]*)", re.UNICODE)
_KEY_RE = re.compile(r"^([A-Za-z0-9_-]+):(?:\s*(.*))?$")


class VaultError(ValueError):
    """Invalid vault content, path, or JSON Canvas data."""


@dataclass(frozen=True, slots=True)
class WikiLink:
    target: str
    subpath: str | None
    alias: str | None
    embed: bool


@dataclass(frozen=True, slots=True)
class ObsidianNote:
    path: str
    title: str
    frontmatter: dict[str, Any]
    frontmatter_raw: str
    body: str
    tags: tuple[str, ...]
    links: tuple[WikiLink, ...]
    digest: str


@dataclass(frozen=True, slots=True)
class VaultSyncReport:
    scanned: int
    changed_versions: int
    resolved_links: int
    unresolved_links: int
    deleted_notes: int


@dataclass(frozen=True, slots=True)
class PublishedResearchNotes:
    result_path: str
    claim_paths: tuple[str, ...]
    source_paths: tuple[str, ...]
    sync_report: VaultSyncReport


def _stable_id(namespace: str, value: str) -> str:
    return hashlib.sha256((namespace + "\0" + value).encode("utf-8")).hexdigest()


def _without_code(text: str) -> str:
    """Mask fenced and inline code while preserving newlines and offsets."""
    lines = text.splitlines(keepends=True)
    masked: list[str] = []
    fence_char: str | None = None
    fence_size = 0
    for line in lines:
        match = re.match(r"^\s{0,3}(`{3,}|~{3,})", line)
        if fence_char is None and match:
            fence_char = match.group(1)[0]
            fence_size = len(match.group(1))
            masked.append("\n" if line.endswith("\n") else "")
            continue
        if fence_char is not None:
            closing = re.match(r"^\s{0,3}(" + re.escape(fence_char) + r"{"+str(fence_size)+r",})\s*$", line.rstrip("\r\n"))
            masked.append("\n" if line.endswith("\n") else "")
            if closing:
                fence_char = None
                fence_size = 0
            continue
        # Inline code spans; leave line breaks untouched.
        without_inline = re.sub(r"(`+).*?\1", lambda m: " " * len(m.group(0)), line)
        masked.append(without_inline)
    return "".join(masked)


def _split_frontmatter(text: str) -> tuple[str, str]:
    if not text.startswith("---\n") and not text.startswith("---\r\n"):
        return "", text
    lines = text.splitlines(keepends=True)
    for index in range(1, len(lines)):
        if lines[index].strip() in ("---", "..."):
            raw = "".join(lines[1:index])
            return raw, "".join(lines[index + 1:])
    raise VaultError("frontmatter opening delimiter has no closing delimiter")


def _scalar(value: str) -> Any:
    value = value.strip()
    if not value:
        return ""
    if value.startswith('"'):
        try:
            return json.loads(value)
        except json.JSONDecodeError as exc:
            raise VaultError("invalid quoted frontmatter scalar") from exc
    if value.startswith("'") and value.endswith("'") and len(value) >= 2:
        return value[1:-1].replace("''", "'")
    lowered = value.lower()
    if lowered in ("true", "false"):
        return lowered == "true"
    if lowered in ("null", "~"):
        return None
    if re.fullmatch(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?", value):
        return float(value) if "." in value else int(value)
    return value


def _split_inline_values(value: str) -> list[str]:
    parts: list[str] = []
    start = 0
    quote: str | None = None
    escaped = False
    for index, char in enumerate(value):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote == '"':
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
        elif char == ",":
            parts.append(value[start:index].strip())
            start = index + 1
    if quote:
        raise VaultError("unterminated quoted frontmatter list value")
    parts.append(value[start:].strip())
    return parts


def _parse_frontmatter(raw: str) -> dict[str, Any]:
    """Parse scalar properties and flat scalar lists; preserve original YAML separately."""
    result: dict[str, Any] = {}
    active_list: str | None = None
    for line in raw.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith((" ", "\t")):
            item = re.match(r"^\s+-\s+(.*?)\s*$", line)
            if active_list and item:
                current = result.setdefault(active_list, [])
                if type(current) is not list:
                    raise VaultError(f"frontmatter property {active_list!r} mixes scalar and list values")
                current.append(_scalar(item.group(1)))
            continue
        match = _KEY_RE.match(line)
        if not match:
            active_list = None
            continue
        key, value = match.group(1), match.group(2) or ""
        if key in result:
            raise VaultError(f"duplicate frontmatter property: {key}")
        if value.startswith("[") and value.endswith("]"):
            inner = value[1:-1].strip()
            result[key] = [] if not inner else [_scalar(part) for part in _split_inline_values(inner)]
            active_list = None
        elif value:
            result[key] = _scalar(value)
            active_list = None
        else:
            result[key] = []
            active_list = key
    return result


def _parse_wikilink(raw: str, embed: bool) -> WikiLink:
    value = raw.strip()
    alias = None
    if "|" in value:
        value, alias = value.split("|", 1)
        alias = alias.strip() or None
    target, separator, subpath = value.partition("#")
    target = target.strip()
    if not target and separator:
        target = ""
    return WikiLink(target, ("#" + subpath) if separator else None, alias, embed)


def parse_note(relative_path: str, text: str) -> ObsidianNote:
    if type(text) is not str:
        raise TypeError("note text must be a string")
    frontmatter_raw, body = _split_frontmatter(text)
    properties = _parse_frontmatter(frontmatter_raw)
    clean = _without_code(body)
    links = tuple(
        _parse_wikilink(match.group(2), bool(match.group(1)))
        for match in _WIKILINK_RE.finditer(clean)
    )
    tags = set()
    property_tags = properties.get("tags", [])
    if isinstance(property_tags, str):
        tags.add(property_tags.lstrip("#"))
    elif type(property_tags) is list:
        tags.update(item.lstrip("#") for item in property_tags if isinstance(item, str))
    for match in _TAG_RE.finditer(clean):
        tags.add(match.group(1))
    tags = {tag for tag in tags if tag}
    title = properties.get("title")
    if not isinstance(title, str) or not title.strip():
        title = Path(relative_path).stem
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return ObsidianNote(relative_path, title, properties, frontmatter_raw, body,
                        tuple(sorted(tags)), links, digest)


class ObsidianVault:
    """Index an Obsidian-compatible Markdown vault into persistent GraphMemory."""

    def __init__(self, root: str | Path, memory: GraphMemory):
        self.root = Path(root).expanduser().resolve()
        if not self.root.is_dir():
            raise VaultError(f"vault root is not a directory: {self.root}")
        self.memory = memory
        self._notes: dict[str, ObsidianNote] = {}
        self._resolved: dict[str, tuple[tuple[WikiLink, str], ...]] = {}

    def _safe_path(self, relative_path: str) -> Path:
        candidate = (self.root / relative_path).resolve()
        if not candidate.is_relative_to(self.root):
            raise VaultError("vault path escapes root")
        if candidate == self.root:
            raise VaultError("vault path must name a file")
        return candidate

    def scan(self) -> tuple[ObsidianNote, ...]:
        notes: dict[str, ObsidianNote] = {}
        for path in sorted(self.root.rglob("*")):
            relative = path.relative_to(self.root)
            if any(part in _EXCLUDED_DIRS or part.startswith(".") for part in relative.parts[:-1]):
                continue
            if path.is_symlink() or not path.is_file() or path.suffix.lower() != ".md":
                continue
            if any(part in _EXCLUDED_DIRS for part in relative.parts):
                continue
            size = path.stat().st_size
            if size > MAX_NOTE_BYTES:
                raise VaultError(f"note exceeds {MAX_NOTE_BYTES} bytes: {relative.as_posix()}")
            try:
                content = path.read_text(encoding="utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                raise VaultError(f"note is not valid UTF-8: {relative.as_posix()}") from exc
            rel = relative.as_posix()
            notes[rel] = parse_note(rel, content)
        self._notes = notes
        self._resolved = self._resolve_all(notes)
        return tuple(notes[key] for key in sorted(notes))

    @staticmethod
    def _resolve_all(notes: dict[str, ObsidianNote]) -> dict[str, tuple[tuple[WikiLink, str], ...]]:
        by_path = {path.casefold(): path for path in notes}
        by_stem: dict[str, list[str]] = {}
        for path in notes:
            by_stem.setdefault(Path(path).stem.casefold(), []).append(path)
        resolved: dict[str, tuple[tuple[WikiLink, str], ...]] = {}
        for source_path, note in notes.items():
            found: list[tuple[WikiLink, str]] = []
            for link in note.links:
                target = link.target.strip()
                if not target:
                    candidate = source_path
                else:
                    normalized = target.replace("\\", "/").lstrip("/")
                    if not normalized.lower().endswith(".md"):
                        normalized += ".md"
                    direct = by_path.get(normalized.casefold())
                    if direct:
                        candidate = direct
                    else:
                        matches = by_stem.get(Path(normalized).stem.casefold(), [])
                        same_folder = [item for item in matches
                                       if Path(item).parent == Path(source_path).parent]
                        choices = same_folder or matches
                        candidate = choices[0] if len(choices) == 1 else ""
                if candidate:
                    found.append((link, candidate))
            resolved[source_path] = tuple(found)
        return resolved

    def _note_id(self, path: str) -> str:
        return "obsidian-note:" + _stable_id("path", path)

    def _version_id(self, path: str, digest: str) -> str:
        return "obsidian-note-version:" + _stable_id("version", path + "\0" + digest)

    def sync(self) -> VaultSyncReport:
        notes = self.scan()
        current_paths = set(self._notes)
        existing = self.memory.list_nodes(node_type="obsidian_note")
        known_paths = {
            node.content.get("path"): node
            for node in existing if isinstance(node.content.get("path"), str)
        }
        changed = resolved_count = unresolved_count = deleted = 0
        with self.memory.transaction():
            for note in notes:
                pointer_id = self._note_id(note.path)
                resolved_items = self._resolved.get(note.path, ())
                resolution_payload = [
                    {"target": item.target, "subpath": item.subpath,
                     "alias": item.alias, "embed": item.embed,
                     "resolved_path": target_path}
                    for item, target_path in resolved_items
                ]
                unresolved_items = [
                    {"target": item.target, "subpath": item.subpath,
                     "alias": item.alias, "embed": item.embed}
                    for item in note.links
                    if not any(item == resolved_link for resolved_link, _ in resolved_items)
                ]
                resolution_digest = hashlib.sha256(json.dumps(
                    {"resolved": resolution_payload, "unresolved": unresolved_items},
                    ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                ).encode("utf-8")).hexdigest()
                version_id = self._version_id(note.path, note.digest + ":" + resolution_digest)
                pointer_content = {
                    "path": note.path, "title": note.title, "digest": note.digest,
                    "resolution_digest": resolution_digest,
                    "current_version_node_id": version_id, "deleted": False,
                    "tags": list(note.tags),
                }
                prior = known_paths.get(note.path)
                old_version_id = (
                    prior.content.get("current_version_node_id")
                    if prior is not None and not prior.content.get("deleted") else None
                )
                if (prior is None or prior.content.get("deleted", False) or
                        prior.content.get("digest") != note.digest or
                        prior.content.get("resolution_digest") != resolution_digest):
                    changed += 1
                self.memory.append_node(pointer_id, "obsidian_note", pointer_content)
                self.memory.append_node(version_id, "obsidian_note_version", {
                    "path": note.path, "title": note.title, "digest": note.digest,
                    "resolution_digest": resolution_digest,
                    "frontmatter": note.frontmatter, "frontmatter_raw": note.frontmatter_raw,
                    "body": note.body, "tags": list(note.tags),
                    "links": [
                        {"target": item.target, "subpath": item.subpath,
                         "alias": item.alias, "embed": item.embed}
                        for item in note.links
                    ],
                    "resolved_links": resolution_payload,
                    "unresolved_links": unresolved_items,
                })
                if (isinstance(old_version_id, str) and old_version_id != version_id):
                    try:
                        old_version = self.memory.get_node(old_version_id)
                    except KeyError:
                        old_version = None
                    if (old_version is not None and
                            old_version.node_type == "obsidian_note_version" and
                            not old_version.content.get("superseded")):
                        self.memory.append_node(old_version_id, "obsidian_note_version", {
                            "superseded": True,
                            "superseded_by": version_id,
                        })
                        edge_id = "obsidian-supersedes:" + _stable_id(
                            "supersedes", version_id + "\0" + old_version_id
                        )
                        self.memory.append_edge(
                            edge_id, version_id, old_version_id, "SUPERSEDES",
                            {"path": note.path},
                        )
            for note in notes:
                pointer = self.memory.get_node(self._note_id(note.path))
                source_version = pointer.content["current_version_node_id"]
                for link_index, (link, target_path) in enumerate(self._resolved.get(note.path, ())):
                    target_id = self._note_id(target_path)
                    relation = "EMBEDS" if link.embed else "LINKS_TO"
                    edge_id = "obsidian-edge:" + _stable_id(
                        "edge", source_version + "\0" + target_id + "\0" +
                        relation + "\0" + (link.subpath or "") + "\0" + str(link_index)
                    )
                    self.memory.append_edge(edge_id, source_version, target_id, relation, {
                        "source_path": note.path, "target_path": target_path,
                        "subpath": link.subpath, "alias": link.alias,
                        "source_digest": note.digest,
                    })
                    resolved_count += 1
                unresolved_count += len(note.links) - len(self._resolved.get(note.path, ()))
            for path, prior in known_paths.items():
                if path not in current_paths and not prior.content.get("deleted", False):
                    old_version_id = prior.content.get("current_version_node_id")
                    if isinstance(old_version_id, str):
                        try:
                            old_version = self.memory.get_node(old_version_id)
                        except KeyError:
                            old_version = None
                        if (old_version is not None and
                                old_version.node_type == "obsidian_note_version" and
                                not old_version.content.get("superseded")):
                            self.memory.append_node(old_version_id, "obsidian_note_version", {
                                "superseded": True,
                                "deleted": True,
                            })
                    self.memory.append_node(prior.node_id, "obsidian_note", {
                        **prior.content, "deleted": True, "current_version_node_id": None,
                    })
                    deleted += 1
        return VaultSyncReport(len(notes), changed, resolved_count, unresolved_count, deleted)

    def search_notes(self, query: str, limit: int = 20) -> tuple[Any, ...]:
        """Find current Obsidian note versions by indexed title, properties, tags, and body."""
        if type(limit) is not int or not 1 <= limit <= 100:
            raise VaultError("note search limit must be in [1, 100]")
        matches = self.memory.search_nodes(
            query, node_type="obsidian_note_version", limit=limit
        )
        current: list[Any] = []
        for version in matches:
            path = version.content.get("path")
            if not isinstance(path, str):
                continue
            try:
                pointer = self.memory.get_node(self._note_id(path))
            except KeyError:
                continue
            if (not pointer.content.get("deleted") and
                    pointer.content.get("current_version_node_id") == version.node_id):
                current.append(version)
        return tuple(current)

    def retrieve_knowledge(self, query: str, limit: int = 10,
                            max_depth: int = 1) -> tuple[Any, ...]:
        """Retrieve ranked knowledge matches and connected provenance from the vault graph."""
        if type(limit) is not int or not 1 <= limit <= 100:
            raise VaultError("knowledge retrieval limit must be in [1, 100]")
        if type(max_depth) is not int or not 0 <= max_depth <= 5:
            raise VaultError("knowledge retrieval depth must be in [0, 5]")
        return self.memory.retrieve_context(query, limit=limit, max_depth=max_depth)

    def backlinks(self, relative_path: str) -> tuple[tuple[str, GraphEdge], ...]:
        target_id = self._note_id(relative_path)
        target = self.memory.get_node(target_id)
        if target.content.get("deleted"):
            return ()
        current_sources: list[tuple[str, GraphEdge]] = []
        for edge in self.memory.backlinks(target_id):
            source_version = self.memory.get_node(edge.source_id)
            source_path = source_version.content.get("path")
            if not isinstance(source_path, str):
                continue
            source_pointer = self.memory.get_node(self._note_id(source_path))
            if source_pointer.content.get("current_version_node_id") == edge.source_id:
                current_sources.append((source_path, edge))
        return tuple(sorted(current_sources, key=lambda item: item[0]))

    @staticmethod
    def _yaml_string(value: str) -> str:
        # JSON double-quoted strings are valid YAML 1.2 scalars.
        return json.dumps(value, ensure_ascii=False)

    def _write_note(self, relative_path: str, content: str) -> None:
        output = self._safe_path(relative_path)
        if output.suffix.lower() != ".md":
            raise VaultError("published note paths must use .md extension")
        output.parent.mkdir(parents=True, exist_ok=True)
        encoded = content.encode("utf-8")
        fd, temporary = tempfile.mkstemp(prefix=".note-", suffix=".tmp", dir=output.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, output)
        except Exception:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
            raise

    def publish_research_execution(
        self, execution: Any, artifact_store: Any | None = None
    ) -> PublishedResearchNotes:
        """Publish a verified Research Core execution as linked Markdown notes.

        Small text snapshots are embedded in fenced blocks; full immutable
        snapshots remain available in the content-addressed artifact store.
        """
        bundle = getattr(execution, "bundle", None)
        verification = getattr(execution, "verification", None)
        if bundle is None or verification is None or not getattr(verification, "valid", False):
            raise VaultError("only a verified Research Core execution can be published")
        result = bundle.result
        source_paths: dict[str, str] = {}
        claim_paths: dict[str, str] = {}

        for source in bundle.graph.sources.values():
            relative = "sources/" + source.source_id[:20] + ".md"
            source_paths[source.source_id] = relative
            captured_content = None
            if artifact_store is not None:
                snapshot = artifact_store.get("source.snapshot", source.content_artifact_id)
                candidate = snapshot.get("content") if isinstance(snapshot, dict) else None
                if (isinstance(candidate, str) and len(candidate.encode("utf-8")) <= 1024 * 1024
                        and "\x00" not in candidate):
                    captured_content = candidate
            content_section = ""
            if captured_content is not None:
                longest_ticks = max((len(match.group(0)) for match in
                                     re.finditer(r"`+", captured_content)), default=0)
                fence = "`" * max(3, longest_ticks + 1)
                content_section = (
                    "\n## Captured source text\n\n" + fence + "text\n" +
                    captured_content + "\n" + fence + "\n"
                )
            content = (
                "---\n"
                f"title: {self._yaml_string('Source ' + source.source_id[:12])}\n"
                f"source_id: {self._yaml_string(source.source_id)}\n"
                f"uri: {self._yaml_string(source.uri)}\n"
                f"captured_at: {self._yaml_string(source.captured_at)}\n"
                f"media_type: {self._yaml_string(source.media_type)}\n"
                f"content_digest: {self._yaml_string(source.content_digest)}\n"
                f"content_artifact_id: {self._yaml_string(source.content_artifact_id)}\n"
                "tags:\n  - research-source\n---\n\n"
                f"# Source {source.source_id[:12]}\n\n"
                f"- URI: {source.uri}\n"
                f"- Captured: {source.captured_at}\n"
                f"- Content artifact: `{source.content_artifact_id}`\n"
                + content_section
            )
            self._write_note(relative, content)

        for claim in bundle.graph.claims.values():
            relative = "claims/" + claim.claim_id[:20] + ".md"
            claim_paths[claim.claim_id] = relative
            evidence_lines = []
            for link in bundle.graph.links.values():
                if link.claim_id != claim.claim_id:
                    continue
                source_path = source_paths.get(link.source_id)
                if source_path:
                    target = source_path[:-3]
                    evidence_lines.append(
                        f"- {link.relation.value}: [[{target}]] — {link.locator}; {link.rationale}"
                    )
            content = (
                "---\n"
                f"title: {self._yaml_string('Claim ' + claim.claim_id[:12])}\n"
                f"claim_id: {self._yaml_string(claim.claim_id)}\n"
                f"author: {self._yaml_string(claim.author)}\n"
                f"scope: {self._yaml_string(claim.scope)}\n"
                "tags:\n  - research-claim\n---\n\n"
                f"# {claim.statement}\n\n"
                "## Evidence\n\n" + ("\n".join(evidence_lines) if evidence_lines else "No evidence links.") + "\n"
            )
            self._write_note(relative, content)

        result_path = "research/" + result.result_id[:20] + ".md"
        claim_links = [
            f"- [[{claim_paths[claim_id][:-3]}]]"
            for claim_id in result.claim_ids if claim_id in claim_paths
        ]
        source_links = [
            f"- [[{source_paths[source_id][:-3]}]]"
            for source_id in result.source_ids if source_id in source_paths
        ]
        experiment_lines = [
            f"- **{item.name}** — {item.environment}; protocol: {item.protocol}"
            for item in bundle.experiments
        ]
        limitation_lines = [f"- {item}" for item in result.limitations]
        prior_knowledge_lines = []
        seen_prior_paths: set[str] = set()
        request = getattr(execution, "request", None)
        for item in getattr(request, "knowledge_context", ()):
            metadata = item.get("content", {}) if isinstance(item, dict) else {}
            prior_path = metadata.get("path") if isinstance(metadata, dict) else None
            if (type(prior_path) is not str or not prior_path.lower().endswith(".md") or
                    prior_path in seen_prior_paths):
                continue
            try:
                prior_file = self._safe_path(prior_path)
            except VaultError:
                continue
            if prior_file.is_file():
                seen_prior_paths.add(prior_path)
                target = Path(prior_path).with_suffix("").as_posix()
                prior_knowledge_lines.append(
                    f"- [[{target}]] — memory version {item.get('version')}"
                )
        content = (
            "---\n"
            f"title: {self._yaml_string(result.title)}\n"
            f"result_id: {self._yaml_string(result.result_id)}\n"
            f"created_at: {self._yaml_string(result.created_at)}\n"
            f"verification_scope: {self._yaml_string('structural_and_artifact_integrity_only')}\n"
            "tags:\n  - research-result\n  - verified-artifact\n---\n\n"
            f"# {result.title}\n\n{result.summary}\n\n"
            "## Claims\n\n" + ("\n".join(claim_links) if claim_links else "No claims.") + "\n\n"
            "## Sources\n\n" + ("\n".join(source_links) if source_links else "No sources.") + "\n\n"
            "## Experiments\n\n" + ("\n".join(experiment_lines) if experiment_lines else "No experiment records.") + "\n\n"
            "## Prior knowledge consulted\n\n" +
            ("\n".join(prior_knowledge_lines) if prior_knowledge_lines else "No prior notes retrieved.") +
            "\n\n"
            "## Limitations\n\n" + ("\n".join(limitation_lines) if limitation_lines else "None recorded.") + "\n"
        )
        self._write_note(result_path, content)
        report = self.sync()
        return PublishedResearchNotes(
            result_path, tuple(claim_paths[key] for key in sorted(claim_paths)),
            tuple(source_paths[key] for key in sorted(source_paths)), report,
        )

    def publish_hypothesis_research_execution(
        self, execution: dict[str, Any], artifact_id: str,
    ) -> str:
        """Publish a bounded, human-readable hypothesis run linked to its graph record."""
        required = {
            "schema", "run_id", "question", "scope", "hypotheses", "observations",
            "assessments", "critiques", "iteration_count", "termination_reason",
            "evidence_level", "empirical_validation", "limitations",
        }
        if type(execution) is not dict or not required <= set(execution):
            raise VaultError("hypothesis research result is missing required fields")
        if execution["schema"] != "FORESELL-HYPOTHESIS-RESEARCH-RESULT-1":
            raise VaultError("unsupported hypothesis research result schema")
        if type(artifact_id) is not str or re.fullmatch(r"[0-9a-f]{64}", artifact_id) is None:
            raise VaultError("hypothesis research artifact ID must be a SHA-256 digest")
        run_id = execution["run_id"]
        if type(run_id) is not str or re.fullmatch(r"[0-9a-f]{64}", run_id) is None:
            raise VaultError("hypothesis research run ID must be a SHA-256 digest")
        for field in ("question", "scope", "termination_reason", "evidence_level",
                      "empirical_validation"):
            value = execution[field]
            if type(value) is not str or not value.strip() or len(value) > 16_384:
                raise VaultError(f"hypothesis research {field} is invalid")
        for field, maximum in (("hypotheses", 256), ("observations", 128),
                               ("assessments", 256), ("critiques", 256),
                               ("limitations", 64)):
            value = execution[field]
            if type(value) is not list or len(value) > maximum:
                raise VaultError(f"hypothesis research {field} exceeds its publication bound")
        if any(type(item) is not dict for field in
               ("hypotheses", "observations", "assessments", "critiques")
               for item in execution[field]):
            raise VaultError("hypothesis research records must be objects")
        if type(execution["iteration_count"]) is not int or not 0 <= execution["iteration_count"] <= 8:
            raise VaultError("hypothesis research iteration_count is invalid")
        if any(type(item) is not str or len(item) > 4096
               for item in execution["limitations"]):
            raise VaultError("hypothesis research limitations are invalid")
        provider_metadata = execution.get("provider_metadata", {})
        if type(provider_metadata) is not dict:
            raise VaultError("hypothesis research provider_metadata must be an object")
        try:
            provider_metadata_json = json.dumps(
                provider_metadata, ensure_ascii=False, sort_keys=True,
                separators=(",", ":"), allow_nan=False,
            )
        except (TypeError, ValueError) as exc:
            raise VaultError("hypothesis research provider_metadata is not JSON-safe") from exc
        if len(provider_metadata_json.encode("utf-8")) > 4096:
            raise VaultError("hypothesis research provider_metadata exceeds 4 KiB")

        def bounded(value: Any, maximum: int = 2_000) -> str:
            if type(value) not in (str, int, float, bool) and value is not None:
                return "not recorded"
            rendered = str(value) if value is not None else "not recorded"
            return rendered.replace("\n", " ")[:maximum]

        hypothesis_sections = []
        for index, item in enumerate(execution["hypotheses"], 1):
            hypothesis_id = item.get("hypothesis_id")
            if type(hypothesis_id) is not str or re.fullmatch(r"[0-9a-f]{64}", hypothesis_id) is None:
                raise VaultError("hypothesis record contains an invalid hypothesis ID")
            predictions = item.get("predictions", [])
            falsifiers = item.get("falsification_conditions", [])
            if type(predictions) is not list or type(falsifiers) is not list:
                raise VaultError("hypothesis predictions and falsification conditions must be lists")
            hypothesis_sections.append(
                f"## Hypothesis {index}: {bounded(item.get('title'))}\n\n"
                f"- ID: `{hypothesis_id}`\n"
                f"- Statement: {bounded(item.get('statement'), 4000)}\n"
                f"- Rationale: {bounded(item.get('rationale'), 4000)}\n"
                "- Predictions:\n"
                + ("".join(f"  - {bounded(value, 1000)}\n" for value in predictions[:32])
                   or "  - Not recorded\n")
                + "- Falsification conditions:\n"
                + ("".join(f"  - {bounded(value, 1000)}\n" for value in falsifiers[:32])
                   or "  - Not recorded\n")
                + "- Cited graph source IDs: "
                + (", ".join(f"`{bounded(value, 128)}`" for value in item.get("source_ids", [])[:32])
                   if type(item.get("source_ids", [])) is list else "not recorded")
                + "\n"
            )
        observation_lines = []
        for item in execution["observations"]:
            observation_lines.append(
                f"- **{bounded(item.get('method'), 128)}** — status: "
                f"`{bounded(item.get('status'), 64)}`; "
                f"observation: `{bounded(item.get('observation_id'), 64)}`; "
                f"plan: `{bounded(item.get('plan_artifact_id'), 64)}`; "
                f"execution receipt: `{bounded(item.get('execution_artifact_id'), 64)}`; "
                f"result artifact: `{bounded(item.get('result_artifact_id'), 64)}`."
            )
        assessment_lines = [
            f"- `{bounded(item.get('hypothesis_id'), 64)}`: "
            f"**{bounded(item.get('status'), 64)}** — "
            f"{bounded(item.get('rationale'), 2000)} "
            f"(confidence {bounded(item.get('confidence'), 32)})."
            for item in execution["assessments"]
        ]
        critique_lines = []
        for item in execution["critiques"]:
            weaknesses = item.get("weaknesses", [])
            alternatives = item.get("alternative_explanations", [])
            tests = item.get("discriminating_tests", [])
            critique_lines.append(
                f"- Hypothesis `{bounded(item.get('hypothesis_id'), 64)}`: "
                f"weaknesses: {bounded('; '.join(weaknesses) if type(weaknesses) is list else 'not recorded')}; "
                f"alternatives: {bounded('; '.join(alternatives) if type(alternatives) is list else 'not recorded')}; "
                f"next tests: {bounded('; '.join(tests) if type(tests) is list else 'not recorded')}."
            )
        relative = "hypotheses/" + run_id[:20] + ".md"
        title = "Hypothesis research — " + execution["question"][:160]
        content = (
            "---\n"
            f"title: {self._yaml_string(title)}\n"
            f"run_id: {self._yaml_string(run_id)}\n"
            f"artifact_id: {self._yaml_string(artifact_id)}\n"
            f"graph_node_id: {self._yaml_string('research-run:' + run_id)}\n"
            f"evidence_level: {self._yaml_string(execution['evidence_level'])}\n"
            f"empirical_validation: {self._yaml_string(execution['empirical_validation'])}\n"
            "tags:\n  - hypothesis-research\n  - computational-evidence\n"
            "---\n\n"
            f"# {title}\n\n"
            f"**Research question:** {execution['question']}\n\n"
            f"**Scope:** {execution['scope']}\n\n"
            "## Result classification\n\n"
            f"- Evidence level: **{execution['evidence_level']}**\n"
            f"- Empirical validation: **{execution['empirical_validation']}**\n"
            f"- Iterations: {execution['iteration_count']}\n"
            f"- Termination: `{execution['termination_reason']}`\n"
            f"- Immutable result artifact: `{artifact_id}`\n"
            f"- Graph run node: `research-run:{run_id}`\n\n"
            "## Reasoning provider provenance\\n\\n"
            f"`{provider_metadata_json}`\\n\\n"
            "Provider assessments are recorded interpretations of computational observations, "
            "not formal proofs or empirical validation.\n\n"
            "## Hypotheses\n\n"
            + ("\n".join(hypothesis_sections) if hypothesis_sections else "No hypotheses recorded.\n")
            + "\n## Computational observations\n\n"
            + ("\n".join(observation_lines) if observation_lines else "No observations recorded.")
            + "\n\n## Assessments\n\n"
            + ("\n".join(assessment_lines) if assessment_lines else "No assessments recorded.")
            + "\n\n## Adversarial critiques\n\n"
            + ("\n".join(critique_lines) if critique_lines else "No critiques recorded.")
            + "\n\n## Limitations\n\n"
            + ("".join(f"- {item}\n" for item in execution["limitations"])
               or "No limitations recorded.\n")
        )
        self._write_note(relative, content)
        self.sync()
        note_id = self._note_id(relative)
        run_node_id = "research-run:" + run_id
        edge_id = "obsidian-research-report:" + _stable_id(
            "research-report", note_id + "\0" + run_node_id + "\0" + artifact_id
        )
        existing_edges = self.memory.neighbors(note_id)
        if not any(edge.edge_id == edge_id for edge in existing_edges):
            self.memory.append_edge(
                edge_id, note_id, run_node_id, "DOCUMENTS_RESEARCH_RUN",
                {"artifact_id": artifact_id, "path": relative},
            )
        return relative

    def publish_synthesis_execution(
        self, name: str, result: Any, artifact_id: str,
        related_research_result_id: str | None = None,
    ) -> str:
        """Publish a PBE execution record as an Obsidian Markdown note."""
        if type(name) is not str or not name.strip() or len(name) > 512:
            raise VaultError("synthesis name must be non-empty and at most 512 characters")
        if type(artifact_id) is not str or re.fullmatch(r"[0-9a-f]{64}", artifact_id) is None:
            raise VaultError("synthesis artifact ID must be a SHA-256 digest")
        if related_research_result_id is not None and (
                type(related_research_result_id) is not str or
                re.fullmatch(r"[0-9a-f]{64}", related_research_result_id) is None):
            raise VaultError("related research result ID must be a SHA-256 digest")
        verified = bool(getattr(result, "verified", False))
        status = "verified" if verified else "unverified"
        relative = "synthesis/" + artifact_id[:20] + ".md"
        program = getattr(result, "program", None)
        if program is None:
            program_text = "No candidate program was accepted."
            program_json = "null"
        else:
            def encode_expression(expression: Any) -> dict[str, Any]:
                value = list(expression.value) if expression.op == "field" else expression.value
                return {
                    "op": expression.op, "value": value,
                    "args": [encode_expression(child) for child in expression.args],
                }
            program_text = getattr(result, "rendered_program", None)
            if not isinstance(program_text, str):
                from engine.pbe import render
                program_text = render(program)
            program_json = json.dumps(encode_expression(program), ensure_ascii=False, indent=2)
        related = ""
        if related_research_result_id is not None:
            related = (
                "\n## Related research\n\n"
                f"[[research/{related_research_result_id[:20]}]]\n"
            )
        content = (
            "---\n"
            f"title: {self._yaml_string('PBE ' + name)}\n"
            f"artifact_id: {self._yaml_string(artifact_id)}\n"
            f"status: {status}\n"
            f"verified: {'true' if verified else 'false'}\n"
            f"cost: {getattr(result, 'cost', None) if getattr(result, 'cost', None) is not None else 'null'}\n"
            f"training_examples: {getattr(result, 'training_examples', 0)}\n"
            f"validation_examples: {getattr(result, 'validation_examples', 0)}\n"
            "tags:\n  - program-synthesis\n"
            f"  - {status}\n"
            "---\n\n"
            f"# PBE: {name}\n\n"
            f"**Status:** {status}\n\n"
            f"**Reason:** {getattr(result, 'reason', 'No reason supplied')}\n\n"
            f"**Candidates explored:** {getattr(result, 'explored_candidates', 0)}\n\n"
            f"**Counterexample indices:** {json.dumps(list(getattr(result, 'counterexamples', ())))}\n\n"
            "## Synthesized expression\n\n"
            f"```text\n{program_text}\n```\n\n"
            "## Expression AST\n\n"
            f"```json\n{program_json}\n```\n"
            f"{related}"
            "\n## Reproducibility\n\n"
            f"Full training/validation data and synthesis configuration are stored in content-addressed artifact `{artifact_id}`.\n"
        )
        self._write_note(relative, content)
        self.sync()
        return relative

    def publish_formal_proof_execution(self, execution: dict[str, Any]) -> str:
        """Publish a human-readable, scope-bounded formal proof record."""
        required = {
            "schema", "name", "artifact_id", "program", "specification",
            "program_expression", "specification_expression",
            "related_synthesis_artifact_id", "proved", "status", "backend",
            "source_digest", "verification_scope",
        }
        if type(execution) is not dict or not required <= set(execution):
            raise VaultError("formal proof execution is missing required fields")
        if execution["schema"] != "FORESELL-PBE-FORMAL-PROOF-EXECUTION-1":
            raise VaultError("unsupported formal proof execution schema")
        artifact_id = execution["artifact_id"]
        if type(artifact_id) is not str or re.fullmatch(r"[0-9a-f]{64}", artifact_id) is None:
            raise VaultError("formal proof artifact ID must be a SHA-256 digest")
        name = execution["name"]
        if type(name) is not str or not name.strip() or len(name) > 512:
            raise VaultError("formal proof name must be non-empty and at most 512 characters")
        if type(execution["proved"]) is not bool:
            raise VaultError("formal proof status must be an explicit boolean")
        status = execution["status"]
        if type(status) is not str or not status or len(status) > 64:
            raise VaultError("formal proof backend status is invalid")
        if execution["proved"] is not (status == "proved"):
            raise VaultError("formal proof boolean and backend status disagree")
        related_id = execution["related_synthesis_artifact_id"]
        if related_id is not None and (
                type(related_id) is not str or
                re.fullmatch(r"[0-9a-f]{64}", related_id) is None):
            raise VaultError("related synthesis ID must be a SHA-256 digest")
        source_digest = execution["source_digest"]
        if source_digest is not None and (
                type(source_digest) is not str or
                re.fullmatch(r"[0-9a-f]{64}", source_digest) is None):
            raise VaultError("formal source digest must be a SHA-256 digest")
        if any(type(execution[key]) is not str or not execution[key] or len(execution[key]) > 4096
               for key in ("program_expression", "specification_expression")):
            raise VaultError("human-readable formal expressions are invalid")
        scope = execution["verification_scope"]
        if type(scope) is not str or not scope or len(scope) > 4000:
            raise VaultError("formal proof verification scope is invalid")

        relative = "proofs/" + artifact_id[:20] + ".md"
        proof_wording = (
            "Lean 4 accepted the generated theorem and its kernel checked the proof term."
            if execution["proved"] else
            "No formal theorem was established by this run. A failed, unavailable, "
            "or timed-out backend result is not evidence that the statement is false."
        )
        what_is_not_proved = (
            "This proof does not establish that the specification correctly models the "
            "real-world task, that source data are true, that an empirical effect exists, "
            "or that a Python floating-point implementation is equivalent."
        )
        related = (
            "\n## Related synthesized program\n\n"
            f"[[synthesis/{related_id[:20]}]]\n"
            if related_id is not None else ""
        )
        program_json = json.dumps(execution["program"], ensure_ascii=False, sort_keys=True, indent=2)
        specification_json = json.dumps(
            execution["specification"], ensure_ascii=False, sort_keys=True, indent=2,
        )
        proof_details = execution.get("proof")
        if type(proof_details) is not dict:
            proof_details = {}
        version = proof_details.get("version")
        diagnostic = proof_details.get("diagnostic", proof_details.get("reason"))
        if type(diagnostic) is not str:
            diagnostic = "No backend diagnostic was recorded."
        diagnostic = diagnostic[:4000]
        execution_receipt = proof_details.get("execution_receipt")
        receipt_digest = (
            execution_receipt.get("receipt_sha256")
            if type(execution_receipt) is dict else None
        )
        sandbox_enforced = (
            execution_receipt.get("kernel_enforced_sandbox")
            if type(execution_receipt) is dict else None
        )
        title = "Formal proof — " + name.replace("\n", " ").replace("\r", " ")
        content = (
            "---\n"
            f"title: {self._yaml_string(title)}\n"
            f"artifact_id: {self._yaml_string(artifact_id)}\n"
            f"status: {status}\n"
            f"proved: {'true' if execution['proved'] else 'false'}\n"
            f"backend: {self._yaml_string(str(execution['backend'])[:128])}\n"
            f"source_digest: {self._yaml_string(source_digest or '')}\n"
            "tags:\n  - formal-proof\n"
            f"  - {'proved' if execution['proved'] else 'not-proved'}\n"
            "---\n\n"
            f"# {title}\n\n"
            f"**Formal status:** {'PROVED' if execution['proved'] else 'NOT PROVED'}\n\n"
            f"{proof_wording}\n\n"
            "## Exact mathematical statement\n\n"
            f"- Candidate program: {execution['program_expression']}\n"
            f"- Reference specification: {execution['specification_expression']}\n"
            "- Formal claim: both expressions evaluate identically for every rational assignment "
            "to the bound variables, within the supported polynomial grammar.\n\n"
            "## What was proved\n\n"
            f"{scope}\n\n"
            "## What this does not prove\n\n"
            f"{what_is_not_proved}\n\n"
            "## Program candidate (typed expression)\n\n"
            f"JSON: {program_json}\n\n"
            "## Mathematical specification (typed expression)\n\n"
            f"JSON: {specification_json}\n\n"
            "## Verification provenance\n\n"
            f"- Backend: {execution['backend']}\n"
            f"- Backend status: {status}\n"
            f"- Lean version: {version if isinstance(version, str) else 'not recorded'}\n"
            f"- Generated source SHA-256: {source_digest or 'not available'}\n"
            f"- Execution receipt SHA-256: {receipt_digest or 'not recorded'}\n"
            f"- Kernel-enforced sandbox: {sandbox_enforced if isinstance(sandbox_enforced, bool) else 'not attested'}\n"
            f"- Immutable proof artifact: {artifact_id}\n\n"
            "## Backend diagnostic\n\n"
            f"{diagnostic}\n"
            f"{related}"
        )
        self._write_note(relative, content)
        self.sync()
        return relative

    def publish_polynomial_research_execution(
        self, execution: dict[str, Any]
    ) -> str:
        """Publish a human-readable counterexample-guided polynomial research report."""
        required = {
            "schema", "name", "status", "proof_method", "theorem_statement",
            "conjecture_statement",
            "candidate_expression", "specification_expression",
            "what_was_proved", "what_was_not_proved", "termination_reason",
            "iterations", "counterexamples_added", "formal_proof_artifact_id",
            "research_delta", "artifact_id", "graph_node_id",
            "execution_requirement", "tcb_executions",
        }
        if type(execution) is not dict or not required <= set(execution):
            raise VaultError("polynomial research execution is missing required fields")
        if execution["schema"] != "FORESELL-POLYNOMIAL-CEGIS-RESEARCH-1":
            raise VaultError("unsupported polynomial research execution schema")
        artifact_id = execution["artifact_id"]
        if type(artifact_id) is not str or re.fullmatch(r"[0-9a-f]{64}", artifact_id) is None:
            raise VaultError("polynomial research artifact ID must be a SHA-256 digest")
        name = execution["name"]
        if type(name) is not str or not name.strip() or len(name) > 400:
            raise VaultError("polynomial research name is invalid")
        status = execution["status"]
        if type(status) is not str or status not in {
            "THEOREM_PROVED", "VERIFIER_DISAGREEMENT", "NO_VERIFIED_CANDIDATE",
            "UNSUPPORTED_FORMAL_GRAMMAR", "CANDIDATE_REJECTED_NO_WITNESS",
            "TRAINING_SPECIFICATION_CONFLICT", "VALIDATION_SPECIFICATION_CONFLICT",
            "COUNTEREXAMPLE_FOUND_BUDGET_EXHAUSTED", "INCONCLUSIVE",
            "TCB_UNAVAILABLE", "TCB_VERIFIER_DISAGREEMENT",
        }:
            raise VaultError("polynomial research status is invalid")
        for key in ("what_was_proved", "what_was_not_proved", "termination_reason"):
            if type(execution[key]) is not str or not execution[key] or len(execution[key]) > 8000:
                raise VaultError("polynomial research narrative is invalid: " + key)
        iterations = execution["iterations"]
        if type(iterations) is not list or len(iterations) > 8:
            raise VaultError("polynomial research iterations are invalid")
        related_hypothesis_node = execution.get("related_hypothesis_run_node_id")
        related_hypothesis_artifact = execution.get("related_hypothesis_artifact_id")
        if (related_hypothesis_node is None) != (related_hypothesis_artifact is None):
            raise VaultError("related hypothesis run node and artifact must be supplied together")
        if related_hypothesis_node is not None and (
            type(related_hypothesis_node) is not str
            or not related_hypothesis_node.startswith("research-run:")
            or type(related_hypothesis_artifact) is not str
            or re.fullmatch(r"[0-9a-f]{64}", related_hypothesis_artifact) is None
        ):
            raise VaultError("related hypothesis provenance is invalid")
        research_delta = execution["research_delta"]
        delta_categories = {"NEW", "CHANGED", "UNCHANGED", "NOT_PROVEN", "RETRACTED"}
        if type(research_delta) is not dict or set(research_delta) != delta_categories:
            raise VaultError("polynomial research delta categories are invalid")
        for category, entries in research_delta.items():
            if (
                type(entries) is not list or len(entries) > 512
                or any(type(item) not in (str, dict) for item in entries)
            ):
                raise VaultError("polynomial research delta entries are invalid: " + category)
        execution_requirement = execution["execution_requirement"]
        if execution_requirement not in {
            "aSelf_TCB_Lane_P_required", "host_exact_normalization_allowed",
        }:
            raise VaultError("polynomial research execution requirement is invalid")
        tcb_executions = execution["tcb_executions"]
        if type(tcb_executions) is not list or len(tcb_executions) > 8:
            raise VaultError("polynomial research TCB execution records are invalid")
        for record in tcb_executions:
            if type(record) is not dict or record.get("status") not in {"VERIFIED", "UNAVAILABLE"}:
                raise VaultError("polynomial research TCB execution record is invalid")
            try:
                record_json = json.dumps(
                    record, ensure_ascii=False, sort_keys=True,
                    separators=(",", ":"), allow_nan=False,
                )
            except (TypeError, ValueError) as exc:
                raise VaultError("polynomial research TCB execution record is not JSON-safe") from exc
            if len(record_json.encode("utf-8")) > 8192:
                raise VaultError("polynomial research TCB execution record exceeds 8 KiB")
        proof_id = execution["formal_proof_artifact_id"]
        if proof_id is not None and (
            type(proof_id) is not str or re.fullmatch(r"[0-9a-f]{64}", proof_id) is None
        ):
            raise VaultError("formal proof artifact ID is invalid")
        title = "Polynomial research — " + name.replace("\n", " ").replace("\r", " ")
        theorem = execution["theorem_statement"]
        conjecture = execution["conjecture_statement"]
        theorem_text = (
            "`" + theorem + "`"
            if type(theorem) is str and theorem else
            "No universal theorem was established in this run."
        )
        conjecture_text = (
            "`" + conjecture + "`"
            if type(conjecture) is str and conjecture else
            "No supported polynomial candidate was produced."
        )
        candidate = execution["candidate_expression"]
        specification = execution["specification_expression"]
        method = execution["proof_method"] or "none"
        proof_link = (
            f"[[proofs/{proof_id[:20]}]]"
            if proof_id is not None else "No formal proof artifact was produced."
        )
        lines = [
            "---",
            f"title: {self._yaml_string(title)}",
            f"artifact_id: {self._yaml_string(artifact_id)}",
            f"status: {status}",
            "tags:",
            "  - mathematical-research",
            "  - counterexample-guided-synthesis",
            "---",
            "",
            f"# {title}",
            "",
            f"**Research status:** {status}",
            "",
            f"**Research conclusion:** {execution['what_was_proved']}",
            "",
            "## Conjectured identity",
            "",
            theorem_text,
            "",
            "## Candidate claim under investigation",
            "",
            conjecture_text,
            "",
            "## Candidate and specification",
            "",
            f"- Synthesized candidate: `{candidate if isinstance(candidate, str) else 'not available'}`",
            f"- Supplied specification: `{specification if isinstance(specification, str) else 'not available'}`",
            "",
            "## Counterexample-guided search",
            "",
            f"- Iterations: {len(iterations)}",
            f"- Counterexamples added: {execution['counterexamples_added']}",
            f"- Termination reason: {execution['termination_reason']}",
            "",
            "## Mathematical execution boundary",
            "",
            f"- Required execution: {execution_requirement}",
            f"- Verified aSelf TCB executions: {sum(1 for item in tcb_executions if item.get('status') == 'VERIFIED')}",
            "",
        ]
        for tcb_record in tcb_executions:
            if tcb_record.get("status") == "VERIFIED":
                lines.append(
                    "- Verified aSelf TCB run: "
                    + str(tcb_record.get("run_id"))
                    + "; attestation artifact: "
                    + str(tcb_record.get("tcb_attestation_artifact_id"))
                )
            else:
                lines.append(
                    "- aSelf TCB execution unavailable: "
                    + str(tcb_record.get("reason", tcb_record.get("error_type", "unknown")))
                )
        lines.append("")
        lines.extend(["## Research delta", ""])
        for category in ("NEW", "CHANGED", "UNCHANGED", "NOT_PROVEN", "RETRACTED"):
            lines.extend([f"### {category}", ""])
            entries = research_delta[category]
            if not entries:
                lines.extend(["- None recorded", ""])
                continue
            for entry in entries:
                if type(entry) is str:
                    lines.append("- " + entry)
                elif entry.get("kind") == "exact_counterexample":
                    lines.append(
                        "- Exact counterexample at iteration "
                        + str(entry.get("iteration"))
                        + ": input "
                        + json.dumps(entry.get("input"), ensure_ascii=False, sort_keys=True)
                        + ", specification="
                        + str(entry.get("expected"))
                        + ", candidate="
                        + str(entry.get("actual"))
                    )
                elif entry.get("kind") == "formal_theorem":
                    lines.append(
                        "- Theorem established: "
                        + str(entry.get("statement"))
                        + " ("
                        + str(entry.get("proof_method"))
                        + ")"
                    )
                elif entry.get("status") == "RETRACTED_BY_EXACT_COUNTEREXAMPLE":
                    lines.append(
                        "- Candidate retracted: "
                        + str(entry.get("candidate_expression"))
                        + " (counterexample "
                        + str(entry.get("counterexample_id"))
                        + ")"
                    )
                elif "from" in entry and "to" in entry:
                    lines.append(
                        "- Candidate changed: "
                        + str(entry.get("from"))
                        + " → "
                        + str(entry.get("to"))
                    )
                else:
                    lines.append("- " + json.dumps(entry, ensure_ascii=False, sort_keys=True))
            lines.append("")
        for item in iterations:
            lines.extend([
                f"### Iteration {item.get('iteration', '?')}",
                "",
                f"- Finite-example fit: {item.get('candidate_verified_on_finite_examples')}",
                f"- PBE synthesis artifact: [[synthesis/{str(item.get('synthesis_artifact_id', ''))[:20]}]]",
                f"- Formal check: {item.get('formal_proof_status') or 'not run'}",
            ])
            witness = item.get("counterexample")
            if type(witness) is dict:
                lines.extend([
                    f"- Exact counterexample input: `{json.dumps(witness.get('input'), ensure_ascii=False, sort_keys=True)}`",
                    f"- Specification value: `{witness.get('expected')}`",
                    f"- Candidate value: `{witness.get('actual')}`",
                ])
            lines.append("")
        lines.extend([
            "## Research chain",
            "",
            (
                "- Preceding hypothesis run: " + str(related_hypothesis_node)
                if related_hypothesis_node is not None
                else "- No preceding hypothesis run was linked"
            ),
            (
                "- Hypothesis research artifact: " + str(related_hypothesis_artifact)
                if related_hypothesis_artifact is not None else ""
            ),
            "",
            "## Proof provenance",
            "",
            f"- Proof method: {method}",
            f"- Formal proof artifact: {proof_link}",
            f"- Execution receipt SHA-256: {execution.get('execution_receipt_sha256') or 'not recorded'}",
            f"- Research artifact: `{artifact_id}`",
            f"- Graph Memory node: `{execution['graph_node_id']}`",
            "",
            "## What this does not prove",
            "",
            execution["what_was_not_proved"],
            "",
        ])
        relative = "mathematics/research_runs/" + artifact_id[:20] + ".md"
        self._write_note(relative, "\n".join(lines))
        self.sync()
        return relative

    def export_canvas(self, destination: str | Path,
                      note_paths: Iterable[str] | None = None) -> Path:
        self.scan()
        selected = set(note_paths) if note_paths is not None else set(self._notes)
        unknown = selected - set(self._notes)
        if unknown:
            raise VaultError("unknown note paths: " + ", ".join(sorted(unknown)))
        ordered = sorted(selected)
        node_ids = {path: _stable_id("canvas-node", path)[:16] for path in ordered}
        nodes = []
        for index, path in enumerate(ordered):
            note = self._notes[path]
            excerpt = note.body.strip()
            if len(excerpt) > 1200:
                excerpt = excerpt[:1197] + "..."
            nodes.append({
                "id": node_ids[path], "type": "text",
                "x": (index % 3) * 480, "y": (index // 3) * 300,
                "width": 420, "height": 240,
                "text": "# " + note.title + "\n\n" + excerpt,
            })
        edges = []
        for source_path in ordered:
            for link, target_path in self._resolved.get(source_path, ()):
                if target_path not in selected:
                    continue
                edges.append({
                    "id": _stable_id("canvas-edge", source_path + "\0" + target_path +
                                     "\0" + (link.subpath or ""))[:16],
                    "fromNode": node_ids[source_path], "toNode": node_ids[target_path],
                    "label": "embed" if link.embed else "wikilink",
                })
        canvas = {"nodes": nodes, "edges": edges}
        errors = validate_canvas(canvas)
        if errors:
            raise VaultError("generated JSON Canvas is invalid: " + "; ".join(errors))
        output = self._safe_path(Path(destination).as_posix())
        if output.suffix.lower() != ".canvas":
            raise VaultError("JSON Canvas destination must use .canvas extension")
        output.parent.mkdir(parents=True, exist_ok=True)
        encoded = (json.dumps(canvas, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        fd, temporary = tempfile.mkstemp(prefix=".canvas-", suffix=".tmp", dir=output.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, output)
        except Exception:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
            raise
        return output


def validate_canvas(canvas: Any) -> tuple[str, ...]:
    """Validate JSON Canvas 1.0 node/edge identity, geometry, and references."""
    errors: list[str] = []
    if type(canvas) is not dict:
        return ("canvas root must be an object",)
    nodes = canvas.get("nodes", [])
    edges = canvas.get("edges", [])
    if type(nodes) is not list or type(edges) is not list:
        return ("nodes and edges must be arrays",)
    ids: set[str] = set()
    node_types = {"text", "file", "link", "group"}
    for index, node in enumerate(nodes):
        if type(node) is not dict:
            errors.append(f"nodes[{index}] must be an object")
            continue
        node_id = node.get("id")
        if type(node_id) is not str or not node_id:
            errors.append(f"nodes[{index}].id must be a non-empty string")
        elif node_id in ids:
            errors.append(f"duplicate node id: {node_id}")
        else:
            ids.add(node_id)
        kind = node.get("type")
        if type(kind) is not str or kind not in node_types:
            errors.append(f"nodes[{index}].type is unsupported")
        for key in ("x", "y", "width", "height"):
            if type(node.get(key)) is not int:
                errors.append(f"nodes[{index}].{key} must be an integer")
        if type(node.get("width")) is int and node["width"] <= 0:
            errors.append(f"nodes[{index}].width must be positive")
        if type(node.get("height")) is int and node["height"] <= 0:
            errors.append(f"nodes[{index}].height must be positive")
        color = node.get("color")
        if color is not None and not (
            type(color) is str and (color in {"1", "2", "3", "4", "5", "6"} or
                                    re.fullmatch(r"#[0-9A-Fa-f]{6}", color))
        ):
            errors.append(f"nodes[{index}].color must be a preset or six-digit hex color")
        if kind == "text" and type(node.get("text")) is not str:
            errors.append(f"nodes[{index}].text must be a string")
        if kind == "file" and type(node.get("file")) is not str:
            errors.append(f"nodes[{index}].file must be a string")
        if kind == "link" and type(node.get("url")) is not str:
            errors.append(f"nodes[{index}].url must be a string")
        if kind == "group" and node.get("backgroundStyle") not in (
            None, "cover", "ratio", "repeat"
        ):
            errors.append(f"nodes[{index}].backgroundStyle is invalid")
    edge_ids: set[str] = set()
    for index, edge in enumerate(edges):
        if type(edge) is not dict:
            errors.append(f"edges[{index}] must be an object")
            continue
        edge_id = edge.get("id")
        if type(edge_id) is not str or not edge_id:
            errors.append(f"edges[{index}].id must be a non-empty string")
        elif edge_id in ids or edge_id in edge_ids:
            errors.append(f"duplicate canvas id: {edge_id}")
        else:
            edge_ids.add(edge_id)
        for key in ("fromNode", "toNode"):
            if type(edge.get(key)) is not str or edge.get(key) not in ids:
                errors.append(f"edges[{index}].{key} references a missing node")
        for key in ("fromSide", "toSide"):
            if edge.get(key) not in (None, "top", "right", "bottom", "left"):
                errors.append(f"edges[{index}].{key} is invalid")
        for key in ("fromEnd", "toEnd"):
            if edge.get(key) not in (None, "none", "arrow"):
                errors.append(f"edges[{index}].{key} is invalid")
        if "label" in edge and type(edge["label"]) is not str:
            errors.append(f"edges[{index}].label must be a string")
        color = edge.get("color")
        if color is not None and not (
            type(color) is str and (color in {"1", "2", "3", "4", "5", "6"} or
                                    re.fullmatch(r"#[0-9A-Fa-f]{6}", color))
        ):
            errors.append(f"edges[{index}].color must be a preset or six-digit hex color")
    return tuple(errors)
