"""Persistent, append-only research graph memory backed by SQLite.

The event log is the source of truth. Node versions and edges are immutable
projections; corrections append a new node version instead of rewriting history.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import hashlib
import math
import os
import re
import tempfile
from pathlib import Path
import sqlite3
import stat
import threading
from typing import Any
from contextlib import contextmanager

from engine.artifact_store import canonicalize_to_bytes, parse_json_strict


def _searchable_text(value: Any) -> str:
    """Extract human text before JSON escaping so Unicode/newlines tokenize correctly."""
    if type(value) is str:
        return value
    if type(value) is dict:
        parts = []
        for key in sorted(value):
            parts.append(str(key))
            parts.append(_searchable_text(value[key]))
        return " ".join(part for part in parts if part)
    if type(value) in (list, tuple):
        return " ".join(part for item in value if (part := _searchable_text(item)))
    if value is None or type(value) is bool:
        return ""
    if type(value) in (int, float):
        return str(value)
    return ""


@dataclass(frozen=True, slots=True)
class GraphNode:
    node_id: str
    node_type: str
    version: int
    content: dict[str, Any]
    created_at: str


@dataclass(frozen=True, slots=True)
class GraphEdge:
    edge_id: str
    source_id: str
    target_id: str
    relation: str
    properties: dict[str, Any]
    created_at: str


class GraphMemory:
    """Transactional SQLite graph with a tamper-evident append-only event chain."""

    def __init__(self, database: str | Path):
        path = Path(database).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        parent = path.parent.resolve(strict=True)
        path = parent / path.name
        if os.name == "posix":
            parent_stat = os.stat(parent, follow_symlinks=False)
            if (parent_stat.st_uid != os.geteuid()
                    or stat.S_IMODE(parent_stat.st_mode) & 0o022):
                raise PermissionError(
                    "GraphMemory parent directory must be owned by the effective UID "
                    "and not writable by group or other users"
                )
            try:
                file_stat = os.lstat(path)
            except FileNotFoundError:
                flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_CLOEXEC", 0)
                flags |= getattr(os, "O_NOFOLLOW", 0)
                descriptor = os.open(path, flags, 0o600)
                os.close(descriptor)
                file_stat = os.lstat(path)
            if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_uid != os.geteuid():
                raise PermissionError("GraphMemory database must be an owned regular file, not a symlink")
            os.chmod(path, 0o600, follow_symlinks=False)
        self._database_path = path
        self._db = sqlite3.connect(path, timeout=30, isolation_level=None,
                                   check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._db.execute("PRAGMA foreign_keys=ON")
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("PRAGMA busy_timeout=30000")
        if os.name == "posix":
            for sidecar in (
                self._database_path,
                Path(str(self._database_path) + "-wal"),
                Path(str(self._database_path) + "-shm"),
            ):
                try:
                    sidecar_stat = os.lstat(sidecar)
                except FileNotFoundError:
                    continue
                if (not stat.S_ISREG(sidecar_stat.st_mode)
                        or sidecar_stat.st_uid != os.geteuid()):
                    self._db.close()
                    raise PermissionError("GraphMemory database sidecars must be owned regular files")
                os.chmod(sidecar, 0o600, follow_symlinks=False)
        self._fts_available = False
        self._db.executescript("""
            CREATE TABLE IF NOT EXISTS graph_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                payload BLOB NOT NULL,
                previous_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS graph_node_versions (
                node_id TEXT NOT NULL,
                version INTEGER NOT NULL CHECK(version > 0),
                node_type TEXT NOT NULL,
                content_json BLOB NOT NULL,
                created_at TEXT NOT NULL,
                event_sequence INTEGER NOT NULL REFERENCES graph_events(sequence),
                PRIMARY KEY(node_id, version)
            );
            CREATE TABLE IF NOT EXISTS graph_edges (
                edge_id TEXT PRIMARY KEY,
                source_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                relation TEXT NOT NULL,
                properties_json BLOB NOT NULL,
                created_at TEXT NOT NULL,
                event_sequence INTEGER NOT NULL REFERENCES graph_events(sequence)
            );
            CREATE INDEX IF NOT EXISTS idx_graph_node_type ON graph_node_versions(node_type);
            CREATE INDEX IF NOT EXISTS idx_graph_edges_source ON graph_edges(source_id);
            CREATE INDEX IF NOT EXISTS idx_graph_edges_target ON graph_edges(target_id);
            CREATE TRIGGER IF NOT EXISTS graph_events_no_update
            BEFORE UPDATE ON graph_events BEGIN SELECT RAISE(ABORT, 'event log is append-only'); END;
            CREATE TRIGGER IF NOT EXISTS graph_events_no_delete
            BEFORE DELETE ON graph_events BEGIN SELECT RAISE(ABORT, 'event log is append-only'); END;
            CREATE TRIGGER IF NOT EXISTS graph_nodes_no_update
            BEFORE UPDATE ON graph_node_versions BEGIN SELECT RAISE(ABORT, 'node versions are immutable'); END;
            CREATE TRIGGER IF NOT EXISTS graph_nodes_no_delete
            BEFORE DELETE ON graph_node_versions BEGIN SELECT RAISE(ABORT, 'node versions are immutable'); END;
            CREATE TRIGGER IF NOT EXISTS graph_edges_no_update
            BEFORE UPDATE ON graph_edges BEGIN SELECT RAISE(ABORT, 'graph edges are immutable'); END;
            CREATE TRIGGER IF NOT EXISTS graph_edges_no_delete
            BEFORE DELETE ON graph_edges BEGIN SELECT RAISE(ABORT, 'graph edges are immutable'); END;
        """)
        try:
            self._db.execute(
                "CREATE VIRTUAL TABLE IF NOT EXISTS graph_node_fts USING fts5("
                "node_id UNINDEXED, version UNINDEXED, node_type UNINDEXED, content, "
                "tokenize='unicode61 remove_diacritics 2')"
            )
            self._fts_available = True
            # The FTS table is a rebuildable projection, never the source of truth.
            self._db.execute("DELETE FROM graph_node_fts")
            latest_rows = self._db.execute(
                "SELECT n.node_id,n.version,n.node_type,n.content_json "
                "FROM graph_node_versions n JOIN ("
                "SELECT node_id,MAX(version) version FROM graph_node_versions GROUP BY node_id"
                ") latest ON n.node_id=latest.node_id AND n.version=latest.version"
            ).fetchall()
            self._db.executemany(
                "INSERT INTO graph_node_fts(node_id,version,node_type,content) VALUES(?,?,?,?)",
                [(row["node_id"], row["version"], row["node_type"],
                  _searchable_text(parse_json_strict(bytes(row["content_json"]))))
                 for row in latest_rows],
            )
        except sqlite3.OperationalError:
            # SQLite builds without FTS5 retain the portable LIKE fallback.
            self._fts_available = False

    @property
    def database_path(self) -> str:
        """Absolute path of the persistent SQLite database."""
        return str(self._database_path)

    def close(self) -> None:
        with self._lock:
            database = self._db
            if database is not None:
                try:
                    database.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                finally:
                    database.close()
                    self._db = None

    def backup_to(self, destination: str | Path) -> str:
        """Create a consistent SQLite online backup and atomically publish it."""
        target_path = Path(destination).expanduser().resolve()
        if target_path == self._database_path:
            raise ValueError("backup destination must differ from the live Graph Memory database")
        target_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".graph-memory-backup-",
            suffix=".sqlite3",
            dir=target_path.parent,
        )
        os.close(descriptor)
        temporary_path = Path(temporary_name)
        backup_db = None
        try:
            backup_db = sqlite3.connect(temporary_path)
            with self._lock:
                self._db.backup(backup_db)
            check = tuple(
                row[0] for row in backup_db.execute("PRAGMA integrity_check").fetchall()
            )
            if check != ("ok",):
                raise RuntimeError("Graph Memory backup failed SQLite integrity_check")
            backup_db.close()
            backup_db = None
            os.chmod(temporary_path, 0o600)
            with temporary_path.open("rb") as backup_file:
                os.fsync(backup_file.fileno())
            os.replace(temporary_path, target_path)
            if os.name == "posix":
                directory_fd = os.open(target_path.parent, os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            return str(target_path)
        except Exception:
            if backup_db is not None:
                backup_db.close()
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass
            raise

    def integrity_check(self) -> dict[str, Any]:
        """Check SQLite storage, event hash chain and graph projections."""
        with self._lock:
            sqlite_rows = self._db.execute("PRAGMA integrity_check").fetchall()
            sqlite_status = tuple(row[0] for row in sqlite_rows)
            event_errors = self.verify_event_chain()
            projection_errors = self.verify_projection()
            counts = {
                "events": self._db.execute("SELECT COUNT(*) FROM graph_events").fetchone()[0],
                "node_versions": self._db.execute(
                    "SELECT COUNT(*) FROM graph_node_versions"
                ).fetchone()[0],
                "edges": self._db.execute("SELECT COUNT(*) FROM graph_edges").fetchone()[0],
            }
        return {
            "database_path": str(self._database_path),
            "sqlite_integrity": sqlite_status,
            "event_chain_errors": event_errors,
            "projection_errors": projection_errors,
            "counts": counts,
            "healthy": (
                sqlite_status == ("ok",)
                and not event_errors
                and not projection_errors
            ),
        }

    @contextmanager
    def transaction(self):
        """Group multiple graph writes into one atomic SQLite transaction."""
        with self._lock:
            if self._db.in_transaction:
                raise RuntimeError("nested GraphMemory transactions are not supported")
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self
                self._db.execute("COMMIT")
            except Exception:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def __enter__(self) -> "GraphMemory":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="microseconds")

    def _append_event(self, event_type: str, entity_id: str,
                      payload: dict[str, Any], created_at: str) -> int:
        encoded = canonicalize_to_bytes(payload)
        previous = self._db.execute(
            "SELECT event_hash FROM graph_events ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        previous_hash = previous["event_hash"] if previous else "0" * 64
        envelope = canonicalize_to_bytes({
            "event_type": event_type, "entity_id": entity_id,
            "payload": payload, "previous_hash": previous_hash,
            "created_at": created_at,
        })
        event_hash = hashlib.sha256(b"RESEARCH-GRAPH-EVENT-1\0" + envelope).hexdigest()
        cursor = self._db.execute(
            "INSERT INTO graph_events(event_type,entity_id,payload,previous_hash,event_hash,created_at) "
            "VALUES(?,?,?,?,?,?)",
            (event_type, entity_id, encoded, previous_hash, event_hash, created_at),
        )
        return int(cursor.lastrowid)

    def append_node(self, node_id: str, node_type: str,
                    content: dict[str, Any]) -> GraphNode:
        if type(node_id) is not str or not node_id.strip():
            raise ValueError("node_id must be a non-empty string")
        if type(node_type) is not str or not node_type.strip():
            raise ValueError("node_type must be a non-empty string")
        if type(content) is not dict:
            raise TypeError("content must be an exact dict")
        encoded = canonicalize_to_bytes(content)
        with self._lock:
            owns_transaction = not self._db.in_transaction
            if owns_transaction:
                self._db.execute("BEGIN IMMEDIATE")
            try:
                latest = self._db.execute(
                    "SELECT version,node_type,content_json,created_at FROM graph_node_versions "
                    "WHERE node_id=? ORDER BY version DESC LIMIT 1", (node_id,)
                ).fetchone()
                if latest and latest["node_type"] == node_type and bytes(latest["content_json"]) == encoded:
                    if owns_transaction:
                        self._db.execute("COMMIT")
                    return GraphNode(node_id, node_type, latest["version"],
                                     parse_json_strict(encoded), latest["created_at"])
                version = 1 if latest is None else latest["version"] + 1
                created_at = self._now()
                payload = {"node_id": node_id, "node_type": node_type,
                           "version": version, "content": content}
                sequence = self._append_event("NODE_VERSION_APPENDED", node_id,
                                              payload, created_at)
                self._db.execute(
                    "INSERT INTO graph_node_versions(node_id,version,node_type,content_json,created_at,event_sequence) "
                    "VALUES(?,?,?,?,?,?)",
                    (node_id, version, node_type, encoded, created_at, sequence),
                )
                if self._fts_available:
                    fts_row = self._db.execute(
                        "SELECT rowid FROM graph_node_fts WHERE node_id=? LIMIT 1",
                        (node_id,),
                    ).fetchone()
                    if fts_row is not None:
                        self._db.execute(
                            "DELETE FROM graph_node_fts WHERE rowid=?", (fts_row["rowid"],)
                        )
                    self._db.execute(
                        "INSERT INTO graph_node_fts(node_id,version,node_type,content) "
                        "VALUES(?,?,?,?)",
                        (node_id, version, node_type, _searchable_text(content)),
                    )
                if owns_transaction:
                    self._db.execute("COMMIT")
                return GraphNode(node_id, node_type, version, content, created_at)
            except Exception:
                if owns_transaction and self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def append_edge(self, edge_id: str, source_id: str, target_id: str,
                    relation: str, properties: dict[str, Any] | None = None) -> GraphEdge:
        if not all(type(x) is str and x.strip() for x in
                   (edge_id, source_id, target_id, relation)):
            raise ValueError("edge identifiers and relation must be non-empty strings")
        properties = {} if properties is None else properties
        if type(properties) is not dict:
            raise TypeError("properties must be an exact dict")
        encoded = canonicalize_to_bytes(properties)
        with self._lock:
            owns_transaction = not self._db.in_transaction
            if owns_transaction:
                self._db.execute("BEGIN IMMEDIATE")
            try:
                for node_id in (source_id, target_id):
                    exists = self._db.execute(
                        "SELECT 1 FROM graph_node_versions WHERE node_id=? LIMIT 1",
                        (node_id,),
                    ).fetchone()
                    if not exists:
                        raise KeyError(f"edge endpoint does not exist: {node_id}")
                existing = self._db.execute(
                    "SELECT source_id,target_id,relation,properties_json,created_at "
                    "FROM graph_edges WHERE edge_id=?", (edge_id,)
                ).fetchone()
                if existing:
                    if (existing["source_id"], existing["target_id"], existing["relation"],
                        bytes(existing["properties_json"])) != (source_id, target_id, relation, encoded):
                        raise ValueError("edge ID collision with different content")
                    if owns_transaction:
                        self._db.execute("COMMIT")
                    return GraphEdge(edge_id, source_id, target_id, relation,
                                     properties, existing["created_at"])
                created_at = self._now()
                payload = {"edge_id": edge_id, "source_id": source_id,
                           "target_id": target_id, "relation": relation,
                           "properties": properties}
                sequence = self._append_event("EDGE_APPENDED", edge_id, payload, created_at)
                self._db.execute(
                    "INSERT INTO graph_edges(edge_id,source_id,target_id,relation,properties_json,created_at,event_sequence) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (edge_id, source_id, target_id, relation, encoded, created_at, sequence),
                )
                if owns_transaction:
                    self._db.execute("COMMIT")
                return GraphEdge(edge_id, source_id, target_id, relation, properties, created_at)
            except Exception:
                if owns_transaction and self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def get_node(self, node_id: str, version: int | None = None) -> GraphNode:
        query = ("SELECT node_id,node_type,version,content_json,created_at "
                 "FROM graph_node_versions WHERE node_id=?")
        args: tuple[Any, ...] = (node_id,)
        if version is not None:
            query += " AND version=?"
            args += (version,)
        query += " ORDER BY version DESC LIMIT 1"
        row = self._db.execute(query, args).fetchone()
        if row is None:
            raise KeyError(node_id)
        return GraphNode(row["node_id"], row["node_type"], row["version"],
                         parse_json_strict(bytes(row["content_json"])), row["created_at"])

    def neighbors(self, node_id: str, relation: str | None = None) -> tuple[GraphEdge, ...]:
        query = ("SELECT edge_id,source_id,target_id,relation,properties_json,created_at "
                 "FROM graph_edges WHERE (source_id=? OR target_id=?)")
        args: tuple[Any, ...] = (node_id, node_id)
        if relation is not None:
            query += " AND relation=?"
            args += (relation,)
        query += " ORDER BY edge_id"
        rows = self._db.execute(query, args).fetchall()
        return tuple(GraphEdge(row["edge_id"], row["source_id"], row["target_id"],
                               row["relation"], parse_json_strict(bytes(row["properties_json"])),
                               row["created_at"]) for row in rows)

    def edges_for_nodes(
        self, node_ids: tuple[str, ...], *, limit: int = 128,
    ) -> tuple[GraphEdge, ...]:
        """Return a bounded set of incident edges for a retrieved context window."""
        if (type(node_ids) is not tuple or len(node_ids) > 400
                or any(type(item) is not str or not item.strip() for item in node_ids)
                or len(set(node_ids)) != len(node_ids)):
            raise ValueError("node_ids must be a tuple of up to 400 unique non-empty strings")
        if type(limit) is not int or not 1 <= limit <= 512:
            raise ValueError("edge context limit must be in [1, 512]")
        if not node_ids:
            return ()
        placeholders = ",".join("?" for _ in node_ids)
        query = (
            "SELECT edge_id,source_id,target_id,relation,properties_json,created_at "
            "FROM graph_edges WHERE source_id IN (" + placeholders + ") "
            "OR target_id IN (" + placeholders + ") ORDER BY edge_id LIMIT ?"
        )
        args = (*node_ids, *node_ids, limit)
        rows = self._db.execute(query, args).fetchall()
        return tuple(
            GraphEdge(
                row["edge_id"], row["source_id"], row["target_id"], row["relation"],
                parse_json_strict(bytes(row["properties_json"])), row["created_at"],
            )
            for row in rows
        )

    def backlinks(self, node_id: str, relation: str | None = None) -> tuple[GraphEdge, ...]:
        """Return directed incoming edges, analogous to note backlinks."""
        query = ("SELECT edge_id,source_id,target_id,relation,properties_json,created_at "
                 "FROM graph_edges WHERE target_id=?")
        args: tuple[Any, ...] = (node_id,)
        if relation is not None:
            query += " AND relation=?"
            args += (relation,)
        query += " ORDER BY edge_id"
        rows = self._db.execute(query, args).fetchall()
        return tuple(GraphEdge(row["edge_id"], row["source_id"], row["target_id"],
                               row["relation"], parse_json_strict(bytes(row["properties_json"])),
                               row["created_at"]) for row in rows)

    def traverse(self, start_id: str, max_depth: int = 1,
                 relation: str | None = None,
                 direction: str = "both") -> tuple[GraphNode, ...]:
        """Breadth-first graph traversal with explicit edge direction and depth."""
        if type(max_depth) is not int or not 0 <= max_depth <= 20:
            raise ValueError("max_depth must be an integer in [0, 20]")
        if direction not in ("outgoing", "incoming", "both"):
            raise ValueError("direction must be outgoing, incoming, or both")
        start = self.get_node(start_id)
        ordered = [start]
        visited = {start_id}
        frontier = [start_id]
        for _ in range(max_depth):
            next_frontier = []
            for current_id in frontier:
                for edge in self.neighbors(current_id, relation):
                    if direction == "outgoing" and edge.source_id != current_id:
                        continue
                    if direction == "incoming" and edge.target_id != current_id:
                        continue
                    adjacent = edge.target_id if edge.source_id == current_id else edge.source_id
                    if adjacent in visited:
                        continue
                    visited.add(adjacent)
                    ordered.append(self.get_node(adjacent))
                    next_frontier.append(adjacent)
            frontier = next_frontier
            if not frontier:
                break
        return tuple(ordered)

    def list_nodes(self, node_type: str | None = None,
                   limit: int = 100000) -> tuple[GraphNode, ...]:
        """List the latest version of each node, optionally filtered by type."""
        if type(limit) is not int or not 1 <= limit <= 100000:
            raise ValueError("limit must be in [1, 100000]")
        query = ("SELECT n.node_id,n.node_type,n.version,n.content_json,n.created_at "
                 "FROM graph_node_versions n JOIN (SELECT node_id,MAX(version) v "
                 "FROM graph_node_versions GROUP BY node_id) latest "
                 "ON n.node_id=latest.node_id AND n.version=latest.v")
        args: tuple[Any, ...] = ()
        if node_type is not None:
            query += " WHERE n.node_type=?"
            args += (node_type,)
        query += " ORDER BY n.node_id LIMIT ?"
        args += (limit,)
        rows = self._db.execute(query, args).fetchall()
        return tuple(GraphNode(row["node_id"], row["node_type"], row["version"],
                               parse_json_strict(bytes(row["content_json"])),
                               row["created_at"]) for row in rows)

    def search_nodes(self, text: str, node_type: str | None = None,
                     limit: int = 50, match_all: bool = True) -> tuple[GraphNode, ...]:
        """Search current node versions by all query terms, ranked with SQLite FTS5."""
        if type(text) is not str or not text.strip():
            raise ValueError("search text must be non-empty")
        if type(limit) is not int or not 1 <= limit <= 500:
            raise ValueError("limit must be in [1, 500]")
        if type(match_all) is not bool:
            raise TypeError("match_all must be a boolean")
        tokens = re.findall(r"[^\W_]+", text.casefold(), flags=re.UNICODE)
        if not tokens:
            raise ValueError("search text must contain at least one searchable term")
        with self._lock:
            if self._fts_available:
                operator = " AND " if match_all else " OR "
                match_query = operator.join('"' + token.replace('"', '""') + '"' for token in tokens)
                query = (
                    "SELECT n.node_id,n.node_type,n.version,n.content_json,n.created_at "
                    "FROM graph_node_fts f JOIN graph_node_versions n "
                    "ON n.node_id=f.node_id AND n.version=CAST(f.version AS INTEGER) "
                    "WHERE graph_node_fts MATCH ?"
                )
                args: tuple[Any, ...] = (match_query,)
                if node_type is not None:
                    query += " AND n.node_type=?"
                    args += (node_type,)
                query += " ORDER BY bm25(graph_node_fts),n.node_id LIMIT ?"
                args += (limit,)
            else:
                operator = " AND " if match_all else " OR "
                predicates = [ "CAST(n.content_json AS TEXT) LIKE ?" for _ in tokens ]
                query = (
                    "SELECT n.node_id,n.node_type,n.version,n.content_json,n.created_at "
                    "FROM graph_node_versions n JOIN (SELECT node_id,MAX(version) v "
                    "FROM graph_node_versions GROUP BY node_id) latest "
                    "ON n.node_id=latest.node_id AND n.version=latest.v "
                    "WHERE " + operator.join(predicates)
                )
                args = tuple(f"%{token}%" for token in tokens)
                if node_type is not None:
                    query += " AND n.node_type=?"
                    args += (node_type,)
                query += " ORDER BY n.node_id LIMIT ?"
                args += (limit,)
            rows = self._db.execute(query, args).fetchall()
        return tuple(GraphNode(row["node_id"], row["node_type"], row["version"],
                               parse_json_strict(bytes(row["content_json"])),
                               row["created_at"]) for row in rows)

    def retrieve_context(self, text: str, limit: int = 10,
                         max_depth: int = 1,
                         relation: str | None = None) -> tuple[GraphNode, ...]:
        """Retrieve ranked matches first, then provenance/knowledge neighbors by BFS."""
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be in [1, 100]")
        if type(max_depth) is not int or not 0 <= max_depth <= 5:
            raise ValueError("max_depth must be in [0, 5]")
        stop_words = {
            "a", "an", "and", "are", "as", "at", "be", "by", "can", "could",
            "did", "do", "does", "for", "from", "how", "in", "into", "is",
            "it", "of", "on", "or", "the", "to", "was", "were", "what",
            "when", "where", "which", "who", "why", "with",
        }
        retrieval_terms = [
            token for token in re.findall(r"[^\W_]+", text.casefold(), flags=re.UNICODE)
            if token not in stop_words
        ]
        if not retrieval_terms:
            retrieval_terms = re.findall(r"[^\W_]+", text.casefold(), flags=re.UNICODE)
        matches = tuple(
            node for node in self.search_nodes(
                " ".join(retrieval_terms), limit=limit, match_all=False
            )
            if node.node_type != "knowledge_validation"
        )
        ordered: list[GraphNode] = []
        seen: set[str] = set()
        for match in matches:
            if match.node_id not in seen:
                ordered.append(match)
                seen.add(match.node_id)
        for match in matches:
            if len(ordered) >= limit * 4:
                break
            for related in self.traverse(match.node_id, max_depth=max_depth,
                                          relation=relation, direction="both"):
                if related.node_id in seen:
                    continue
                ordered.append(related)
                seen.add(related.node_id)
                if len(ordered) >= limit * 4:
                    break
        return tuple(ordered)

    def history(self, node_id: str) -> tuple[GraphNode, ...]:
        rows = self._db.execute(
            "SELECT node_id,node_type,version,content_json,created_at "
            "FROM graph_node_versions WHERE node_id=? ORDER BY version", (node_id,)
        ).fetchall()
        return tuple(GraphNode(row["node_id"], row["node_type"], row["version"],
                               parse_json_strict(bytes(row["content_json"])),
                               row["created_at"]) for row in rows)

    def verify_event_chain(self) -> tuple[str, ...]:
        errors: list[str] = []
        previous_hash = "0" * 64
        rows = self._db.execute(
            "SELECT sequence,event_type,entity_id,payload,previous_hash,event_hash,created_at "
            "FROM graph_events ORDER BY sequence"
        ).fetchall()
        for row in rows:
            if row["previous_hash"] != previous_hash:
                errors.append(f"event {row['sequence']} previous hash mismatch")
            try:
                payload = parse_json_strict(bytes(row["payload"]))
                envelope = canonicalize_to_bytes({
                    "event_type": row["event_type"], "entity_id": row["entity_id"],
                    "payload": payload, "previous_hash": row["previous_hash"],
                    "created_at": row["created_at"],
                })
                actual = hashlib.sha256(b"RESEARCH-GRAPH-EVENT-1\0" + envelope).hexdigest()
                if actual != row["event_hash"]:
                    errors.append(f"event {row['sequence']} hash mismatch")
            except (TypeError, ValueError, RecursionError) as exc:
                errors.append(
                    f"event {row['sequence']} payload invalid: {type(exc).__name__}: {exc}"
                )
            # Continue from the stored hash so a corrupt payload cannot mask later link breaks.
            previous_hash = row["event_hash"]
        return tuple(errors)

    def verify_projection(self) -> tuple[str, ...]:
        """Compare node/edge projections with events from one consistent SQLite snapshot."""
        with self._lock:
            owns_transaction = not self._db.in_transaction
            if owns_transaction:
                self._db.execute("BEGIN")
            try:
                result = self._verify_projection_snapshot()
            except Exception:
                if owns_transaction and self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
            if owns_transaction and self._db.in_transaction:
                self._db.execute("COMMIT")
            return result

    def _verify_projection_snapshot(self) -> tuple[str, ...]:
        errors: list[str] = []
        expected_nodes: dict[tuple[str, int], tuple[str, bytes, str, int]] = {}
        expected_edges: dict[str, tuple[str, str, str, bytes, str, int]] = {}
        rows = self._db.execute(
            "SELECT sequence,event_type,entity_id,payload,created_at "
            "FROM graph_events ORDER BY sequence"
        ).fetchall()
        for row in rows:
            try:
                payload = parse_json_strict(bytes(row["payload"]))
                if type(payload) is not dict:
                    raise ValueError("event payload must be an object")
                if row["event_type"] == "NODE_VERSION_APPENDED":
                    node_id = payload["node_id"]
                    node_type = payload["node_type"]
                    version = payload["version"]
                    content = payload["content"]
                    if (node_id != row["entity_id"] or type(node_id) is not str
                            or type(node_type) is not str or type(version) is not int
                            or version < 1 or type(content) is not dict):
                        raise ValueError("invalid node event envelope")
                    key = (node_id, version)
                    if key in expected_nodes:
                        errors.append(f"duplicate node event for {node_id} version {version}")
                    expected_nodes[key] = (
                        node_type, canonicalize_to_bytes(content), row["created_at"],
                        row["sequence"],
                    )
                elif row["event_type"] == "EDGE_APPENDED":
                    edge_id = payload["edge_id"]
                    source_id = payload["source_id"]
                    target_id = payload["target_id"]
                    relation = payload["relation"]
                    properties = payload["properties"]
                    if (edge_id != row["entity_id"] or
                            any(type(value) is not str or not value.strip()
                                for value in (edge_id, source_id, target_id, relation)) or
                            type(properties) is not dict):
                        raise ValueError("invalid edge event envelope")
                    if edge_id in expected_edges:
                        errors.append(f"duplicate edge event for {edge_id}")
                    expected_edges[edge_id] = (
                        source_id, target_id, relation, canonicalize_to_bytes(properties),
                        row["created_at"], row["sequence"],
                    )
                else:
                    errors.append(f"unknown projection event type at sequence {row['sequence']}")
            except (KeyError, TypeError, ValueError) as exc:
                errors.append(f"invalid projection event at sequence {row['sequence']}: {exc}")

        actual_nodes = {
            (row["node_id"], row["version"]): (
                row["node_type"], bytes(row["content_json"]), row["created_at"],
                row["event_sequence"],
            )
            for row in self._db.execute(
                "SELECT node_id,version,node_type,content_json,created_at,event_sequence "
                "FROM graph_node_versions"
            ).fetchall()
        }
        actual_edges = {
            row["edge_id"]: (
                row["source_id"], row["target_id"], row["relation"],
                bytes(row["properties_json"]), row["created_at"], row["event_sequence"],
            )
            for row in self._db.execute(
                "SELECT edge_id,source_id,target_id,relation,properties_json,created_at,event_sequence "
                "FROM graph_edges"
            ).fetchall()
        }
        for key in sorted(set(expected_nodes) - set(actual_nodes)):
            errors.append(f"missing node projection {key[0]} version {key[1]}")
        for key in sorted(set(actual_nodes) - set(expected_nodes)):
            errors.append(f"orphan node projection {key[0]} version {key[1]}")
        for key in sorted(set(expected_nodes) & set(actual_nodes)):
            if expected_nodes[key] != actual_nodes[key]:
                errors.append(f"node projection mismatch {key[0]} version {key[1]}")
        for edge_id in sorted(set(expected_edges) - set(actual_edges)):
            errors.append(f"missing edge projection {edge_id}")
        for edge_id in sorted(set(actual_edges) - set(expected_edges)):
            errors.append(f"orphan edge projection {edge_id}")
        for edge_id in sorted(set(expected_edges) & set(actual_edges)):
            if expected_edges[edge_id] != actual_edges[edge_id]:
                errors.append(f"edge projection mismatch {edge_id}")
        return tuple(errors)

    def validate_knowledge(self, *, persist: bool = True,
                          max_source_age_days: int = 3650,
                          as_of: str | None = None,
                          source_verifier: Any = None) -> dict[str, Any]:
        """Audit evidence provenance and recorded conflicts without claiming truth.

        A SUPPORTS edge is treated as a provider-authored evidence annotation,
        not as proof that a claim is scientifically true. The report therefore
        distinguishes structural validity from substantive truth.
        """
        if type(persist) is not bool:
            raise TypeError("persist must be a boolean")
        if type(max_source_age_days) is not int or max_source_age_days < 0:
            raise ValueError("max_source_age_days must be a non-negative integer")
        if source_verifier is not None and not callable(getattr(source_verifier, "verify", None)):
            raise TypeError("source_verifier must provide a verify(source_dict) method")
        if as_of is None:
            reference_time = datetime.now(timezone.utc)
        else:
            if type(as_of) is not str:
                raise TypeError("as_of must be an ISO-8601 string or None")
            try:
                reference_time = datetime.fromisoformat(as_of.replace("Z", "+00:00"))
                if reference_time.tzinfo is None:
                    raise ValueError("timezone required")
                reference_time = reference_time.astimezone(timezone.utc)
            except ValueError as exc:
                raise ValueError("as_of must be a timezone-aware ISO-8601 timestamp") from exc
        with self._lock:
            chain_errors = list(self.verify_event_chain())
            projection_errors = list(self.verify_projection())
            if chain_errors or projection_errors:
                report = {
                    "schema": "GRAPH-MEMORY-KNOWLEDGE-VALIDATION-4",
                    "validation_scope": [
                        "event_chain_integrity", "node_edge_projection_consistency",
                    ],
                    "summary": {
                        "experiment_count": 0,
                        "replication_records_complete": 0,
                        "replication_records_incomplete": 0,
                        "claim_count": 0,
                        "source_count": 0,
                        "supported_by_recorded_evidence": 0,
                        "conflicted": 0,
                        "contradicted_by_recorded_evidence": 0,
                        "insufficient_evidence": 0,
                        "invalid_provenance": 0,
                        "invalid_sources": 0,
                        "integrity_issue_count": len(chain_errors) + len(projection_errors),
                        "event_chain_error_count": len(chain_errors),
                        "projection_error_count": len(projection_errors),
                    },
                    "event_chain_errors": chain_errors,
                    "projection_errors": projection_errors,
                    "integrity_issues": [{"code": "GRAPH_STORAGE_INTEGRITY_FAILURE"}],
                    "sources": [],
                    "claims": [],
                    "experiments": [],
                    "healthy": False,
                    "audit_persisted": False,
                    "limitations": [
                        "Semantic evidence validation was skipped because Graph Memory integrity failed.",
                        "Repair or restore the database from a verified backup before resuming research.",
                    ],
                }
                return report
            nodes = self.list_nodes(limit=100000)
            node_by_id = {node.node_id: node for node in nodes}
            edge_rows = self._db.execute(
                "SELECT edge_id,source_id,target_id,relation,properties_json "
                "FROM graph_edges ORDER BY edge_id"
            ).fetchall()
            edges = [{
                "edge_id": row["edge_id"], "source_id": row["source_id"],
                "target_id": row["target_id"], "relation": row["relation"],
                "properties": parse_json_strict(bytes(row["properties_json"])),
            } for row in edge_rows]
            evidence_by_claim: dict[str, list[dict[str, Any]]] = {}
            integrity_issues: list[dict[str, str]] = []
            for edge in edges:
                if edge["relation"] in ("SUPPORTS", "CONTRADICTS", "CONTEXTUALIZES"):
                    evidence_by_claim.setdefault(edge["source_id"], []).append(edge)
                    if edge["source_id"] not in node_by_id or edge["target_id"] not in node_by_id:
                        integrity_issues.append({
                            "code": "DANGLING_EVIDENCE_EDGE",
                            "edge_id": edge["edge_id"],
                        })
                    props = edge["properties"]
                    if (type(props.get("locator")) is not str or not props["locator"].strip()
                            or type(props.get("rationale")) is not str
                            or not props["rationale"].strip()):
                        integrity_issues.append({
                            "code": "INCOMPLETE_EVIDENCE_ANNOTATION",
                            "edge_id": edge["edge_id"],
                        })

            claim_reports = []
            for node in nodes:
                if node.node_type != "claim":
                    continue
                links = evidence_by_claim.get(node.node_id, [])
                supports = [e for e in links if e["relation"] == "SUPPORTS"]
                contradicts = [e for e in links if e["relation"] == "CONTRADICTS"]
                contextualizes = [e for e in links if e["relation"] == "CONTEXTUALIZES"]
                invalid_targets = [
                    e["edge_id"] for e in links
                    if e["target_id"] not in node_by_id
                    or (e["target_id"] in node_by_id
                        and node_by_id[e["target_id"]].node_type not in {"source", "literature_source"})
                ]
                incomplete = [
                    e["edge_id"] for e in links
                    if (type(e["properties"].get("locator")) is not str
                        or not e["properties"]["locator"].strip()
                        or type(e["properties"].get("rationale")) is not str
                        or not e["properties"]["rationale"].strip())
                ]
                if invalid_targets or incomplete:
                    status = "invalid_provenance"
                elif supports and contradicts:
                    status = "conflicted"
                elif supports:
                    status = "supported_by_recorded_evidence"
                elif contradicts:
                    status = "contradicted_by_recorded_evidence"
                else:
                    status = "insufficient_evidence"
                claim_reports.append({
                    "claim_id": node.node_id,
                    "version": node.version,
                    "statement": node.content.get("statement", ""),
                    "status": status,
                    "supporting_evidence_count": len(supports),
                    "contradicting_evidence_count": len(contradicts),
                    "contextual_evidence_count": len(contextualizes),
                    "invalid_evidence_edges": sorted(set(invalid_targets + incomplete)),
                    "truth_assessment": "not_determined",
                })

            source_reports = []
            for node in nodes:
                if node.node_type not in {"source", "literature_source"}:
                    continue
                content = node.content
                # Research Core snapshots use content_digest/content_artifact_id.
                # Literature records use their immutable source_artifact_id.
                digest = content.get("content_digest") or content.get("source_artifact_id")
                artifact_id = (
                    content.get("content_artifact_id")
                    or content.get("source_artifact_id")
                    or content.get("artifact_id")
                )
                issues = []
                if type(content.get("uri")) is not str or not content["uri"].strip():
                    issues.append("missing_uri")
                if type(digest) is not str or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
                    issues.append("invalid_content_digest")
                if type(artifact_id) is not str or re.fullmatch(r"[0-9a-f]{64}", artifact_id) is None:
                    issues.append("invalid_content_artifact_id")
                text_digest = content.get("text_digest")
                if text_digest is not None and (
                        type(text_digest) is not str
                        or re.fullmatch(r"[0-9a-f]{64}", text_digest) is None):
                    issues.append("invalid_text_digest")
                published_at = content.get("published_at")
                recency_status = "unknown"
                if type(published_at) is str:
                    try:
                        # Bibliographic providers commonly return YYYY-MM-DD rather than a timestamp.
                        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", published_at):
                            published_time = datetime.strptime(
                                published_at, "%Y-%m-%d"
                            ).replace(tzinfo=timezone.utc)
                        else:
                            published_time = datetime.fromisoformat(
                                published_at.replace("Z", "+00:00")
                            )
                            if published_time.tzinfo is None:
                                raise ValueError("timezone required")
                        age_days = (reference_time - published_time.astimezone(timezone.utc)).days
                        recency_status = ("future_dated" if age_days < 0 else
                                          "stale" if age_days > max_source_age_days else "within_window")
                    except ValueError:
                        issues.append("invalid_published_at")
                        recency_status = "invalid"
                publisher = content.get("publisher")
                source_type = content.get("source_type")
                peer_reviewed = content.get("peer_reviewed")
                authority_fields_present = (
                    type(publisher) is str and bool(publisher.strip())
                    and type(source_type) is str and bool(source_type.strip())
                    and type(peer_reviewed) is bool
                )
                registry_verification = {"status": "not_requested"}
                if source_verifier is not None:
                    try:
                        registry_verification = source_verifier.verify(dict(content))
                        if type(registry_verification) is not dict:
                            registry_verification = {"status": "invalid_verifier_response"}
                    except Exception as exc:
                        registry_verification = {
                            "status": "verifier_error",
                            "error_type": type(exc).__name__,
                        }
                source_reports.append({
                    "source_id": node.node_id,
                    "node_type": node.node_type,
                    "artifact_id": artifact_id if type(artifact_id) is str else None,
                    "registry_verification": registry_verification,
                    "version": node.version,
                    "status": "invalid_metadata" if issues else "metadata_well_formed",
                    "issues": issues,
                    "recency_status": recency_status,
                    "published_at": published_at,
                    "authority_metadata_status": (
                        "provider_asserted_unverified" if authority_fields_present
                        else "incomplete_unverified_metadata"
                    ),
                    "publisher": publisher if type(publisher) is str else None,
                    "source_type": source_type if type(source_type) is str else None,
                    "peer_reviewed_provider_assertion": (
                        peer_reviewed if type(peer_reviewed) is bool else None
                    ),
                    "authority_verification": "not_independently_verified",
                })

            source_by_id = {item["source_id"]: item for item in source_reports}
            for claim_report in claim_reports:
                related_sources = []
                supporting_sources = []
                contradicting_sources = []
                for edge in evidence_by_claim.get(claim_report["claim_id"], []):
                    source = source_by_id.get(edge["target_id"])
                    if source is not None:
                        related_sources.append(source)
                        if edge["relation"] == "SUPPORTS":
                            supporting_sources.append(source)
                        elif edge["relation"] == "CONTRADICTS":
                            contradicting_sources.append(source)
                fingerprints = {}
                declared_origin_groups = {}
                for source in supporting_sources:
                    content = node_by_id[source["source_id"]].content
                    for field, prefix in (("doi", "doi:"), ("content_digest", "digest:"),
                                          ("text_digest", "text:")):
                        value = content.get(field)
                        if type(value) is str and value.strip():
                            fingerprints.setdefault(prefix + value.casefold().strip(), set()).add(
                                source["source_id"]
                            )
                    group = content.get("independence_group")
                    if type(group) is str and group.strip():
                        declared_origin_groups.setdefault(group.casefold().strip(), set()).add(
                            source["source_id"]
                        )
                duplicate_ids = sorted({
                    source_id for members in fingerprints.values() if len(members) > 1
                    for source_id in members
                })
                shared_origin_group_ids = sorted({
                    source_id for members in declared_origin_groups.values() if len(members) > 1
                    for source_id in members
                })
                claim_report["evidence_source_record_count"] = len({
                    item["source_id"] for item in related_sources
                })
                claim_report["distinct_supporting_source_record_count"] = len({
                    item["source_id"] for item in supporting_sources
                })
                claim_report["possible_duplicate_source_ids"] = duplicate_ids
                claim_report["shared_independence_group_source_ids"] = shared_origin_group_ids
                unique_dois = {
                    str(node_by_id[item["source_id"]].content.get("doi", "")).casefold().strip()
                    for item in supporting_sources
                    if node_by_id[item["source_id"]].content.get("doi")
                }
                publishers = {
                    str(node_by_id[item["source_id"]].content.get("publisher", "")).casefold().strip()
                    for item in supporting_sources
                    if node_by_id[item["source_id"]].content.get("publisher")
                }
                candidate_independence = (
                    len(supporting_sources) >= 2
                    and len(unique_dois) == len(supporting_sources)
                    and len(publishers) >= 2
                    and all(
                        type(node_by_id[item["source_id"]].content.get("doi")) is str
                        and type(node_by_id[item["source_id"]].content.get("publisher")) is str
                        for item in supporting_sources
                    )
                )
                claim_report["source_independence_status"] = (
                    "possible_duplicate_sources_detected" if duplicate_ids
                    else "shared_research_origin_declared" if shared_origin_group_ids
                    else "candidate_independent_sources_not_authenticated"
                    if candidate_independence else "independence_not_established"
                )
                claim_report["source_independence_authentication"] = "not_performed"
                claim_report["source_recency"] = {
                    "stale": sum(item["recency_status"] == "stale" for item in supporting_sources),
                    "unknown": sum(item["recency_status"] == "unknown" for item in supporting_sources),
                    "invalid": sum(item["recency_status"] == "invalid" for item in supporting_sources),
                    "future_dated": sum(item["recency_status"] == "future_dated" for item in supporting_sources),
                }
                claim_report["contradicting_source_recency"] = {
                    "stale": sum(item["recency_status"] == "stale" for item in contradicting_sources),
                    "unknown": sum(item["recency_status"] == "unknown" for item in contradicting_sources),
                    "invalid": sum(item["recency_status"] == "invalid" for item in contradicting_sources),
                    "future_dated": sum(item["recency_status"] == "future_dated" for item in contradicting_sources),
                }

            experiment_nodes = [node for node in nodes if node.node_type == "experiment"]
            experiment_by_id = {node.node_id: node for node in experiment_nodes}
            experiment_input_digests: dict[str, set[str]] = {}
            for edge in edges:
                if edge["relation"] != "USES_INPUT" or edge["source_id"] not in experiment_by_id:
                    continue
                input_node = node_by_id.get(edge["target_id"])
                digest = None
                if input_node:
                    digest = (
                        input_node.content.get("text_digest")
                        or input_node.content.get("content_digest")
                        or input_node.content.get("artifact_id")
                    )
                if type(digest) is str and re.fullmatch(r"[0-9a-f]{64}", digest):
                    experiment_input_digests.setdefault(edge["source_id"], set()).add(digest)
            experiment_reports = []
            for experiment in experiment_nodes:
                data = experiment.content
                target_id = data.get("replication_of")
                if target_id is None:
                    experiment_reports.append({
                        "experiment_id": experiment.node_id,
                        "status": "not_declared_as_replication",
                        "outcome_assessment": "not_assessed",
                    })
                    continue
                original = experiment_by_id.get(target_id) if type(target_id) is str else None
                issues = []
                if type(target_id) is not str or not target_id:
                    issues.append("invalid_original_experiment_reference")
                elif original is None:
                    issues.append("original_experiment_missing")
                else:
                    original_data = original.content
                    for label, record in (("replica", data), ("original", original_data)):
                        protocol = record.get("protocol")
                        claimed_digest = record.get("protocol_digest")
                        actual_digest = (
                            hashlib.sha256(protocol.encode("utf-8")).hexdigest()
                            if type(protocol) is str else None
                        )
                        if actual_digest is None or claimed_digest != actual_digest:
                            issues.append(label + "_protocol_digest_invalid")
                    if data.get("protocol_digest") != original_data.get("protocol_digest"):
                        issues.append("protocol_mismatch")
                    current_inputs = experiment_input_digests.get(experiment.node_id, set())
                    original_inputs = experiment_input_digests.get(original.node_id, set())
                    if not current_inputs or not original_inputs:
                        issues.append("input_content_provenance_missing")
                    elif current_inputs & original_inputs:
                        issues.append("independent_inputs_not_established")
                    environment_comparison = (
                        "same_recorded_execution_environment"
                        if data.get("environment") == original_data.get("environment")
                        else "different_recorded_execution_environment"
                    )
                    # Independent replication requires independent input data and a
                    # separately recorded run, not an artificially different machine.
                    # Environment is retained as context rather than a pass/fail gate.
                    current_claim_ids = data.get("claim_ids", [])
                    original_claim_ids = original_data.get("claim_ids", [])
                    valid_current_claims = (
                        type(current_claim_ids) in (list, tuple)
                        and all(type(item) is str and item for item in current_claim_ids)
                    )
                    valid_original_claims = (
                        type(original_claim_ids) in (list, tuple)
                        and all(type(item) is str and item for item in original_claim_ids)
                    )
                    if not valid_current_claims or not valid_original_claims:
                        issues.append("invalid_claim_ids")
                        shared_claim_ids = set()
                    else:
                        shared_claim_ids = set(current_claim_ids) & set(original_claim_ids)
                    if not shared_claim_ids:
                        issues.append("no_shared_target_claim")
                    elif any(
                        claim_id not in node_by_id or node_by_id[claim_id].node_type != "claim"
                        for claim_id in shared_claim_ids
                    ):
                        issues.append("target_claim_provenance_missing")
                    if not data.get("completed_at") or not original_data.get("completed_at"):
                        issues.append("experiment_completion_missing")
                outcome = data.get("outcome")
                original_outcome = original.content.get("outcome") if original else None
                current_value = original_value = None
                if not isinstance(outcome, dict) or not isinstance(original_outcome, dict):
                    issues.append("structured_outcome_missing")
                    outcome_comparison = "not_comparable"
                elif not all(key in outcome for key in ("metric", "value", "unit")) or not all(
                        key in original_outcome for key in ("metric", "value", "unit")):
                    issues.append("structured_outcome_incomplete")
                    outcome_comparison = "not_comparable"
                elif any(
                    type(record.get(field)) is not str or not record[field].strip()
                    for record in (outcome, original_outcome) for field in ("metric", "unit")
                ):
                    issues.append("outcome_metric_or_unit_invalid")
                    outcome_comparison = "not_comparable"
                elif (outcome.get("metric") != original_outcome.get("metric")
                      or outcome.get("unit") != original_outcome.get("unit")):
                    issues.append("outcome_metrics_not_comparable")
                    outcome_comparison = "not_comparable"
                else:
                    try:
                        current_value = Decimal(str(outcome["value"]))
                        original_value = Decimal(str(original_outcome["value"]))
                        if not current_value.is_finite() or not original_value.is_finite():
                            raise InvalidOperation
                        outcome_comparison = (
                            "exact_numeric_match" if current_value == original_value
                            else "different_numeric_value"
                        )
                    except (InvalidOperation, ValueError):
                        issues.append("outcome_values_not_numeric")
                        outcome_comparison = "not_comparable"
                statistical_comparison = {"status": "not_assessed"}
                if (isinstance(outcome, dict) and isinstance(original_outcome, dict)
                        and "standard_error" in outcome and "standard_error" in original_outcome
                        and "sample_size" in outcome and "sample_size" in original_outcome):
                    try:
                        current_se = Decimal(str(outcome["standard_error"]))
                        original_se = Decimal(str(original_outcome["standard_error"]))
                        current_n = outcome["sample_size"]
                        original_n = original_outcome["sample_size"]
                        if (type(current_n) is not int or type(original_n) is not int
                                or current_n < 30 or original_n < 30
                                or current_se <= 0 or original_se <= 0
                                or not current_se.is_finite() or not original_se.is_finite()
                                or current_value is None or original_value is None):
                            raise InvalidOperation
                        combined_se = math.sqrt(float(current_se ** 2 + original_se ** 2))
                        z_score = abs(float(current_value - original_value)) / combined_se
                        p_value = math.erfc(z_score / math.sqrt(2.0))
                        statistical_comparison = {
                            "method": "two-sided_wald_z_approximation",
                            "assumptions": [
                                "two independent estimates with zero covariance",
                                "approximately normal sampling distributions",
                                "reported standard errors are valid for the corresponding estimates",
                            ],
                            "interpretation_limit": (
                                "descriptive test under stated assumptions; not proof of replication, "
                                "equivalence, causality, or scientific validity"
                            ),
                            "alpha": "0.05",
                            "z_score": format(z_score, ".8g"),
                            "p_value": format(p_value, ".8g"),
                            "status": (
                                "statistically_different_at_alpha_0_05"
                                if p_value < 0.05 else "no_detectable_difference_at_alpha_0_05"
                            ),
                            "sample_sizes": [current_n, original_n],
                        }
                    except (InvalidOperation, ValueError, TypeError, OverflowError):
                        statistical_comparison = {
                            "status": "not_assessed",
                            "reason": "invalid_or_insufficient_summary_statistics",
                        }
                elif isinstance(outcome, dict) and isinstance(original_outcome, dict) and (
                        "standard_error" in outcome or "standard_error" in original_outcome
                        or "sample_size" in outcome or "sample_size" in original_outcome):
                    statistical_comparison = {
                        "status": "not_assessed",
                        "reason": "both_runs_require_standard_error_and_sample_size_at_least_30",
                    }
                receipt_status = "not_checked"
                current_receipt = data.get("execution_receipt_artifact_id")
                original_receipt = (
                    original.content.get("execution_receipt_artifact_id") if original else None
                )
                current_is_runner_record = any(
                    data.get(field) is not None
                    for field in ("execution_id", "execution_status", "runner_method")
                )
                original_is_runner_record = bool(original) and any(
                    original.content.get(field) is not None
                    for field in ("execution_id", "execution_status", "runner_method")
                )
                if (current_is_runner_record or original_is_runner_record
                        or current_receipt is not None or original_receipt is not None):
                    receipt_records = []
                    if current_is_runner_record or current_receipt is not None:
                        receipt_records.append((data, current_receipt))
                    if original_is_runner_record or original_receipt is not None:
                        if original is not None:
                            receipt_records.append((original.content, original_receipt))
                        else:
                            receipt_records.append(({}, None))
                    receipt_links_valid = True
                    for receipt_data, expected_artifact_id in receipt_records:
                        receipt_node = node_by_id.get(
                            "experiment-execution:" + str(receipt_data.get("execution_id"))
                        )
                        if (
                            expected_artifact_id is None
                            or receipt_node is None
                            or receipt_node.node_type != "experiment_execution"
                            or receipt_node.content.get("execution_receipt_artifact_id") != expected_artifact_id
                            or receipt_node.content.get("status") != "succeeded"
                        ):
                            receipt_links_valid = False
                    if not receipt_links_valid:
                        issues.append("execution_receipt_link_invalid")
                        receipt_status = "invalid_or_missing"
                    elif original_is_runner_record or original_receipt is not None:
                        receipt_status = "graph_receipt_link_consistent"
                    else:
                        receipt_status = "replica_receipt_link_consistent_original_unattested"
                experiment_reports.append({
                    "experiment_id": experiment.node_id,
                    "replication_of": target_id,
                    "environment_comparison": environment_comparison if original else "not_comparable",
                    "execution_receipt_status": receipt_status,
                    "status": "incomplete_replication_record" if issues else "replication_record_complete",
                    "issues": issues,
                    "outcome_comparison": outcome_comparison,
                    "statistical_comparison": statistical_comparison,
                    "scientific_replication_conclusion": "not_determined",
                })

            summary = {
                "experiment_count": len(experiment_reports),
                "replication_records_complete": sum(
                    item["status"] == "replication_record_complete" for item in experiment_reports
                ),
                "replication_records_incomplete": sum(
                    item["status"] == "incomplete_replication_record" for item in experiment_reports
                ),
                "claim_count": len(claim_reports),
                "source_count": len(source_reports),
                "supported_by_recorded_evidence": sum(
                    item["status"] == "supported_by_recorded_evidence" for item in claim_reports
                ),
                "conflicted": sum(item["status"] == "conflicted" for item in claim_reports),
                "contradicted_by_recorded_evidence": sum(
                    item["status"] == "contradicted_by_recorded_evidence" for item in claim_reports
                ),
                "insufficient_evidence": sum(
                    item["status"] == "insufficient_evidence" for item in claim_reports
                ),
                "invalid_provenance": sum(
                    item["status"] == "invalid_provenance" for item in claim_reports
                ),
                "invalid_sources": sum(
                    item["status"] == "invalid_metadata" for item in source_reports
                ),
                "integrity_issue_count": len(integrity_issues),
                "event_chain_error_count": len(chain_errors),
                "projection_error_count": len(projection_errors),
            }
            report = {
                "schema": "GRAPH-MEMORY-KNOWLEDGE-VALIDATION-4",
                "validation_scope": [
                    "event_chain_integrity", "node_edge_projection_consistency",
                    "evidence_edge_provenance",
                    "source_metadata_shape", "publication_recency",
                    "duplicate_source_fingerprints", "recorded_support_contradiction_conflicts",
                    "experiment_execution_receipt_links",
                ],
                "source_independence_note": (
                    "Different records are not proof of independent research. "
                    "DOI/content-digest collisions are flagged as possible duplicate records; "
                    "shared declared research-origin groups are reported separately; "
                    "independence otherwise remains unverified."
                ),
                "authority_note": (
                    "Publisher, source type, and peer-review fields are provider assertions; "
                    "this validator does not independently authenticate them."
                ),
                "recency_policy": {
                    "as_of": reference_time.isoformat(),
                    "max_source_age_days": max_source_age_days,
                    "missing_publication_date": "unknown",
                },
                "limitations": [
                    "Recorded SUPPORTS/CONTRADICTS relations are annotations, not independent proof.",
                    "Source artifact bytes are not re-hashed because GraphMemory has no artifact-store handle.",
                    "Scientific truth, source authority, recency, and causal validity are not determined.",
                ],
                "summary": summary,
                "event_chain_errors": chain_errors,
                "projection_errors": projection_errors,
                "integrity_issues": integrity_issues,
                "sources": source_reports,
                "claims": claim_reports,
                "experiments": experiment_reports,
                "experiment_note": (
                    "A replication record is complete only when protocol digests match, input "
                    "artifact digests are distinct, target-claim provenance and completion are "
                    "recorded, and any linked execution receipt is consistent in Graph Memory. "
                    "The graph audit does not re-open artifact-store bytes or provide OS/hardware "
                    "attestation. A receipt emitted by ExperimentRunner records execution by a "
                    "registered computational method; it does not attest to external lab or clinical "
                    "work. When both runs provide standard "
                    "errors and sample sizes >=30, a two-sided Wald z approximation is reported "
                    "under independent-estimate and approximate-normality assumptions. This is "
                    "descriptive only; it is not an equivalence test and does not prove replication."
                ),
            }
            if persist:
                audit_identity = {
                    "claims": claim_reports,
                    "sources": source_reports,
                    "experiments": experiment_reports,
                    "integrity_issues": integrity_issues,
                    "event_chain_errors": chain_errors,
                    "projection_errors": projection_errors,
                    "max_source_age_days": max_source_age_days,
                }
                audit_id = hashlib.sha256(
                    b"GRAPH-MEMORY-KNOWLEDGE-VALIDATION-4\\0" +
                    canonicalize_to_bytes(audit_identity)
                ).hexdigest()
                self.append_node("knowledge-validation:" + audit_id,
                                 "knowledge_validation", report)
                report["audit_node_id"] = "knowledge-validation:" + audit_id
            return report

    def persist_research_bundle(self, graph: Any, result: Any,
                                experiments: tuple[Any, ...],
                                verification: dict[str, Any],
                                knowledge_context: tuple[dict[str, Any], ...] = ()) -> None:
        """Persist a structurally verified research bundle and its prior-memory links atomically."""
        if type(knowledge_context) is not tuple or any(
                type(item) is not dict for item in knowledge_context):
            raise TypeError("knowledge_context must be a tuple of dictionaries")
        # One transaction prevents readers from observing a partial projection.
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                for source in graph.sources.values():
                    self.append_node(source.source_id, "source", source.to_dict())
                for claim in graph.claims.values():
                    self.append_node(claim.claim_id, "claim", claim.to_dict())
                for link in graph.links.values():
                    self.append_edge(link.link_id, link.claim_id, link.source_id,
                                     link.relation.value.upper(),
                                     {"locator": link.locator, "rationale": link.rationale})
                for experiment in experiments:
                    self.append_node(experiment.experiment_id, "experiment", experiment.to_dict())
                    for claim_id in experiment.claim_ids:
                        edge_id = hashlib.sha256(
                            b"RESEARCH-GRAPH-EDGE-1\\0" +
                            canonicalize_to_bytes([experiment.experiment_id, claim_id, "TESTS_CLAIM"])
                        ).hexdigest()
                        self.append_edge(edge_id, experiment.experiment_id, claim_id, "TESTS_CLAIM")
                    if experiment.replication_of is not None:
                        edge_id = hashlib.sha256(
                            b"RESEARCH-GRAPH-EDGE-1\\0" +
                            canonicalize_to_bytes([
                                experiment.experiment_id, experiment.replication_of, "REPLICATES"
                            ])
                        ).hexdigest()
                        self.append_edge(edge_id, experiment.experiment_id,
                                         experiment.replication_of, "REPLICATES")
                    for artifact_id in experiment.inputs:
                        source = next((item for item in graph.sources.values()
                                       if item.content_artifact_id == artifact_id), None)
                        if source is not None:
                            edge_id = hashlib.sha256(
                                b"RESEARCH-GRAPH-EDGE-1\0" +
                                canonicalize_to_bytes([experiment.experiment_id, source.source_id, "USES_INPUT"])
                            ).hexdigest()
                            self.append_edge(edge_id, experiment.experiment_id, source.source_id,
                                             "USES_INPUT", {"artifact_id": artifact_id})
                result_content = result.to_dict()
                result_content["verification"] = verification
                result_content["verification_scope"] = "structural_and_artifact_integrity_only"
                prior_refs = []
                for item in knowledge_context:
                    node_id = item.get("node_id")
                    version = item.get("version")
                    if (type(node_id) is not str or not node_id.strip() or
                            type(version) is not int or version < 1):
                        raise ValueError("knowledge context requires node_id and positive version")
                    self.get_node(node_id, version)
                    prior_refs.append({
                        "node_id": node_id, "version": version,
                        "node_type": item.get("node_type"),
                    })
                result_content["prior_knowledge_refs"] = prior_refs
                self.append_node(result.result_id, "research_result", result_content)
                for claim_id in result.claim_ids:
                    edge_id = hashlib.sha256(
                        b"RESEARCH-GRAPH-EDGE-1\0" +
                        canonicalize_to_bytes([result.result_id, claim_id, "CONTAINS_CLAIM"])
                    ).hexdigest()
                    self.append_edge(edge_id, result.result_id, claim_id, "CONTAINS_CLAIM")
                for source_id in result.source_ids:
                    edge_id = hashlib.sha256(
                        b"RESEARCH-GRAPH-EDGE-1\0" +
                        canonicalize_to_bytes([result.result_id, source_id, "USES_SOURCE"])
                    ).hexdigest()
                    self.append_edge(edge_id, result.result_id, source_id, "USES_SOURCE")
                for item in knowledge_context:
                    node_id = item["node_id"]
                    version = item["version"]
                    edge_id = hashlib.sha256(
                        b"RESEARCH-GRAPH-EDGE-1\0" +
                        canonicalize_to_bytes([
                            result.result_id, node_id, version, "USES_PRIOR_KNOWLEDGE"
                        ])
                    ).hexdigest()
                    self.append_edge(
                        edge_id, result.result_id, node_id, "USES_PRIOR_KNOWLEDGE",
                        {"context_version": version, "context_node_type": item.get("node_type")},
                    )
                for experiment in experiments:
                    edge_id = hashlib.sha256(
                        b"RESEARCH-GRAPH-EDGE-1\0" +
                        canonicalize_to_bytes([result.result_id, experiment.experiment_id, "INCLUDES_EXPERIMENT"])
                    ).hexdigest()
                    self.append_edge(edge_id, result.result_id, experiment.experiment_id,
                                     "INCLUDES_EXPERIMENT")
                self._db.execute("COMMIT")
            except Exception:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def persist_evidence_graph(self, graph: Any) -> None:
        """Atomically project an evidence graph without a ResearchResult bundle."""
        with self.transaction():
            for source in graph.sources.values():
                self.append_node(source.source_id, "source", source.to_dict())
            for claim in graph.claims.values():
                self.append_node(claim.claim_id, "claim", claim.to_dict())
            for link in graph.links.values():
                self.append_edge(link.link_id, link.claim_id, link.source_id,
                                 link.relation.value.upper(),
                                 {"locator": link.locator, "rationale": link.rationale})
