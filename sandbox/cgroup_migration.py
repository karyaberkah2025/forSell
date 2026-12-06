"""Cgroup-v2 migration permission planning helpers."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import PurePosixPath


def _canonical_absolute(path: str) -> PurePosixPath:
    if type(path) is not str or not path.startswith("/"):
        raise ValueError("cgroup path must be an absolute string")
    parsed = PurePosixPath(path)
    if parsed.as_posix() != path or any(part in (".", "..") for part in path.split("/")):
        raise ValueError("cgroup path must be canonical")
    return parsed


@dataclass(frozen=True)
class CgroupMigrationPlan:
    source: str
    destination: str
    common_ancestor: str

    @property
    def required_write_paths(self) -> tuple[str, str]:
        return (
            str(PurePosixPath(self.destination) / "cgroup.procs"),
            str(PurePosixPath(self.common_ancestor) / "cgroup.procs"),
        )


def build_migration_plan(source: str, destination: str) -> CgroupMigrationPlan:
    """Compute the cgroup-v2 common ancestor used by migration permission checks."""
    source_path = _canonical_absolute(source)
    destination_path = _canonical_absolute(destination)
    ancestor = PurePosixPath(os.path.commonpath((str(source_path), str(destination_path))))
    return CgroupMigrationPlan(
        source=str(source_path),
        destination=str(destination_path),
        common_ancestor=str(ancestor),
    )


def is_within_cgroup(path: str, envelope_root: str) -> bool:
    candidate = _canonical_absolute(path)
    root = _canonical_absolute(envelope_root)
    try:
        return os.path.commonpath((str(candidate), str(root))) == str(root)
    except ValueError:
        return False
