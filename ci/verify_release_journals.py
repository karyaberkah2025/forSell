#!/usr/bin/env python3
"""Verify durable AEDA release-attempt WAL files against the gate report."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
from pathlib import Path
from typing import Any


def _release_records(value: Any):
    if isinstance(value, dict):
        if value.get("release_attempted") is True:
            yield value
        for child in value.values():
            yield from _release_records(child)
    elif isinstance(value, list):
        for child in value:
            yield from _release_records(child)


def verify(report_path: Path, journal_dir: Path) -> dict[str, Any]:
    report = json.loads(report_path.read_text(encoding="utf-8"))
    records = list(_release_records(report))
    errors: list[str] = []
    expected_names: set[str] = set()
    reference_index: dict[str, tuple[str, str, str, str]] = {}
    verified = 0

    for record in records:
        raw_path = record.get("release_journal_path")
        expected_sha = record.get("release_journal_sha256")
        unit = record.get("unit")
        unit_cgroup = record.get("unit_cgroup")
        if not raw_path or not expected_sha or not unit or not unit_cgroup:
            errors.append(f"WAL_REFERENCE_MISSING:{unit or 'unknown'}")
            continue
        name = Path(str(raw_path)).name
        if (
            Path(str(raw_path)).parent.as_posix() != "/run/frontier/aeda-release-journal"
            or name != f"{unit}.json"
            or not re.fullmatch(r"[0-9a-f]{64}", str(expected_sha))
        ):
            errors.append(f"WAL_PATH_INVALID:{name}")
            continue
        identity_fingerprint = json.dumps(
            record.get("cgroup_identity_at_launch"), sort_keys=True, separators=(",", ":")
        )
        reference = (str(expected_sha), str(unit), str(unit_cgroup), identity_fingerprint)
        if name in reference_index:
            if reference_index[name] != reference:
                errors.append(f"WAL_REFERENCE_CONFLICT:{name}")
            continue
        reference_index[name] = reference
        expected_names.add(name)
        path = journal_dir / name
        try:
            st = path.lstat()
            if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
                errors.append(f"WAL_NOT_REGULAR:{name}")
                continue
            raw = path.read_bytes()
        except OSError as exc:
            errors.append(f"WAL_MISSING:{name}:{type(exc).__name__}")
            continue
        actual_sha = hashlib.sha256(raw).hexdigest()
        if actual_sha != expected_sha:
            errors.append(f"WAL_DIGEST_MISMATCH:{name}")
            continue
        try:
            payload = json.loads(raw)
        except ValueError:
            errors.append(f"WAL_UNPARSEABLE:{name}")
            continue
        if (
            payload.get("release_attempted") is not True
            or payload.get("unit") != unit
            or payload.get("unit_cgroup") != unit_cgroup
            or payload.get("cgroup_identity") != record.get("cgroup_identity_at_launch")
        ):
            errors.append(f"WAL_CONTENT_MISMATCH:{name}")
            continue
        verified += 1

    actual_names = {
        p.name for p in journal_dir.iterdir()
        if p.is_file() and p.suffix == ".json"
    } if journal_dir.exists() else set()
    if actual_names != expected_names:
        errors.append("WAL_FILE_SET_MISMATCH")
    if not records:
        errors.append("NO_RELEASE_ATTEMPT_RECORDS")
    return {
        "status": "PASS" if not errors else "FAIL",
        "records": len(records),
        "unique_records": len(reference_index),
        "verified": verified,
        "errors": errors,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--journal-dir", required=True, type=Path)
    args = parser.parse_args(argv)
    result = verify(args.report, args.journal_dir)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
