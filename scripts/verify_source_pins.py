#!/usr/bin/env python3
"""Verify exact imported Git blob identity for the BedRock and aSelf source trees."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "integrations" / "source-pins.json"


def git_blob_sha(data: bytes) -> str:
    header = f"blob {len(data)}\0".encode("ascii")
    return hashlib.sha1(header + data).hexdigest()


def verify() -> int:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    checked = 0
    errors: list[str] = []
    for donor, record in manifest["sources"].items():
        for destination, expected in record["files"].items():
            path = ROOT / destination
            try:
                data = path.read_bytes()
            except OSError as exc:
                errors.append(f"{donor}: missing {destination}: {exc}")
                continue
            actual = git_blob_sha(data)
            if actual != expected:
                errors.append(
                    f"{donor}: blob mismatch {destination}: expected {expected}, got {actual}"
                )
            checked += 1

    # The BedRock donor tree is intentionally an exact three-directory mirror.
    expected_bedrock = {
        path for path in manifest["sources"]["BedRock"]["files"]
        if path.startswith(("bedrock/", "deploy/", "spec/"))
    }
    actual_bedrock = set()
    for prefix in ("bedrock", "deploy", "spec"):
        base = ROOT / prefix
        if base.exists():
            actual_bedrock.update(
                p.relative_to(ROOT).as_posix()
                for p in base.rglob("*") if p.is_file()
            )
    if actual_bedrock != expected_bedrock:
        errors.append(
            "BedRock mirror path-set mismatch: "
            f"unexpected={sorted(actual_bedrock - expected_bedrock)}, "
            f"missing={sorted(expected_bedrock - actual_bedrock)}"
        )

    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"SOURCE_PINS_PASS checked={checked} bedrock_mirror_paths={len(expected_bedrock)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(verify())
