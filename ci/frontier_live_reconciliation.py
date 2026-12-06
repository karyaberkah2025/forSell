#!/usr/bin/env python3
"""Read-only identity, integrity, syntax, and duplicate-class audit for FRONTIER.

This script is intended to run inside a GitHub Actions checkout of aSELF.
It does not modify project source files. Evidence is written under evidence/.
"""
from __future__ import annotations

import ast
import csv
import hashlib
import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence" / "live_reconciliation"
TARGET_DUPLICATE_CLASSES = {
    "CgroupV2Manager",
    "LinuxOSEvidenceCollector",
}
KEY_PATHS = [
    ".github/workflows/frontier-linux-lifecycle.yml",
    "ci/gha_sandbox_preflight.py",
    "ci/verify_lifecycle_junit.py",
    "engine/artifact_store.py",
    "verification/independent_report_verifier.py",
    "verification/linux_sandbox_evidence_verifier.py",
    "sandbox/execution_backend.py",
    "sandbox/cgroup_exec.py",
    "sandbox/lifecycle_bootstrap.py",
    "sandbox/lifecycle_harness.py",
    "sandbox/preflight_contract.py",
    "sandbox/seccomp_policy.py",
    "sandbox/supervisor_ipc.py",
    "sandbox/worker_bootstrap.py",
    "tests/test_preflight_contract.py",
    "tests/test_lifecycle_full.py",
    "tests/test_lifecycle_primitive.py",
    "tests/test_sandbox_cleanup.py",
    "tests/test_frontier_foundations.py",
    "tests/test_resource_usage.py",
    "tests/test_sandbox_harness.py",
]


def git(*args: str) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=ROOT, text=True, capture_output=True, check=False
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(args)} failed ({proc.returncode}): {proc.stderr.strip()}"
        )
    return proc.stdout.strip()


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def main() -> int:
    EVIDENCE.mkdir(parents=True, exist_ok=True)

    commit = git("rev-parse", "HEAD")
    tree = git("rev-parse", "HEAD^{tree}")
    branch = os.environ.get("GITHUB_REF_NAME") or git("branch", "--show-current") or "DETACHED_HEAD"
    tracked_paths = [p for p in git("ls-files", "-z").split("\0") if p]
    tracked_paths.sort()

    manifest_rows: list[dict[str, Any]] = []
    for rel in tracked_paths:
        path = ROOT / rel
        if not path.is_file():
            manifest_rows.append({"path": rel, "exists": False, "size_bytes": None, "sha256": None})
            continue
        data = path.read_bytes()
        manifest_rows.append({
            "path": rel,
            "exists": True,
            "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        })

    manifest_path = EVIDENCE / "tracked_files_sha256.csv"
    with manifest_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["path", "exists", "size_bytes", "sha256"])
        writer.writeheader()
        writer.writerows(manifest_rows)

    tracked_set = set(tracked_paths)
    key_file_status = {
        rel: {
            "tracked": rel in tracked_set,
            "exists_in_checkout": (ROOT / rel).is_file(),
        }
        for rel in KEY_PATHS
    }

    identity = {
        "schema": "FRONTIER-LIVE-RECONCILIATION-1",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "repository": os.environ.get("GITHUB_REPOSITORY", "UNKNOWN"),
        "workflow": os.environ.get("GITHUB_WORKFLOW", "UNKNOWN"),
        "run_id": os.environ.get("GITHUB_RUN_ID", "UNKNOWN"),
        "ref": os.environ.get("GITHUB_REF", "UNKNOWN"),
        "branch": branch,
        "commit_sha": commit,
        "tree_sha": tree,
        "tracked_file_count": len(tracked_paths),
        "tracked_python_file_count": sum(p.endswith(".py") for p in tracked_paths),
        "python_version": sys.version,
        "platform": platform.platform(),
        "key_file_status": key_file_status,
    }
    write_json(EVIDENCE / "repo_identity.json", identity)

    syntax_errors: list[dict[str, str]] = []
    duplicate_target_classes: list[dict[str, Any]] = []
    python_paths = [p for p in tracked_paths if p.endswith(".py") and (ROOT / p).is_file()]

    for rel in python_paths:
        path = ROOT / rel
        try:
            source = path.read_text(encoding="utf-8")
            tree_ast = ast.parse(source, filename=rel)
            compile(source, rel, "exec", dont_inherit=True)
        except (OSError, UnicodeError, SyntaxError, ValueError) as exc:
            syntax_errors.append({"path": rel, "error": f"{type(exc).__name__}: {exc}"})
            continue

        if rel == "sandbox/execution_backend.py":
            counts: dict[str, list[int]] = {}
            for node in tree_ast.body:
                if isinstance(node, ast.ClassDef) and node.name in TARGET_DUPLICATE_CLASSES:
                    counts.setdefault(node.name, []).append(node.lineno)
            for name, lines in sorted(counts.items()):
                if len(lines) > 1:
                    duplicate_target_classes.append({
                        "path": rel,
                        "class_name": name,
                        "definition_lines": lines,
                    })

    syntax_report = {
        "schema": "FRONTIER-PYTHON-SOURCE-AUDIT-1",
        "python_files_checked": len(python_paths),
        "syntax_error_count": len(syntax_errors),
        "syntax_errors": syntax_errors,
        "target_duplicate_class_count": len(duplicate_target_classes),
        "target_duplicate_classes": duplicate_target_classes,
        "duplicate_check_scope": "top-level definitions of CgroupV2Manager and LinuxOSEvidenceCollector in sandbox/execution_backend.py only",
    }
    write_json(EVIDENCE / "python_source_audit.json", syntax_report)

    print("=== FRONTIER LIVE REPOSITORY IDENTITY ===")
    print(json.dumps(identity, indent=2, ensure_ascii=False))
    print("=== PYTHON SOURCE AUDIT ===")
    print(json.dumps(syntax_report, indent=2, ensure_ascii=False))
    print(f"Evidence directory: {EVIDENCE.relative_to(ROOT)}")

    # Syntax errors and duplicate definitions of the two disputed top-level
    # classes are hard failures. Other inventory mismatches remain evidence
    # for review and do not independently fail this read-only audit.
    if syntax_errors or duplicate_target_classes:
        return 2
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # preserve a clear failure in Actions logs
        print(f"RECONCILIATION_ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(3)
