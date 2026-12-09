"""Every test file must be executed by at least one CI workflow.

A test that no workflow runs rots silently: tests/test_forsell_tcb_adapter.py
went stale against hardened adapter code for exactly that reason. This guard
fails as soon as a test file exists that no workflow names.
"""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"


def _workflow_text() -> str:
    return "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted((ROOT / ".github" / "workflows").glob("*.yml"))
    )


def unreferenced_tests(workflow_text: str, tests_dir: Path = TESTS) -> list[str]:
    missing = []
    for path in sorted(tests_dir.glob("test_*.py")):
        if path.name not in workflow_text:
            missing.append(path.name)
    # tests/bedrock is executed as a whole directory by bedrock-ci.yml.
    if (tests_dir / "bedrock").is_dir() and "tests/bedrock" not in workflow_text:
        missing.append("bedrock/ (directory)")
    return missing


def test_every_test_file_is_run_by_a_workflow():
    assert unreferenced_tests(_workflow_text()) == []


def test_guard_detects_an_unreferenced_test_file(tmp_path):
    (tmp_path / "test_orphan.py").write_text("def test_x():\n    pass\n", encoding="utf-8")
    assert unreferenced_tests("pytest tests/test_other.py", tmp_path) == ["test_orphan.py"]
    assert unreferenced_tests("pytest tests/test_orphan.py", tmp_path) == []
