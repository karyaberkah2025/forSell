from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_manifest_describes_the_implemented_synchronous_research_api():
    manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    integration = manifest["integration"]
    research_api = integration["research_api"]

    assert research_api == {
        "method": "POST",
        "path": "/v1/research",
        "execution": "synchronous",
        "max_request_bytes": 65_536,
        "max_response_bytes": 8 * 1024 * 1024,
        "timeout_seconds": 900,
        "max_concurrent_jobs": 2,
        "max_iterations": {"minimum": 1, "maximum": 8},
        "literature_acquisition_default": True,
        "literature_sources": ["Europe PMC", "arXiv"],
    }
    assert "durable asynchronous job queue" in integration["api_limitation"]
    assert "status polling" in integration["api_limitation"]
    assert "cancellation" in integration["api_limitation"]


def test_api_documentation_exposes_research_endpoint_and_real_limits():
    readme = (ROOT / "api" / "README.md").read_text(encoding="utf-8")

    assert "POST /v1/research" in readme
    assert "max_iterations" in readme
    assert "acquire_literature" in readme
    assert "900 seconds" in readme
    assert "two concurrent" in readme.lower()
    assert "durable asynchronous job queue" in readme
    assert "Europe PMC" in readme
    assert "arXiv" in readme
