from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_manifest_describes_the_durable_asynchronous_research_api():
    manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    integration = manifest["integration"]
    research_api = integration["research_api"]

    assert research_api == {
        "method": "POST",
        "path": "/v1/research",
        "status_path": "/v1/research/{job_id}",
        "cancel_method": "DELETE",
        "execution": "durable_asynchronous",
        "job_store": "/var/lib/forsell/jobs",
        "max_request_bytes": 65_536,
        "max_response_bytes": 8 * 1024 * 1024,
        "timeout_seconds": 900,
        "max_concurrent_jobs": 2,
        "max_pending_jobs": 256,
        "max_stored_jobs": 10_000,
        "terminal_job_retention_days": 30,
        "restart_policy": {
            "queued": "resume",
            "running": "mark_failed_interrupted",
        },
        "max_iterations": {"minimum": 1, "maximum": 8},
        "literature_acquisition_default": True,
        "literature_sources": ["Europe PMC", "arXiv"],
    }
    assert "one API instance" in integration["api_limitation"]
    assert "distributed scheduling" in integration["api_limitation"]


def test_api_documentation_exposes_durable_job_lifecycle():
    readme = (ROOT / "api" / "README.md").read_text(encoding="utf-8")

    assert "POST /v1/research" in readme
    assert "/v1/research/{job_id}" in readme
    assert "| GET | /v1/research/{job_id} |" in readme
    assert "| DELETE | /v1/research/{job_id} |" in readme
    assert "HTTP 202" in readme
    assert "256 queued/running jobs" in readme
    assert "30 days" in readme
    assert "INTERUPTED_BY_RESTART" not in readme
    assert "INTERRUPTED_BY_RESTART" in readme
    assert "distributed scheduler" in readme
