import os
import re

WF = os.path.join(os.path.dirname(__file__), "..", "..", ".github", "workflows")


def workflows():
    out = {}
    for n in sorted(os.listdir(WF)):
        if n.startswith("bedrock-") and n.endswith((".yml", ".yaml")):
            with open(os.path.join(WF, n), encoding="utf-8") as f:
                out[n] = f.read()
    return out


def test_every_workflow_has_least_privilege_token():
    wf = workflows()
    assert wf
    for name, text in wf.items():
        assert re.search(r"^permissions:\s*\n\s+contents: read\s*$", text, re.M), name


def test_every_job_has_a_timeout():
    for name, text in workflows().items():
        assert text.count("runs-on:") == text.count("timeout-minutes:"), name


def test_tlc_is_pinned_and_deterministic():
    text = workflows()["bedrock-tlc.yml"]
    assert "sha256sum -c" in text
    assert "-workers 1" in text
    assert ".github/workflows/bedrock-tlc.yml" in text   # mengubah workflow memicu TLC
