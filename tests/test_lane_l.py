from __future__ import annotations

import hashlib
import tempfile
import unittest

from engine.artifact_store import ContentAddressedArtifactStore
from engine.domain import Claim, EvidenceLink, EvidenceRelation, Experiment, ResearchResult, SourceSnapshot
from engine.evidence import EvidenceGraph
from engine.provenance import verify_snapshot_content
from engine.research import ResearchBundle
from engine.verifier import verify_research_result


class LaneLTests(unittest.TestCase):
    def setUp(self):
        self.content = b"primary source snapshot"
        self.digest = hashlib.sha256(self.content).hexdigest()
        self.source = SourceSnapshot.create(
            uri="https://example.invalid/paper", captured_at="2026-12-05T00:00:00Z",
            media_type="text/plain", content_digest=self.digest,
            content_artifact_id="a" * 64,
        )
        self.claim = Claim.create(
            statement="The measured quantity increased.", created_at="2026-12-05T00:00:00Z",
            author="researcher", scope="dataset A under protocol 1",
        )
        self.link = EvidenceLink.create(
            claim_id=self.claim.claim_id, source_id=self.source.source_id,
            relation=EvidenceRelation.SUPPORTS, locator="page 2, table 1",
            rationale="The reported values show an increase.",
        )
        self.graph = EvidenceGraph()
        self.graph.add_source(self.source)
        self.graph.add_claim(self.claim)
        self.graph.add_link(self.link)

    def test_snapshot_digest_match_and_mismatch(self):
        self.assertTrue(verify_snapshot_content(self.source, self.content).valid)
        self.assertFalse(verify_snapshot_content(self.source, b"tampered").valid)

    def test_graph_rejects_dangling_link(self):
        graph = EvidenceGraph()
        with self.assertRaisesRegex(ValueError, "unknown claim"):
            graph.add_link(self.link)

    def test_graph_detects_contested_claim(self):
        opposing = EvidenceLink.create(
            claim_id=self.claim.claim_id, source_id=self.source.source_id,
            relation=EvidenceRelation.CONTRADICTS, locator="page 4",
            rationale="A conflicting result appears here.",
        )
        self.graph.add_link(opposing)
        self.assertEqual(self.graph.claim_status(self.claim.claim_id), "CONTESTED")

    def test_verifier_fails_when_result_omits_claim(self):
        result = ResearchResult.create(
            title="Study", summary="Summary", claim_ids=("b" * 64,),
            source_ids=(self.source.source_id,), experiment_ids=(),
            limitations=("Single source",), created_at="2026-12-05T00:00:00Z",
        )
        report = verify_research_result(result, self.graph)
        self.assertFalse(report.valid)
        self.assertIn("references missing claim", " ".join(report.errors))

    def test_bundle_is_deterministic_and_verifies(self):
        experiment = Experiment.create(
            name="Reanalysis", protocol="Protocol v1", inputs=(),
            environment="Python standard library", started_at="2026-12-05T00:00:00Z",
            completed_at="2026-12-05T00:01:00Z",
        )
        result = ResearchResult.create(
            title="Study", summary="Observed increase.",
            claim_ids=(self.claim.claim_id,), source_ids=(self.source.source_id,),
            experiment_ids=(experiment.experiment_id,), limitations=("One source",),
            created_at="2026-12-05T00:02:00Z",
        )
        bundle = ResearchBundle(result, self.graph, (experiment,))
        self.assertEqual(bundle.canonical_bytes(), bundle.canonical_bytes())
        self.assertTrue(bundle.verify().valid)

    def test_verifier_fails_when_source_artifact_is_missing(self):
        result = ResearchResult.create(
            title="Study", summary="Observed increase.",
            claim_ids=(self.claim.claim_id,), source_ids=(self.source.source_id,),
            experiment_ids=(), limitations=("One source",),
            created_at="2026-12-05T00:02:00Z",
        )
        with tempfile.TemporaryDirectory() as directory:
            with ContentAddressedArtifactStore(directory) as store:
                report = verify_research_result(result, self.graph, store)
        self.assertFalse(report.valid)
        self.assertTrue(any("artifact read failed" in error for error in report.errors))


if __name__ == "__main__":
    unittest.main()
