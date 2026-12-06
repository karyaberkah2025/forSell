from __future__ import annotations

import os
import tempfile
import unittest

from engine.artifact_store import ContentAddressedArtifactStore
from engine.core import (
    ClaimDraft, EvidenceDraft, ResearchDraft, ResearchExecutionError,
    ResearchIntelligenceCore, ResearchRequest, SourceMaterial,
)
from engine.domain import EvidenceRelation


class StaticProvider:
    def __init__(self, draft):
        self.draft = draft
        self.calls = 0

    def research(self, request):
        self.calls += 1
        return self.draft


def sample_draft():
    return ResearchDraft(
        title="Operational evidence review",
        summary="The captured record supports the bounded claim.",
        sources=(SourceMaterial(
            uri="urn:test:source:1", media_type="text/plain",
            captured_at="2026-12-05T00:00:00Z",
            content="Observed value: 42 units.",
        ),),
        claims=(ClaimDraft(
            statement="The captured record reports a value of 42 units.",
            evidence=(EvidenceDraft(
                source_index=0, relation=EvidenceRelation.SUPPORTS,
                locator="line 1", rationale="The source explicitly states 42 units.",
            ),),
        ),),
        limitations=("Only one supplied source was assessed.",),
    )


class ResearchCoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = ContentAddressedArtifactStore(self.temp.name)
        self.core = ResearchIntelligenceCore(self.store)
        self.request = ResearchRequest(
            question="What value does the source report?",
            scope="The supplied source only.", author="test",
            created_at="2026-12-05T00:00:00Z",
        )

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_end_to_end_publishes_verified_bundle(self):
        provider = StaticProvider(sample_draft())
        execution = self.core.run(self.request, provider)
        self.assertEqual(provider.calls, 1)
        self.assertTrue(execution.verification.valid)
        self.assertEqual(execution.events[-1].stage.value, "published")
        self.assertEqual(len(execution.source_artifact_ids), 1)
        stored = self.store.get("research.bundle", execution.bundle_artifact_id)
        self.assertEqual(stored["schema"], "FRONTIER-RESEARCH-BUNDLE-1")
        self.assertEqual(len(stored["evidence_graph"]["links"]), 1)

    def test_identical_job_is_content_addressed_and_idempotent(self):
        first = self.core.run(self.request, StaticProvider(sample_draft()))
        second = self.core.run(self.request, StaticProvider(sample_draft()))
        self.assertEqual(first.bundle_artifact_id, second.bundle_artifact_id)

    def test_missing_evidence_fails_before_publication(self):
        draft = ResearchDraft(
            title="Invalid", summary="No evidence.",
            sources=sample_draft().sources,
            claims=(ClaimDraft(statement="Unsupported claim.", evidence=()),),
        )
        with self.assertRaises(ValueError):
            self.core.run(self.request, StaticProvider(draft))

    def test_invalid_source_reference_fails_closed(self):
        draft = ResearchDraft(
            title="Invalid", summary="Bad source index.",
            sources=sample_draft().sources,
            claims=(ClaimDraft(statement="Claim.", evidence=(EvidenceDraft(
                source_index=7, relation=EvidenceRelation.SUPPORTS,
                locator="line 1", rationale="No such source.",
            ),)),),
        )
        with self.assertRaises(ValueError):
            self.core.run(self.request, StaticProvider(draft))

    def test_provider_failure_is_attributed_to_acquisition_stage(self):
        class BrokenProvider:
            def research(self, request):
                raise OSError("provider unavailable")
        with self.assertRaises(ResearchExecutionError) as caught:
            self.core.run(self.request, BrokenProvider())
        self.assertEqual(caught.exception.stage.value, "draft_acquired")

    def test_empty_sources_are_rejected(self):
        draft = ResearchDraft(title="Empty", summary="Empty", sources=(), claims=())
        with self.assertRaises(ValueError):
            self.core.run(self.request, StaticProvider(draft))


    def test_oversize_source_is_rejected_before_any_artifact_write(self):
        draft = ResearchDraft(
            title="Oversize", summary="Source exceeds the per-source bound.",
            sources=(SourceMaterial(
                uri="urn:test:oversize", media_type="text/plain",
                captured_at="2026-12-05T00:00:00Z",
                content="x" * (2 * 1024 * 1024 + 1),
            ),),
            claims=(ClaimDraft(
                statement="Claim.", evidence=(EvidenceDraft(
                    source_index=0, relation=EvidenceRelation.SUPPORTS,
                    locator="line 1", rationale="The source supports the claim.",
                ),),
            ),),
        )
        with self.assertRaisesRegex(ValueError, "exceeds"):
            self.core.run(self.request, StaticProvider(draft))
        self.assertEqual(os.listdir(self.temp.name), [])

    def test_invalid_source_reference_is_rejected_before_artifact_write(self):
        draft = ResearchDraft(
            title="Invalid", summary="Bad source index.",
            sources=sample_draft().sources,
            claims=(ClaimDraft(statement="Claim.", evidence=(EvidenceDraft(
                source_index=7, relation=EvidenceRelation.SUPPORTS,
                locator="line 1", rationale="No such source.",
            ),)),),
        )
        with self.assertRaisesRegex(ValueError, "references no supplied source"):
            self.core.run(self.request, StaticProvider(draft))
        self.assertEqual(os.listdir(self.temp.name), [])

    def test_non_scalar_unicode_is_rejected_before_artifact_write(self):
        draft = ResearchDraft(
            title="Invalid Unicode", summary="Invalid source bytes.",
            sources=(SourceMaterial(
                uri="urn:test:unicode", media_type="text/plain",
                captured_at="2026-12-05T00:00:00Z", content="bad\\ud800",
            ),),
            claims=(ClaimDraft(statement="Claim.", evidence=(EvidenceDraft(
                source_index=0, relation=EvidenceRelation.SUPPORTS,
                locator="line 1", rationale="A rationale.",
            ),)),),
        )
        with self.assertRaisesRegex(ValueError, "invalid Unicode"):
            self.core.run(self.request, StaticProvider(draft))
        self.assertEqual(os.listdir(self.temp.name), [])


if __name__ == "__main__":
    unittest.main()
