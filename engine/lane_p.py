"""Lane L -> Lane P execution adapter for the FRONTIER Development OS.

All worker inputs are first committed to the Lane L content-addressed store.
Lane P receives only immutable artifact IDs and must run with an external TCB.
There is deliberately no host-process fallback.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Protocol

MAX_WORKER_SOURCE_BYTES = 1024 * 1024


class ArtifactStore(Protocol):
    def put(self, artifact_kind: str, raw_json: str | bytes) -> str: ...


class LanePBackend(Protocol):
    require_external_tcb: bool

    def execute_artifacts(
        self,
        source_artifact_id: str,
        input_artifact_id: str,
    ) -> Any: ...


@dataclass(frozen=True)
class LanePJob:
    source_artifact_id: str
    input_artifact_id: str
    result: Any


class LanePUnavailable(RuntimeError):
    """Lane P cannot be used without the external TCB-backed backend."""


class LanePExecutor:
    """Bind canonical Lane L artifacts to the aSelf Lane P execution backend."""

    def __init__(self, artifact_store: ArtifactStore, backend: LanePBackend):
        if getattr(backend, "require_external_tcb", False) is not True:
            raise LanePUnavailable(
                "Lane P execution requires require_external_tcb=True; "
                "generic host execution is not an accepted fallback"
            )
        self.store = artifact_store
        self.backend = backend

    @classmethod
    def from_host(
        cls,
        artifact_store: ArtifactStore,
        **backend_options: Any,
    ) -> "LanePExecutor":
        from sandbox.execution_backend import SandboxExecutionBackend

        if backend_options.get("tcb_client") is None:
            from engine.forsell_tcb_adapter import create_forsell_tcb_client
            backend_options["tcb_client"] = create_forsell_tcb_client()
        backend = SandboxExecutionBackend(
            artifact_store,
            require_external_tcb=True,
            **backend_options,
        )
        # aSelf pins resource controls at the systemd Unit cgroup root while
        # clone3 places the worker in its "init" leaf. Keep process-membership
        # checks on the leaf but read memory/pids/CPU limits from the Unit root.
        from engine.forsell_worker_evidence import (
            ForSellCgroupV2Manager,
            ForSellLinuxOSEvidenceCollector,
        )
        backend.evidence_collector = ForSellLinuxOSEvidenceCollector(
            backend.evidence_collector,
        )
        backend.cgroup = ForSellCgroupV2Manager(backend.cgroup)
        return cls(artifact_store, backend)

    @staticmethod
    def _source_document(source: str) -> str:
        if type(source) is not str or not source:
            raise ValueError("worker source must be a non-empty exact str")
        if len(source) > MAX_WORKER_SOURCE_BYTES:
            raise ValueError("worker source exceeds the 1 MiB character preflight")
        try:
            encoded = source.encode("utf-8", "strict")
        except UnicodeEncodeError as exc:
            raise ValueError("worker source contains a non-scalar Unicode surrogate") from exc
        if not encoded or len(encoded) > MAX_WORKER_SOURCE_BYTES:
            raise ValueError("worker source is empty or exceeds the 1 MiB byte limit")
        return json.dumps(
            {"source": source},
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        )

    def execute(self, source: str, input_json: str | bytes) -> LanePJob:
        """Persist exact worker source/input, then invoke Lane P by immutable IDs."""
        source_artifact_id = self.store.put(
            "worker-source",
            self._source_document(source),
        )
        input_artifact_id = self.store.put("worker-input", input_json)
        result = self.backend.execute_artifacts(
            source_artifact_id,
            input_artifact_id,
        )
        return LanePJob(
            source_artifact_id=source_artifact_id,
            input_artifact_id=input_artifact_id,
            result=result,
        )
