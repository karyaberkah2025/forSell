"""Tests for the forSell adapter around the byte-pinned aSelf TCB client."""
from __future__ import annotations

from engine.forsell_tcb_adapter import (
    ForSellSystemdTcbClient,
    create_forsell_tcb_client,
)


def test_adapter_composes_minimal_ping_and_separate_policy_binding(monkeypatch):
    fingerprint = "a" * 64
    policy = {
        "tcb_execution": {
            "backend_uid": 62001,
            "backend_gid": 62001,
            "worker_uid": 65534,
            "worker_gid": 65534,
        }
    }
    requests = []

    def fake_request(_self, payload, **_kwargs):
        requests.append(dict(payload))
        if payload == {"op": "ping"}:
            return {
                "ok": True,
                "tcb_authority_present": True,
                "startup_recovery_complete": True,
                "public_key_fingerprint": fingerprint,
            }
        if payload == {"op": "policy_binding"}:
            return {"ok": True, "policy_binding": policy}
        raise AssertionError("unexpected TCB request")

    from sandbox.systemd_tcb_client import SystemdTcbClient
    monkeypatch.setattr(SystemdTcbClient, "_request", fake_request)
    client = ForSellSystemdTcbClient(
        "/run/frontier-tcb/control.sock",
        expected_tcb_uid=62000,
        expected_public_key_fingerprint=fingerprint,
    )

    status = client.ping()

    assert status["tcb_uid"] == 62000
    assert status["policy_binding"] == policy
    assert status["tcb_authority_present"] is True
    assert requests == [{"op": "ping"}, {"op": "policy_binding"}]


def test_factory_uses_root_owned_backend_trust_config_and_rejects_environment_override(
    monkeypatch,
):
    config = {
        "socket_path": "/run/frontier-tcb/control.sock",
        "tcb_uid": 62000,
        "public_key_fingerprint": "b" * 64,
    }
    from sandbox import execution_backend

    monkeypatch.setattr(execution_backend, "_read_backend_tcb_config", lambda: config)
    for name in (
        "FRONTIER_TCB_SOCKET",
        "FRONTIER_TCB_UID",
        "FRONTIER_TCB_PUBLIC_KEY_FINGERPRINT",
    ):
        monkeypatch.delenv(name, raising=False)
    client = create_forsell_tcb_client()
    assert client.socket_path == config["socket_path"]
    assert client.expected_tcb_uid == config["tcb_uid"]
    assert client.expected_public_key_fingerprint == config["public_key_fingerprint"]

    monkeypatch.setenv("FRONTIER_TCB_SOCKET", "/tmp/attacker.sock")
    try:
        create_forsell_tcb_client()
    except RuntimeError as exc:
        assert "environment-based TCB trust-anchor override" in str(exc)
    else:
        raise AssertionError("environment trust-anchor override was accepted")


def test_lane_p_factory_injects_the_forsell_adapter(monkeypatch):
    from engine import lane_p
    from sandbox import execution_backend

    observed = {}

    class FakeBackend:
        require_external_tcb = True

        def __init__(self, artifact_store, **kwargs):
            observed["artifact_store"] = artifact_store
            observed["kwargs"] = kwargs
            self.evidence_collector = FakeCollector()
            self.cgroup = FakeCgroup()

    class FakeCollector:
        def collect(self, *args, **kwargs):
            raise AssertionError("collect() must not run during adapter composition")

    class FakeCgroup:
        def resource_usage(self, cgroup_leaf):
            raise AssertionError("resource_usage() must not run during adapter composition")

    class FakeClient:
        pass

    client = FakeClient()
    monkeypatch.setattr(execution_backend, "SandboxExecutionBackend", FakeBackend)
    monkeypatch.setattr(
        "engine.forsell_tcb_adapter.create_forsell_tcb_client",
        lambda: client,
    )
    store = object()
    executor = lane_p.LanePExecutor.from_host(store)

    assert executor.store is store
    assert observed["artifact_store"] is store
    assert observed["kwargs"]["require_external_tcb"] is True
    assert observed["kwargs"]["tcb_client"] is client
    from engine.forsell_worker_evidence import ForSellLinuxOSEvidenceCollector
    assert isinstance(executor.backend.evidence_collector, ForSellLinuxOSEvidenceCollector)
    assert executor.backend.evidence_collector.delegate is not None
    from engine.forsell_worker_evidence import ForSellCgroupV2Manager
    assert isinstance(executor.backend.cgroup, ForSellCgroupV2Manager)
