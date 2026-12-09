"""Tests ensuring host capability probes exercise the trusted Bubblewrap path."""

from sandbox.execution_backend import (
    SandboxExecutionBackend,
    _authenticated_tcb_binding_matches,
)


def _backend(monkeypatch):
    backend = SandboxExecutionBackend.__new__(SandboxExecutionBackend)
    backend.bwrap = "/trusted/bwrap"
    return backend


def test_readonly_probe_uses_bubblewrap_and_writable_control(monkeypatch):
    backend = _backend(monkeypatch)
    calls = []

    def fake_probe(options, code, *, timeout=5.0):
        calls.append((options, code))
        if "--ro-bind" in options:
            return True, "WRITE_BLOCKED errno=30"
        if "--bind" in options:
            source = options[options.index("--bind") + 1]
            (Path(source) / "input.txt").write_text(
                "immutable\nmutable\n", encoding="ascii"
            )
            return True, "WRITE_ALLOWED"
        return False, "unexpected probe shape"

    from pathlib import Path
    backend._run_bwrap_capability_probe = fake_probe

    check = backend._probe_readonly_mount()

    assert check.status == "PASS"
    assert len(calls) == 2
    assert "--ro-bind" in calls[0][0]
    assert "--bind" in calls[1][0]
    assert "unshare" not in " ".join(calls[0][0] + calls[1][0])


def test_readonly_probe_fails_closed_when_ro_write_succeeds(monkeypatch):
    backend = _backend(monkeypatch)
    backend._run_bwrap_capability_probe = lambda options, code, **kwargs: (
        True,
        "WRITE_ALLOWED",
    )

    check = backend._probe_readonly_mount()

    assert check.status == "BLOCKED"


def test_network_probe_requires_distinct_namespace_without_netlink_probe(monkeypatch):
    backend = _backend(monkeypatch)
    observed = {}

    def fake_probe(options, code, **kwargs):
        observed["options"] = options
        observed["code"] = code
        return True, "host_netns=10 sandbox_netns=20"

    backend._run_bwrap_capability_probe = fake_probe

    check = backend._probe_network_namespace()

    assert check.status == "PASS"
    assert "--unshare-net" in observed["options"]
    assert "socket.if_nameindex" not in observed["code"]
    assert "socket" not in observed["code"]
    assert "st_ino" in observed["code"]
    assert "actual != expected" in observed["code"]


def test_network_probe_blocks_if_bubblewrap_does_not_create_namespace(monkeypatch):
    backend = _backend(monkeypatch)
    backend._run_bwrap_capability_probe = lambda options, code, **kwargs: (
        False,
        "host_netns=10 sandbox_netns=10",
    )

    check = backend._probe_network_namespace()

    assert check.status == "BLOCKED"


def test_pid_probe_requires_new_pid_namespace_and_private_proc(monkeypatch):
    backend = _backend(monkeypatch)
    observed = {}

    def fake_probe(options, code, **kwargs):
        observed["options"] = options
        observed["code"] = code
        return True, "host_pidns=10 sandbox_pidns=20 pid=2 proc_self=2 host_pid_visible=False"

    backend._run_bwrap_capability_probe = fake_probe

    check = backend._probe_pid_private_proc()

    assert check.status == "PASS"
    assert "--unshare-pid" in observed["options"]
    assert "os.readlink('/proc/self')" in observed["code"]
    assert "host_pid_visible" in observed["code"]


def test_pid_probe_blocks_shared_or_incorrect_proc_view(monkeypatch):
    backend = _backend(monkeypatch)
    backend._run_bwrap_capability_probe = lambda options, code, **kwargs: (
        False,
        "host_pidns=10 sandbox_pidns=10 pid=2500 proc_self=2500 host_pid_visible=True",
    )

    check = backend._probe_pid_private_proc()

    assert check.status == "BLOCKED"



def test_tcb_preflight_reads_the_separate_authenticated_policy_binding():
    fingerprint = "a" * 64

    class FakeTcbClient:
        expected_public_key_fingerprint = fingerprint

        def __init__(self):
            self.calls = []

        def ping(self):
            self.calls.append("ping")
            return {
                "ok": True,
                "tcb_authority_present": True,
                "startup_recovery_complete": True,
                "public_key_fingerprint": fingerprint,
            }

        def policy_binding(self):
            self.calls.append("policy_binding")
            return {
                "tcb_execution": {
                    "backend_uid": 62001,
                    "backend_gid": 62001,
                    "worker_uid": 65534,
                    "worker_gid": 65534,
                }
            }

    client = FakeTcbClient()
    assert _authenticated_tcb_binding_matches(
        client, backend_uid=62001, backend_gid=62001,
    )
    assert client.calls == ["ping", "policy_binding"]


def test_tcb_preflight_blocks_identity_mismatch_and_invalid_health():
    fingerprint = "b" * 64

    class FakeTcbClient:
        expected_public_key_fingerprint = fingerprint

        def __init__(self, health, execution):
            self.health = health
            self.execution = execution

        def ping(self):
            return self.health

        def policy_binding(self):
            return {"tcb_execution": self.execution}

    healthy = {
        "tcb_authority_present": True,
        "startup_recovery_complete": True,
        "public_key_fingerprint": fingerprint,
    }
    assert not _authenticated_tcb_binding_matches(
        FakeTcbClient(healthy, {
            "backend_uid": 62001, "backend_gid": 62001,
            "worker_uid": 65534, "worker_gid": 65533,
        }),
        backend_uid=62001, backend_gid=62001,
    )
    assert not _authenticated_tcb_binding_matches(
        FakeTcbClient(
            {**healthy, "public_key_fingerprint": "c" * 64},
            {
                "backend_uid": 62001, "backend_gid": 62001,
                "worker_uid": 65534, "worker_gid": 65534,
            },
        ),
        backend_uid=62001, backend_gid=62001,
    )
    assert not _authenticated_tcb_binding_matches(
        FakeTcbClient(
            {**healthy, "tcb_authority_present": False},
            {
                "backend_uid": 62001, "backend_gid": 62001,
                "worker_uid": 65534, "worker_gid": 65534,
            },
        ),
        backend_uid=62001, backend_gid=62001,
    )
