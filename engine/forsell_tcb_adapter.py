"""forSell compatibility adapter for the byte-pinned aSelf TCB client.

The aSelf health ping intentionally returns health and key-fingerprint data
only. The pinned SandboxExecutionBackend currently expects its TCB client's
ping result to also carry a policy binding and the authenticated TCB UID.
This adapter composes two separately authenticated socket operations while
leaving the donor client and daemon unchanged.
"""
from __future__ import annotations

import os
from typing import Any

from sandbox.systemd_tcb_client import SystemdTcbClient


_ENVIRONMENT_TRUST_ANCHORS = (
    "FRONTIER_TCB_SOCKET",
    "FRONTIER_TCB_UID",
    "FRONTIER_TCB_PUBLIC_KEY_FINGERPRINT",
)


class ForSellSystemdTcbClient(SystemdTcbClient):
    """Expose the legacy backend view using separately authenticated TCB calls."""

    def ping(self):
        health = dict(super().ping())
        # policy_binding() opens a new AF_UNIX connection; SystemdTcbClient
        # rechecks SO_PEERCRED against the out-of-band pinned TCB UID.
        policy = dict(self.policy_binding())
        health["tcb_uid"] = self.expected_tcb_uid
        health["policy_binding"] = policy
        return health


def create_forsell_tcb_client() -> ForSellSystemdTcbClient:
    """Build the adapter only from the root-owned backend trust-anchor file."""
    if any(os.environ.get(name) is not None for name in _ENVIRONMENT_TRUST_ANCHORS):
        raise RuntimeError("environment-based TCB trust-anchor override is forbidden")
    from sandbox.execution_backend import _read_backend_tcb_config

    config: dict[str, Any] = _read_backend_tcb_config()
    return ForSellSystemdTcbClient(
        config["socket_path"],
        expected_tcb_uid=config["tcb_uid"],
        expected_public_key_fingerprint=config["public_key_fingerprint"],
    )
