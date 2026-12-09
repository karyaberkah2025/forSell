from __future__ import annotations

import unittest
from pathlib import Path

from integrations.forsell.deploy.provision_tcb_backend_config import derive_backend_config


class ForsellTcbDeploymentTests(unittest.TestCase):
    def setUp(self):
        self.tcb_config = {
            "tcb_uid": 990,
            "tcb_gid": 990,
            "backend_uid": 1001,
            "backend_gid": 1001,
            "worker_uid": 65534,
            "worker_gid": 65534,
            "allowed_client_uids": [1001],
            "socket_path": "/run/frontier-tcb/control.sock",
            "expected_public_key_fingerprint": "a" * 64,
        }

    def derive(self, config=None, *, backend_uid=1001, backend_gid=1001, tcb_uid=990, tcb_gid=990):
        return derive_backend_config(
            self.tcb_config if config is None else config,
            backend_uid=backend_uid,
            backend_gid=backend_gid,
            tcb_uid=tcb_uid,
            tcb_gid=tcb_gid,
        )

    def test_research_service_locks_tcb_mode_and_fixed_paths_after_environment_file(self):
        unit = Path(
            "integrations/forsell/deploy/forsell-research-backend.service"
        ).read_text(encoding="utf-8")
        lines = unit.splitlines()
        env_file_index = lines.index("EnvironmentFile=/etc/forsell/research.env")
        bwrap_env_index = lines.index("EnvironmentFile=/etc/frontier-tcb/bubblewrap.env")
        self.assertGreater(bwrap_env_index, env_file_index)
        self.assertIn("ExecStartPre=/usr/bin/test -r /etc/frontier-tcb/bubblewrap.env", lines)
        required = (
            "Environment=PYTHONPATH=/opt/forsell/current",
            "Environment=FORSELL_RUNTIME_ROOT=/opt/forsell/current",
            "Environment=FORSELL_RESEARCH_WORKSPACE=/var/lib/forsell-research",
            "Environment=FORESELL_REQUIRE_TCB_MATH=1",
            "Environment=FORSELL_RESEARCH_BACKEND_SOCKET=/run/forsell-research/control.sock",
        )
        for setting in required:
            self.assertEqual(lines.count(setting), 1, setting)
            self.assertGreater(lines.index(setting), env_file_index, setting)

    def test_installer_captures_authenticated_bubblewrap_identity_before_starting_backend(self):
        installer = Path(
            "integrations/forsell/deploy/install.sh"
        ).read_text(encoding="utf-8")
        capture = installer.index("ci/capture_bubblewrap_identity.py")
        backend_start = installer.index("systemctl enable --now forsell-research-backend.service")
        self.assertLess(capture, backend_start)
        self.assertIn("apt-get update -qq", installer[capture - 700:capture + 1200])
        self.assertIn("mv -Tf", installer[capture:capture + 1200])
        self.assertIn("bubblewrap.env", installer[capture:capture + 1200])

    def test_derives_only_public_root_owned_backend_trust_anchors(self):
        result = self.derive()
        self.assertEqual(
            result,
            {
                "schema": "frontier-backend-tcb-config-v1",
                "socket_path": "/run/frontier-tcb/control.sock",
                "tcb_uid": 990,
                "public_key_fingerprint": "a" * 64,
            },
        )
        self.assertNotIn("private_key_path", result)
        self.assertNotIn("worker_uid", result)

    def test_rejects_backend_uid_mismatch_with_frontier_backend(self):
        with self.assertRaisesRegex(ValueError, "backend_uid"):
            self.derive(backend_uid=1002)

    def test_rejects_backend_gid_mismatch_with_frontier_backend(self):
        with self.assertRaisesRegex(ValueError, "backend_gid"):
            self.derive(backend_gid=1002)

    def test_rejects_tcb_peer_allowlist_that_omits_frontier_backend(self):
        config = dict(self.tcb_config, allowed_client_uids=[1002])
        with self.assertRaisesRegex(ValueError, "allowed_client_uids"):
            self.derive(config)

    def test_rejects_worker_identity_equal_to_backend(self):
        config = dict(self.tcb_config, worker_uid=1001)
        with self.assertRaisesRegex(ValueError, "distinct"):
            self.derive(config)

    def test_rejects_untrusted_socket_path(self):
        config = dict(self.tcb_config, socket_path="/tmp/control.sock")
        with self.assertRaisesRegex(ValueError, "socket_path"):
            self.derive(config)

    def test_rejects_malformed_public_key_fingerprint(self):
        config = dict(self.tcb_config, expected_public_key_fingerprint="not-a-digest")
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            self.derive(config)


if __name__ == "__main__":
    unittest.main()
