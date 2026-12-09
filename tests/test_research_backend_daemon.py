from __future__ import annotations

import os
import socket
import stat
import tempfile
import unittest
from pathlib import Path

from engine.artifact_store import canonicalize_to_bytes
from forsell_control.research_backend_daemon import (
    ResearchBackendError,
    _bind_backend_control_socket,
    _read_request_line,
    _validate_request,
)


class ResearchBackendProtocolTests(unittest.TestCase):
    def _request(self, **updates):
        value = {
            "schema": "FORESELL-RESEARCH-BACKEND-REQUEST-1",
            "job_id": "job-0123456789abcdef0123456789abcdef",
            "input": {"question": "test a bounded research question"},
            "acquire_literature": True,
        }
        value.update(updates)
        return canonicalize_to_bytes(value)

    def test_backend_runtime_and_output_budgets_fit_inside_api_limits(self):
        from forsell_control.research_backend_daemon import (
            _MAX_RESPONSE_BYTES, _MAX_RUNTIME_SECONDS,
        )
        self.assertEqual(_MAX_RUNTIME_SECONDS, 840)
        self.assertEqual(_MAX_RESPONSE_BYTES, 4 * 1024 * 1024)

    def test_accepts_exact_request_and_canonicalizes_input(self):
        job_id, input_bytes, acquire_literature = _validate_request(self._request())
        self.assertEqual(job_id, "job-0123456789abcdef0123456789abcdef")
        self.assertEqual(input_bytes, canonicalize_to_bytes({
            "question": "test a bounded research question",
        }))
        self.assertIs(acquire_literature, True)

    def test_rejects_unknown_request_fields(self):
        with self.assertRaisesRegex(ResearchBackendError, "fields are invalid"):
            _validate_request(self._request(untrusted_command="sh"))

    def test_rejects_invalid_job_id(self):
        with self.assertRaisesRegex(ResearchBackendError, "job_id is invalid"):
            _validate_request(self._request(job_id="../etc/passwd"))

    def test_rejects_non_object_input(self):
        with self.assertRaisesRegex(ResearchBackendError, "input or literature flag"):
            _validate_request(self._request(input=["not", "an", "object"]))

    def test_rejects_non_boolean_literature_flag(self):
        with self.assertRaisesRegex(ResearchBackendError, "input or literature flag"):
            _validate_request(self._request(acquire_literature=1))

    def test_backend_control_socket_inherits_bedrock_api_group_without_chown(self):
        with tempfile.TemporaryDirectory() as temporary:
            runtime = Path(temporary)
            os.chmod(runtime, 0o2710)
            socket_path = runtime / "control.sock"
            server = _bind_backend_control_socket(
                socket_path,
                backend_uid=os.getuid(),
                api_gid=os.getgid(),
            )
            try:
                parent = runtime.lstat()
                endpoint = socket_path.lstat()
                self.assertEqual(stat.S_IMODE(parent.st_mode), 0o2710)
                self.assertEqual(parent.st_uid, os.getuid())
                self.assertEqual(parent.st_gid, os.getgid())
                self.assertTrue(stat.S_ISSOCK(endpoint.st_mode))
                self.assertEqual(endpoint.st_uid, os.getuid())
                self.assertEqual(endpoint.st_gid, os.getgid())
                self.assertEqual(stat.S_IMODE(endpoint.st_mode), 0o660)
            finally:
                server.server_close()
                socket_path.unlink(missing_ok=True)

    def test_backend_control_socket_rejects_runtime_directory_without_setgid(self):
        with tempfile.TemporaryDirectory() as temporary:
            runtime = Path(temporary)
            os.chmod(runtime, 0o711)
            with self.assertRaisesRegex(RuntimeError, "setgid and mode 02710"):
                _bind_backend_control_socket(
                    runtime / "control.sock",
                    backend_uid=os.getuid(),
                    api_gid=os.getgid(),
                )

    def test_reads_one_bounded_newline_delimited_request(self):
        left, right = socket.socketpair()
        try:
            right.sendall(self._request() + b"\n")
            self.assertEqual(_read_request_line(left), self._request())
        finally:
            left.close()
            right.close()

    def test_rejects_multiple_protocol_lines(self):
        left, right = socket.socketpair()
        try:
            right.sendall(self._request() + b"\n{}\n")
            with self.assertRaisesRegex(ResearchBackendError, "one request line"):
                _read_request_line(left)
        finally:
            left.close()
            right.close()


if __name__ == "__main__":
    unittest.main()
