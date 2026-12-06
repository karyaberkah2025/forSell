from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from ci.build_clone3_launcher import build_launcher


@pytest.mark.skipif(not Path("/usr/bin/cc").is_file(), reason="system C compiler is unavailable")
def test_native_clone3_launcher_builds_hardened_elf_and_rejects_bad_fd_contracts(tmp_path):
    source = Path("sandbox/frontier_clone3_launcher.c").resolve()
    output = tmp_path / "frontier-clone3-launcher"

    report = build_launcher(source=source, output=output)

    assert report["status"] == "PASS"
    assert report["source_sha256"]
    assert report["binary_sha256"]
    assert report["binary_size"] >= 4096
    assert report["binary_mode"] == "0o555"
    assert output.is_file()
    assert os.access(output, os.X_OK)

    missing_error_fd = subprocess.run(
        [
            str(output),
            "--cgroup-fd", "4",
            "--exec-fd", "5",
            "--notify-fd", "6",
            "--uid", "1000",
            "--gid", "1000",
            "--",
            "/usr/bin/true",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    assert missing_error_fd.returncode == 64

    reserved_fd = subprocess.run(
        [
            str(output),
            "--cgroup-fd", "3",
            "--exec-fd", "4",
            "--notify-fd", "5",
            "--error-fd", "6",
            "--uid", "1000",
            "--gid", "1000",
            "--",
            "/usr/bin/true",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    assert reserved_fd.returncode == 64

    aliased_fd = subprocess.run(
        [
            str(output),
            "--cgroup-fd", "4",
            "--exec-fd", "4",
            "--notify-fd", "5",
            "--error-fd", "6",
            "--uid", "1000",
            "--gid", "1000",
            "--",
            "/usr/bin/true",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    assert aliased_fd.returncode == 64
