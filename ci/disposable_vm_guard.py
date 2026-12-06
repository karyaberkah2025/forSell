"""Fail-closed guard for destructive FRONTIER systemd VM probes."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path


def require_disposable_systemd_vm(*, confirmed: bool) -> None:
    """Require explicit operator confirmation and the exact isolated lab class."""
    if not confirmed or os.environ.get("FRONTIER_DISPOSABLE_SYSTEMD_VM") != "YES":
        raise RuntimeError(
            "probe requires --confirm-disposable-vm and "
            "FRONTIER_DISPOSABLE_SYSTEMD_VM=YES"
        )
    if os.environ.get("GITHUB_ACTIONS", "").lower() == "true":
        raise RuntimeError("manual destructive probe is forbidden inside GitHub Actions")
    try:
        release = dict(
            line.split("=", 1)
            for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines()
            if "=" in line
        )
        systemd_output = subprocess.run(
            ["/usr/bin/systemctl", "--version"],
            text=True, capture_output=True, check=True, timeout=5,
        ).stdout.splitlines()[0]
        virt_result = subprocess.run(
            ["/usr/bin/systemd-detect-virt", "--vm"],
            text=True, capture_output=True, check=True, timeout=5,
        )
        pid1_comm = Path("/proc/1/comm").read_text(encoding="ascii").strip()
        mountinfo = Path("/proc/self/mountinfo").read_text(encoding="ascii")
    except (OSError, IndexError, subprocess.SubprocessError) as exc:
        raise RuntimeError(
            f"disposable VM prerequisites unavailable: {type(exc).__name__}"
        ) from exc

    version = re.search(r"^systemd\s+(\d+)", systemd_output)
    if release.get("ID", "").strip('"') != "ubuntu" or release.get("VERSION_ID", "").strip('"') != "24.04":
        raise RuntimeError("probe is restricted to Ubuntu 24.04 disposable VMs")
    if version is None or int(version.group(1)) != 255:
        raise RuntimeError("probe requires systemd 255")
    if pid1_comm != "systemd" or not virt_result.stdout.strip() or virt_result.stdout.strip() == "none":
        raise RuntimeError("probe requires systemd as PID 1 inside a detected virtual machine")
    if not Path("/run/dbus/system_bus_socket").exists():
        raise RuntimeError("system D-Bus socket is unavailable")

    has_cgroup2 = False
    for line in mountinfo.splitlines():
        if " - " not in line:
            continue
        before, after = line.split(" - ", 1)
        fields_before = before.split()
        fields_after = after.split()
        if len(fields_before) > 4 and len(fields_after) > 0:
            if fields_before[4] == "/sys/fs/cgroup" and fields_after[0] == "cgroup2":
                has_cgroup2 = True
                break
    if not has_cgroup2:
        raise RuntimeError("unified cgroup v2 is not mounted at /sys/fs/cgroup")
