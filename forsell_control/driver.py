"""forSell-specific BedRock driver adapter.

The launcher needs write permission on each run's socket directory. The
directory is group-owned by "bedrock", so invoke the fixed root-owned launcher
as root with primary group bedrock. This avoids granting CAP_DAC_OVERRIDE.
"""
from __future__ import annotations

import subprocess

from bedrock.drivers import SystemdQemuVM as _SystemdQemuVM


class SystemdQemuVM(_SystemdQemuVM):
    def _run(self, *args):
        return subprocess.run(
            ["sudo", "-n", "-u", "root", "-g", "bedrock", self.launcher, *args],
            capture_output=True,
            text=True,
            timeout=60,
        )
