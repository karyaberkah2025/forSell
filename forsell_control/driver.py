"""forSell-specific BedRock driver adapter.

The Monitor service has a bounded supplementary group vector for the 128
per-run VM groups. sudo normally replaces that vector with root's groups;
-P preserves the caller's groups for the fixed, root-owned launcher so it
can remove the per-run socket without CAP_DAC_OVERRIDE.
"""
from __future__ import annotations

import subprocess

from bedrock.drivers import SystemdQemuVM as _SystemdQemuVM


class SystemdQemuVM(_SystemdQemuVM):
    def _run(self, *args):
        return subprocess.run(
            ["sudo", "-n", "-P", self.launcher, *args],
            capture_output=True,
            text=True,
            timeout=60,
        )
