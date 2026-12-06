"""Fixed process-tree canary for the cgroup primitive test outside Bubblewrap.

This script deliberately does not assert mount-namespace isolation. It runs in
the delegated host service context and only proves that cgroup.kill terminates
a supervisor-owned process tree. Bubblewrap mount isolation is tested by the
separate lifecycle_harness.py through the production Bubblewrap command.
"""
from __future__ import annotations

import subprocess
import sys
import time


_DESCENDANT_CODE = "import time; time.sleep(600)"


def main() -> int:
    if len(sys.argv) != 1:
        print("unexpected lifecycle primitive harness arguments", file=sys.stderr, flush=True)
        return 125

    try:
        descendant = subprocess.Popen(
            [sys.executable, "-I", "-S", "-c", _DESCENDANT_CODE],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        )
    except Exception as exc:
        print(
            f"HARNESS_ERROR: descendant spawn failed: {type(exc).__name__}: {exc}",
            file=sys.stderr,
            flush=True,
        )
        return 125

    print(
        f"HARNESS_READY: descendant_pid={descendant.pid} "
        f"uid={__import__('os').getuid()} gid={__import__('os').getgid()}",
        flush=True,
    )
    while True:
        time.sleep(60)


if __name__ == "__main__":
    raise SystemExit(main())
