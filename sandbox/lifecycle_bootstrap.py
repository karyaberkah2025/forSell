"""Trusted second-stage bootstrap for the fixed lifecycle canary only.

The command is fixed in source. This module must never be used as an entrypoint
for user-supplied worker code because its seccomp profile permits process
creation and exec for the lifecycle test.
"""
from __future__ import annotations

import ctypes
import errno
import os
import sys
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parent
_STACKED_MARKER = "--frontier-lifecycle-stacked"
_EXPECTED_WORKER_LABEL = "frontier-ci-bwrap//&frontier-ci-bwrap-worker (enforce)"


def _ensure_worker_profile_stacked() -> None:
    if len(sys.argv) == 2 and sys.argv[1] == _STACKED_MARKER:
        label = Path("/proc/self/attr/current").read_text(encoding="ascii").strip()
        if label != _EXPECTED_WORKER_LABEL:
            raise RuntimeError(
                "lifecycle bootstrap did not enter the exact stacked AppArmor enforce profile: "
                + repr(label)
            )
        return
    if len(sys.argv) != 1:
        raise SystemExit("lifecycle bootstrap received unexpected arguments")
    try:
        library = ctypes.CDLL("libapparmor.so.1", use_errno=True)
        stack_onexec = library.aa_stack_onexec
        stack_onexec.argtypes = [ctypes.c_char_p]
        stack_onexec.restype = ctypes.c_int
    except (OSError, AttributeError) as exc:
        print(
            "FRONTIER_STACK_ONEXEC_ERROR=" + type(exc).__name__,
            file=sys.stderr,
            flush=True,
        )
        raise SystemExit(112) from exc
    ctypes.set_errno(0)
    if stack_onexec(b"frontier-ci-bwrap-worker") < 0:
        error_number = ctypes.get_errno() or errno.EIO
        print(
            f"FRONTIER_STACK_ONEXEC_ERRNO={error_number}",
            file=sys.stderr,
            flush=True,
        )
        raise SystemExit(111)
    os.execv(
        sys.executable,
        [
            sys.executable, "-I", "-S", "-B",
            str(Path(__file__).resolve()), _STACKED_MARKER,
        ],
    )
    raise SystemExit(113)


def main() -> int:
    _ensure_worker_profile_stacked()
    sys.path.insert(0, str(WORKSPACE))
    from seccomp_policy import install_lifecycle_canary_lockdown

    install_lifecycle_canary_lockdown()
    harness = WORKSPACE / "lifecycle_harness.py"
    if not harness.is_file():
        raise RuntimeError(f"fixed lifecycle harness is missing: {harness}")
    # exec, rather than subprocess.run, keeps the bootstrap PID as the harness
    # PID and avoids introducing an unnecessary command-selection interface.
    os.execv(sys.executable, [sys.executable, "-I", "-S", str(harness)])
    return 125


if __name__ == "__main__":
    raise SystemExit(main())
