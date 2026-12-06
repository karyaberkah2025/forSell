"""Linux process hardening primitives for secret-bearing supervisors."""
from __future__ import annotations

import ctypes
import errno


PR_SET_DUMPABLE = 4
PR_GET_DUMPABLE = 3


class ProcessHardeningError(RuntimeError):
    """A required kernel process-hardening setting could not be verified."""


def get_dumpable() -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    prctl.argtypes = [
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    prctl.restype = ctypes.c_int
    ctypes.set_errno(0)
    result = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0)
    if result < 0:
        error_number = ctypes.get_errno() or errno.EIO
        raise ProcessHardeningError(f"PR_GET_DUMPABLE failed: errno={error_number}")
    return int(result)


def set_dumpable(value: int) -> int:
    if type(value) is not int or value not in (0, 1):
        raise ValueError("dumpable must be exactly 0 or 1")
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    prctl.argtypes = [
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    prctl.restype = ctypes.c_int
    ctypes.set_errno(0)
    result = prctl(PR_SET_DUMPABLE, value, 0, 0, 0)
    if result < 0:
        error_number = ctypes.get_errno() or errno.EIO
        raise ProcessHardeningError(f"PR_SET_DUMPABLE({value}) failed: errno={error_number}")
    actual = get_dumpable()
    if actual != value:
        raise ProcessHardeningError(
            f"dumpability read-back mismatch: expected={value} actual={actual}"
        )
    return actual
