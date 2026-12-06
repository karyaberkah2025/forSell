"""Strict handling for file descriptors received through SCM_RIGHTS.

Every received descriptor is made non-inheritable immediately. Any malformed
control message or later validation failure must close every descriptor already
installed in this process.
"""
from __future__ import annotations

import array
import os
import socket
from collections.abc import Iterable


def cmsg_cloexec_flag() -> int:
    """Return MSG_CMSG_CLOEXEC where supported; callers still verify CLOEXEC."""
    return int(getattr(socket, "MSG_CMSG_CLOEXEC", 0))


def close_fds(fds: Iterable[int]) -> None:
    """Best-effort close every exact non-negative descriptor in an iterable."""
    for fd in fds:
        if type(fd) is int and fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def extract_scm_rights_fds(ancillary: Iterable[tuple[int, int, bytes]]) -> list[int]:
    """Extract all SCM_RIGHTS descriptors and force FD_CLOEXEC before return.

    The returned list transfers ownership to the caller. If parsing or CLOEXEC
    verification fails, every descriptor decoded so far is closed before the
    exception escapes. Unknown ancillary message types are ignored.
    """
    received: list[int] = []
    try:
        for level, kind, data in ancillary:
            if level != socket.SOL_SOCKET or kind != socket.SCM_RIGHTS:
                continue
            raw = bytes(data)
            item_size = array.array("i").itemsize
            if not raw:
                raise ValueError("SCM_RIGHTS control data has an empty descriptor payload")
            complete_size = len(raw) - (len(raw) % item_size)
            if complete_size:
                descriptors = array.array("i")
                descriptors.frombytes(raw[:complete_size])
                values = descriptors.tolist()
                if any(type(fd) is not int or fd < 0 for fd in values):
                    raise ValueError("SCM_RIGHTS control data contains an invalid descriptor")
                # Record complete descriptors before validating trailing bytes
                # so the exception path closes FDs already installed by recvmsg.
                received.extend(values)
            if complete_size != len(raw):
                raise ValueError("SCM_RIGHTS control data has a truncated descriptor payload")

        for fd in received:
            os.set_inheritable(fd, False)
            if os.get_inheritable(fd):
                raise OSError("received descriptor remained inheritable after CLOEXEC hardening")
        return received
    except BaseException:
        close_fds(received)
        raise
