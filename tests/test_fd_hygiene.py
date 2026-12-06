from __future__ import annotations

import array
import errno
import os
import socket

import pytest

from sandbox.fd_hygiene import close_fds, extract_scm_rights_fds


def _rights(*fds: int):
    values = array.array("i", fds)
    return [(socket.SOL_SOCKET, socket.SCM_RIGHTS, values.tobytes())]


def test_extract_scm_rights_forces_cloexec_and_returns_every_descriptor():
    read_fd, write_fd = os.pipe()
    received_a = os.dup(read_fd)
    received_b = os.dup(write_fd)
    try:
        os.set_inheritable(received_a, True)
        os.set_inheritable(received_b, True)
        extracted = extract_scm_rights_fds(_rights(received_a, received_b))
        assert extracted == [received_a, received_b]
        assert all(os.get_inheritable(fd) is False for fd in extracted)
    finally:
        close_fds((read_fd, write_fd, received_a, received_b))


def test_extract_scm_rights_closes_all_fds_when_a_later_cmsg_is_malformed():
    read_fd, write_fd = os.pipe()
    received = os.dup(read_fd)
    os.set_inheritable(received, True)
    malformed = [
        (socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [received]).tobytes() + b"x")
    ]
    try:
        with pytest.raises(ValueError, match="truncated descriptor payload"):
            extract_scm_rights_fds(malformed)
        with pytest.raises(OSError) as error:
            os.fstat(received)
        assert error.value.errno == errno.EBADF
    finally:
        close_fds((read_fd, write_fd, received))


def test_extract_scm_rights_closes_descriptors_from_prior_messages_on_error():
    read_fd, write_fd = os.pipe()
    received = os.dup(read_fd)
    os.set_inheritable(received, True)
    ancillary = _rights(received) + [(socket.SOL_SOCKET, socket.SCM_RIGHTS, b"")]
    try:
        with pytest.raises(ValueError, match="empty descriptor payload"):
            extract_scm_rights_fds(ancillary)
        with pytest.raises(OSError) as error:
            os.fstat(received)
        assert error.value.errno == errno.EBADF
    finally:
        close_fds((read_fd, write_fd, received))
