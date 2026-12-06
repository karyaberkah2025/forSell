"""Pinned cgroup-v2 subtree finalization evidence.

The proof is deliberately based on a directory entry that was verified before
stop and then checked through the same pinned parent dirfd after stop. It does
not infer deletion from a pathname lookup in a freshly resolved hierarchy.
A missing name in the pinned parent is indeterminate: the directory may have
been removed or moved to another parent while its pinned FD remains valid.
"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path


def _directory_flags() -> int:
    return (
        getattr(os, "O_PATH", os.O_RDONLY)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )


@dataclass(frozen=True)
class CgroupRemovalObservation:
    parent_identity_matches: bool
    root_identity_matches: bool
    original_entry_was_verified: bool
    entry_removed: bool
    replacement_detected: bool
    entry_missing_from_parent: bool = False

    @property
    def proves_kernel_subtree_removal(self) -> bool:
        return (
            self.parent_identity_matches
            and self.root_identity_matches
            and self.original_entry_was_verified
            and self.entry_removed
            and not self.replacement_detected
            and not self.entry_missing_from_parent
        )


class PinnedCgroupEntry:
    """Pin both the cgroup directory and its parent/name relationship.

    Open this before starting the run. Keep it alive until finalization. A
    missing name in the pinned parent is not proof of subtree removal: the
    original directory may have been moved to another parent. The caller must
    obtain independent evidence before claiming removal.
    """

    def __init__(
        self,
        parent_fd: int,
        root_fd: int,
        name: str,
        parent_dev: int,
        parent_ino: int,
        root_dev: int,
        root_ino: int,
    ) -> None:
        self.parent_fd = parent_fd
        self.root_fd = root_fd
        self.name = name
        self.parent_dev = parent_dev
        self.parent_ino = parent_ino
        self.root_dev = root_dev
        self.root_ino = root_ino
        self._closed = False

    @classmethod
    def open(cls, parent_path: str | Path, name: str) -> "PinnedCgroupEntry":
        if (
            type(name) is not str
            or not name
            or name in (".", "..")
            or "/" in name
            or "\\" in name
        ):
            raise ValueError("cgroup entry name must be one path component")
        parent_fd = os.open(parent_path, _directory_flags())
        root_fd = -1
        try:
            parent_stat = os.fstat(parent_fd)
            if not stat.S_ISDIR(parent_stat.st_mode):
                raise ValueError("cgroup parent is not a directory")
            root_fd = os.open(name, _directory_flags(), dir_fd=parent_fd)
            root_stat = os.fstat(root_fd)
            entry_stat = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            if not stat.S_ISDIR(root_stat.st_mode) or not stat.S_ISDIR(entry_stat.st_mode):
                raise ValueError("cgroup entry is not a directory")
            if (root_stat.st_dev, root_stat.st_ino) != (entry_stat.st_dev, entry_stat.st_ino):
                raise ValueError("cgroup entry changed while being pinned")
            return cls(
                parent_fd,
                root_fd,
                name,
                parent_stat.st_dev,
                parent_stat.st_ino,
                root_stat.st_dev,
                root_stat.st_ino,
            )
        except Exception:
            if root_fd >= 0:
                os.close(root_fd)
            os.close(parent_fd)
            raise

    def observe_removal(self) -> CgroupRemovalObservation:
        if self._closed:
            raise RuntimeError("cgroup entry pin is closed")
        parent_stat = os.fstat(self.parent_fd)
        root_stat = os.fstat(self.root_fd)
        parent_matches = (
            stat.S_ISDIR(parent_stat.st_mode)
            and (parent_stat.st_dev, parent_stat.st_ino)
            == (self.parent_dev, self.parent_ino)
        )
        root_matches = (
            stat.S_ISDIR(root_stat.st_mode)
            and (root_stat.st_dev, root_stat.st_ino)
            == (self.root_dev, self.root_ino)
        )
        try:
            current = os.stat(self.name, dir_fd=self.parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            # The pinned FD remains valid after both rename and unlink. A miss
            # from this parent therefore cannot distinguish migration from
            # deletion and must never be promoted to positive removal proof.
            return CgroupRemovalObservation(
                parent_identity_matches=parent_matches,
                root_identity_matches=root_matches,
                original_entry_was_verified=True,
                entry_removed=False,
                replacement_detected=False,
                entry_missing_from_parent=True,
            )
        except OSError:
            return CgroupRemovalObservation(
                parent_identity_matches=parent_matches,
                root_identity_matches=root_matches,
                original_entry_was_verified=True,
                entry_removed=False,
                replacement_detected=False,
            )
        replacement = (current.st_dev, current.st_ino) != (self.root_dev, self.root_ino)
        return CgroupRemovalObservation(
            parent_identity_matches=parent_matches,
            root_identity_matches=root_matches,
            original_entry_was_verified=True,
            entry_removed=False,
            replacement_detected=replacement,
        )

    def close(self) -> None:
        if not self._closed:
            os.close(self.root_fd)
            os.close(self.parent_fd)
            self._closed = True

    def __enter__(self) -> "PinnedCgroupEntry":
        if self._closed:
            raise RuntimeError("cgroup entry pin is closed")
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


def kill_cgroup_subtree(root_fd: int) -> None:
    """Issue cgroup-v2's race-aware recursive SIGKILL through the pinned dirfd."""
    flags = os.O_WRONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open("cgroup.kill", flags, dir_fd=root_fd)
    try:
        written = os.write(fd, b"1")
        if written != 1:
            raise OSError("short write to cgroup.kill")
    finally:
        os.close(fd)
