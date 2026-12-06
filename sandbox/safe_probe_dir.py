"""Fail-closed scratch directory ownership and cleanup.

Only explicitly registered direct-child files/directories are removed. Unknown
entries, swapped inodes, symlinks and non-empty owned subdirectories are left
untouched and reported as incomplete cleanup.
"""
from __future__ import annotations

import os
import secrets
import stat
from pathlib import Path


class PreexistingPathAbort(RuntimeError):
    pass


def _component(name: str) -> str:
    if (
        type(name) is not str
        or not name
        or name in (".", "..")
        or "/" in name
        or "\\" in name
        or os.path.basename(name) != name
    ):
        raise ValueError("scratch entry must be one direct-child path component")
    return name


class SafeProbeDir:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.name = _component(self.path.name)
        self.parent_fd = -1
        self.dir_fd = -1
        self.parent_identity: tuple[int, int] | None = None
        self.identity: tuple[int, int] | None = None
        self.files: dict[str, tuple[int, int, int, int]] = {}
        self.directories: dict[str, tuple[int, int, int, int]] = {}
        self.created = False
        self.errors: list[str] = []
        self.cleanup_complete: bool | None = None

    def __enter__(self):
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        self.parent_fd = os.open(self.path.parent, flags)
        parent_st = os.fstat(self.parent_fd)
        self.parent_identity = (parent_st.st_dev, parent_st.st_ino)
        try:
            os.mkdir(self.name, 0o700, dir_fd=self.parent_fd)
        except FileExistsError as exc:
            os.close(self.parent_fd)
            self.parent_fd = -1
            raise PreexistingPathAbort(str(self.path)) from exc
        self.created = True
        self.dir_fd = os.open(self.name, flags, dir_fd=self.parent_fd)
        st = os.fstat(self.dir_fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
            self.errors.append("scratch_directory_metadata_invalid")
            raise RuntimeError("new scratch directory metadata is invalid")
        self.identity = (st.st_dev, st.st_ino)
        self.add_file(".nonce", secrets.token_hex(16).encode("ascii"))
        return self

    def add_file(self, name: str, data: bytes = b"") -> None:
        name = _component(name)
        if name in self.files or name in self.directories:
            raise FileExistsError(name)
        fd = os.open(
            name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
            0o600,
            dir_fd=self.dir_fd,
        )
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
                raise RuntimeError("scratch file metadata is invalid")
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short scratch file write")
                view = view[written:]
            os.fsync(fd)
            self.files[name] = (st.st_dev, st.st_ino, st.st_uid, st.st_gid)
        finally:
            os.close(fd)

    def register_file(
        self, name: str, *, owner_uid: int, owner_gid: int
    ) -> None:
        """Register an already-created direct-child regular file by inode."""
        name = _component(name)
        if name in self.files or name in self.directories:
            raise FileExistsError(name)
        if type(owner_uid) is not int or owner_uid < 0 or type(owner_gid) is not int or owner_gid < 0:
            raise ValueError("registered file owner IDs must be non-negative exact integers")
        st = os.stat(name, dir_fd=self.dir_fd, follow_symlinks=False)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != owner_uid
            or st.st_gid != owner_gid
            or st.st_nlink != 1
        ):
            raise RuntimeError(f"scratch file ownership/type/link-count invalid: {name}")
        self.files[name] = (st.st_dev, st.st_ino, owner_uid, owner_gid)

    def add_directory(
        self, name: str, mode: int = 0o700, *, owner_uid: int | None = None, owner_gid: int | None = None
    ) -> Path:
        name = _component(name)
        if name in self.files or name in self.directories:
            raise FileExistsError(name)
        if mode != 0o700:
            raise ValueError("scratch child directories must use mode 0700")
        os.mkdir(name, mode, dir_fd=self.dir_fd)
        expected_uid = os.geteuid() if owner_uid is None else owner_uid
        expected_gid = os.getegid() if owner_gid is None else owner_gid
        if type(expected_uid) is not int or expected_uid < 0 or type(expected_gid) is not int or expected_gid < 0:
            raise ValueError("scratch directory owner IDs must be non-negative exact integers")
        if (expected_uid, expected_gid) != (os.geteuid(), os.getegid()):
            os.chown(name, expected_uid, expected_gid, dir_fd=self.dir_fd, follow_symlinks=False)
        fd = os.open(
            name,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
            dir_fd=self.dir_fd,
        )
        try:
            st = os.fstat(fd)
            if (
                not stat.S_ISDIR(st.st_mode)
                or st.st_uid != expected_uid
                or st.st_gid != expected_gid
                or stat.S_IMODE(st.st_mode) != mode
            ):
                raise RuntimeError("scratch child directory metadata is invalid")
            self.directories[name] = (st.st_dev, st.st_ino, expected_uid, expected_gid)
        finally:
            os.close(fd)
        return self.path / name

    def cleanup(self) -> bool:
        if not self.created:
            self.cleanup_complete = None
            return False
        for name, expected in self.files.items():
            try:
                st = os.stat(name, dir_fd=self.dir_fd, follow_symlinks=False)
                if (
                    not stat.S_ISREG(st.st_mode)
                    or st.st_uid != expected[2]
                    or st.st_gid != expected[3]
                    or (st.st_dev, st.st_ino) != expected[:2]
                ):
                    self.errors.append(f"file_identity_changed:{name}")
                    continue
                os.unlink(name, dir_fd=self.dir_fd)
            except FileNotFoundError:
                self.errors.append(f"owned_file_missing:{name}")
            except OSError as exc:
                self.errors.append(f"unlink:{name}:{exc.errno}")
        for name, expected in self.directories.items():
            try:
                st = os.stat(name, dir_fd=self.dir_fd, follow_symlinks=False)
                if (
                    not stat.S_ISDIR(st.st_mode)
                    or st.st_uid != expected[2]
                    or st.st_gid != expected[3]
                    or (st.st_dev, st.st_ino) != expected[:2]
                ):
                    self.errors.append(f"directory_identity_changed:{name}")
                    continue
                os.rmdir(name, dir_fd=self.dir_fd)
            except FileNotFoundError:
                self.errors.append(f"owned_directory_missing:{name}")
            except OSError as exc:
                self.errors.append(f"rmdir_child:{name}:{exc.errno}")
        try:
            current = os.stat(self.name, dir_fd=self.parent_fd, follow_symlinks=False)
            if (
                not stat.S_ISDIR(current.st_mode)
                or (current.st_dev, current.st_ino) != self.identity
            ):
                self.errors.append("scratch_path_identity_changed")
            else:
                os.rmdir(self.name, dir_fd=self.parent_fd)
        except FileNotFoundError:
            self.errors.append("scratch_path_missing")
        except OSError as exc:
            self.errors.append(f"rmdir_root:{exc.errno}")
        try:
            os.stat(self.name, dir_fd=self.parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            absent = True
        except OSError as exc:
            absent = False
            self.errors.append(f"verify_root_absence:{exc.errno}")
        else:
            absent = False
        self.cleanup_complete = absent and not self.errors
        self._close_fds()
        return self.cleanup_complete

    def _close_fds(self):
        for attr in ("dir_fd", "parent_fd"):
            fd = getattr(self, attr)
            if fd >= 0:
                os.close(fd)
                setattr(self, attr, -1)

    def __exit__(self, exc_type, exc, tb):
        self.cleanup()
        return False
