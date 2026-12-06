"""Compile the native clone3 launcher with a fixed, hardened toolchain command."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
SOURCE = REPO_ROOT / "sandbox" / "frontier_clone3_launcher.c"
OUTPUT = REPO_ROOT / ".venv" / "bin" / "frontier-clone3-launcher"
COMPILER = Path("/usr/bin/cc")
COMPILE_FLAGS = (
    "-O2",
    "-pipe",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-Wformat=2",
    "-fstack-protector-strong",
    "-D_FORTIFY_SOURCE=3",
    "-fPIE",
    "-pie",
    "-Wl,-z,relro,-z,now",
)


def _read_pinned_source(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        before = os.fstat(fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_size <= 0
            or before.st_size > 256 * 1024
        ):
            raise RuntimeError("clone3 source must be a single-link regular file <= 256 KiB")
        chunks = []
        remaining = before.st_size
        while remaining:
            block = os.read(fd, min(65536, remaining))
            if not block:
                raise RuntimeError("short read of native clone3 source")
            chunks.append(block)
            remaining -= len(block)
        after = os.fstat(fd)
        identity_before = (
            before.st_dev, before.st_ino, before.st_size,
            before.st_mtime_ns, before.st_ctime_ns,
        )
        identity_after = (
            after.st_dev, after.st_ino, after.st_size,
            after.st_mtime_ns, after.st_ctime_ns,
        )
        if identity_before != identity_after:
            raise RuntimeError("native clone3 source changed while being read")
        return b"".join(chunks)
    finally:
        os.close(fd)


def build_launcher(
    *,
    source: Path = SOURCE,
    output: Path = OUTPUT,
    compiler: Path = COMPILER,
) -> dict[str, Any]:
    source = Path(source)
    output = Path(output).absolute()
    compiler = Path(compiler).resolve(strict=True)
    compiler_stat = compiler.stat()
    if (
        not stat.S_ISREG(compiler_stat.st_mode)
        or not os.access(compiler, os.X_OK)
        or stat.S_IMODE(compiler_stat.st_mode) & 0o022
    ):
        raise RuntimeError("C compiler must be a non-writable executable regular file")

    source_bytes = _read_pinned_source(source)
    source_sha256 = hashlib.sha256(source_bytes).hexdigest()
    output.parent.mkdir(parents=True, exist_ok=True)

    compiler_version = subprocess.run(
        [str(compiler), "--version"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
        timeout=10,
        check=False,
    )
    if compiler_version.returncode != 0 or not compiler_version.stdout:
        raise RuntimeError("cannot establish C compiler version")

    with tempfile.TemporaryDirectory(
        prefix=".frontier-clone3-build-", dir=str(output.parent)
    ) as temporary:
        temporary_dir = Path(temporary)
        staged_source = temporary_dir / "frontier_clone3_launcher.c"
        source_fd = os.open(
            staged_source,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o400,
        )
        try:
            offset = 0
            while offset < len(source_bytes):
                written = os.write(source_fd, source_bytes[offset:])
                if written <= 0:
                    raise OSError("short write staging clone3 source")
                offset += written
            os.fsync(source_fd)
        finally:
            os.close(source_fd)

        staged_binary = temporary_dir / "frontier-clone3-launcher"
        command = [
            str(compiler),
            *COMPILE_FLAGS,
            str(staged_source),
            "-o",
            str(staged_binary),
        ]
        compiled = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
            timeout=60,
            check=False,
        )
        if compiled.returncode != 0:
            raise RuntimeError(
                "native clone3 compilation failed: "
                + compiled.stderr[-8000:]
            )

        binary_fd = os.open(staged_binary, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            binary_stat = os.fstat(binary_fd)
            if (
                not stat.S_ISREG(binary_stat.st_mode)
                or binary_stat.st_nlink != 1
                or binary_stat.st_size < 4096
                or os.read(binary_fd, 4) != b"\x7fELF"
            ):
                raise RuntimeError("compiler output is not a regular ELF executable")
            os.fchmod(binary_fd, 0o555)
            os.fsync(binary_fd)
            os.lseek(binary_fd, 0, os.SEEK_SET)
            digest = hashlib.sha256()
            while True:
                block = os.read(binary_fd, 1024 * 1024)
                if not block:
                    break
                digest.update(block)
            binary_sha256 = digest.hexdigest()
        finally:
            os.close(binary_fd)

        os.replace(staged_binary, output)
        parent_fd = os.open(
            output.parent,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
        )
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)

    final_stat = output.lstat()
    if (
        not stat.S_ISREG(final_stat.st_mode)
        or final_stat.st_nlink != 1
        or stat.S_IMODE(final_stat.st_mode) != 0o555
    ):
        raise RuntimeError("installed clone3 launcher mode/type validation failed")

    return {
        "schema": "FRONTIER-NATIVE-CLONE3-BUILD-1",
        "status": "PASS",
        "source": str(source),
        "source_sha256": source_sha256,
        "binary": str(output),
        "binary_sha256": binary_sha256,
        "binary_size": final_stat.st_size,
        "binary_mode": oct(stat.S_IMODE(final_stat.st_mode)),
        "compiler": str(compiler),
        "compiler_sha256": hashlib.sha256(compiler.read_bytes()).hexdigest(),
        "compiler_version": compiler_version.stdout.splitlines()[0],
        "compile_flags": list(COMPILE_FLAGS),
    }


def main() -> int:
    report = build_launcher()
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
