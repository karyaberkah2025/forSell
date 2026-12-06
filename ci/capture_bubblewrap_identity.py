#!/usr/bin/env python3
"""Capture Bubblewrap package provenance from APT's authenticated package index."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any

ANCHOR_METHOD = "apt-signed-index-extracted-deb-sha256-v1"


def _run(argv: list[str], *, cwd: Path | None = None, timeout: int = 60) -> str:
    completed = subprocess.run(
        argv,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env={**os.environ, "LC_ALL": "C", "LANG": "C"},
        timeout=timeout,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"command failed rc={completed.returncode}: {argv!r}; "
            f"stderr={completed.stderr[-3000:]!r}"
        )
    return completed.stdout


def _parse_stanzas(text: str) -> list[dict[str, str]]:
    records: list[dict[str, str]] = []
    for block in re.split(r"\n\s*\n", text.strip()):
        fields: dict[str, str] = {}
        for line in block.splitlines():
            if not line or line[0].isspace() or ":" not in line:
                continue
            key, value = line.split(":", 1)
            fields[key] = value.strip()
        if fields:
            records.append(fields)
    return records


def parse_authenticated_package_record(
    text: str, *, version: str, architecture: str
) -> dict[str, str]:
    matches = [
        item for item in _parse_stanzas(text)
        if item.get("Package") == "bubblewrap"
        and item.get("Version") == version
        and item.get("Architecture") == architecture
    ]
    if len(matches) != 1:
        raise RuntimeError(
            "APT package index must contain exactly one matching Bubblewrap "
            f"record; version={version!r} architecture={architecture!r} "
            f"matches={len(matches)}"
        )
    record = matches[0]
    digest = record.get("SHA256", "")
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise RuntimeError("authenticated APT package record has no valid SHA256")
    filename = record.get("Filename", "")
    if not filename or filename.startswith("/") or ".." in Path(filename).parts:
        raise RuntimeError("authenticated APT package Filename is not canonical")
    return {
        "package": "bubblewrap",
        "version": version,
        "architecture": architecture,
        "deb_sha256": digest,
        "filename": filename,
    }


def _installed_package() -> tuple[str, str]:
    format_arg = "-f=" + "$" + "{Version}\t" + "$" + "{Architecture}"
    raw = _run(["dpkg-query", "-W", format_arg, "bubblewrap"]).strip()
    fields = raw.split("\t")
    if len(fields) != 2 or not all(fields):
        raise RuntimeError(f"cannot establish installed Bubblewrap package identity: {raw!r}")
    return fields[0], fields[1]


def _verify_download(
    record: dict[str, str], *, binary_path: str, binary_sha256: str
) -> dict[str, str]:
    with tempfile.TemporaryDirectory(prefix="frontier-bwrap-deb-") as raw_dir:
        directory = Path(raw_dir)
        package_spec = f"bubblewrap:{record['architecture']}={record['version']}"
        _run(["apt-get", "download", package_spec], cwd=directory, timeout=120)
        packages = list(directory.glob("*.deb"))
        if len(packages) != 1:
            raise RuntimeError(
                f"expected exactly one downloaded Bubblewrap .deb, found {len(packages)}"
            )
        package_path = packages[0]
        digest = hashlib.sha256(package_path.read_bytes()).hexdigest()
        if digest != record["deb_sha256"]:
            raise RuntimeError(
                "downloaded Bubblewrap .deb SHA256 differs from authenticated APT index"
            )
        metadata_lines = _run([
            "dpkg-deb", "-f", str(package_path), "Package", "Version", "Architecture"
        ]).splitlines()
        metadata = {}
        for line in metadata_lines:
            if ":" not in line:
                raise RuntimeError(f"malformed downloaded Bubblewrap .deb metadata: {line!r}")
            key, value = line.split(":", 1)
            metadata[key.strip()] = value.strip()
        expected = {
            "Package": "bubblewrap",
            "Version": record["version"],
            "Architecture": record["architecture"],
        }
        if metadata != expected:
            raise RuntimeError(f"downloaded Bubblewrap .deb metadata mismatch: {metadata!r}")
        extracted = directory / "extracted"
        extracted.mkdir(mode=0o700)
        _run(["dpkg-deb", "-x", str(package_path), str(extracted)], cwd=directory)
        package_binary = _verify_extracted_binary(
            extracted, binary_path, binary_sha256
        )
        return {
            "deb_sha256": digest,
            **package_binary,
        }


def _verify_extracted_binary(
    extracted_root: Path, binary_path: str, expected_sha256: str
) -> dict[str, str]:
    root = extracted_root.resolve(strict=True)
    relative = Path(binary_path).relative_to("/")
    packaged_path = root.joinpath(*relative.parts)
    resolved = packaged_path.resolve(strict=True)
    if not resolved.is_relative_to(root):
        raise RuntimeError("Bubblewrap package binary resolves outside the extracted package root")
    fd = os.open(
        resolved,
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size <= 0:
            raise RuntimeError("Bubblewrap package binary is not a non-empty regular file")
        digest = hashlib.sha256()
        offset = 0
        while offset < metadata.st_size:
            block = os.pread(fd, min(1024 * 1024, metadata.st_size - offset), offset)
            if not block:
                raise RuntimeError("short read while hashing Bubblewrap package binary")
            digest.update(block)
            offset += len(block)
        actual = digest.hexdigest()
        if actual != expected_sha256:
            raise RuntimeError(
                "installed Bubblewrap binary differs from the binary shipped in "
                "the authenticated .deb package"
            )
        return {
            "package_binary_path": str(relative),
            "package_binary_sha256": actual,
        }
    finally:
        os.close(fd)


def _binary_identity() -> dict[str, Any]:
    located = shutil.which("bwrap")
    if not located:
        raise RuntimeError("Bubblewrap executable is not on PATH")
    path = Path(located).resolve(strict=True)
    if not path.is_absolute() or str(path) != os.path.normpath(str(path)):
        raise RuntimeError("Bubblewrap executable path is not canonical")
    fd = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        before = os.fstat(fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or not (before.st_mode & 0o111)
            or before.st_uid != 0
            or (before.st_mode & 0o022)
            or before.st_size <= 0
            or before.st_size > 128 * 1024 * 1024
        ):
            raise RuntimeError(
                "Bubblewrap binary must be a bounded root-owned executable "
                "that is not group/world writable"
            )
        digest = hashlib.sha256()
        offset = 0
        while offset < before.st_size:
            block = os.pread(fd, min(1024 * 1024, before.st_size - offset), offset)
            if not block:
                raise RuntimeError("short read while hashing Bubblewrap binary")
            digest.update(block)
            offset += len(block)
        after = os.fstat(fd)
        before_fp = (
            before.st_dev, before.st_ino, before.st_size,
            before.st_mtime_ns, before.st_ctime_ns,
        )
        after_fp = (
            after.st_dev, after.st_ino, after.st_size,
            after.st_mtime_ns, after.st_ctime_ns,
        )
        if before_fp != after_fp:
            raise RuntimeError("Bubblewrap binary changed while being hashed")
        return {
            "path": str(path),
            "sha256": digest.hexdigest(),
            "st_dev": str(after.st_dev),
            "st_ino": str(after.st_ino),
            "size_bytes": after.st_size,
        }
    finally:
        os.close(fd)


def _write_github_env(values: dict[str, str]) -> None:
    target = os.environ.get("GITHUB_ENV", "")
    if not target:
        raise RuntimeError("GITHUB_ENV is required to pass verified Bubblewrap pins")
    fd = os.open(
        target,
        os.O_WRONLY | os.O_APPEND | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RuntimeError("GITHUB_ENV is not a regular file")
        payload = "".join(f"{key}={value}\n" for key, value in values.items()).encode("utf-8")
        offset = 0
        while offset < len(payload):
            written = os.write(fd, payload[offset:])
            if written <= 0:
                raise OSError("short write to GITHUB_ENV")
            offset += written
    finally:
        os.close(fd)


def main() -> int:
    version, architecture = _installed_package()
    index_text = _run(["apt-cache", "show", "bubblewrap"])
    package_record = parse_authenticated_package_record(
        index_text, version=version, architecture=architecture
    )
    binary = _binary_identity()
    package_binary = _verify_download(
        package_record,
        binary_path=binary["path"],
        binary_sha256=binary["sha256"],
    )

    values = {
        "FRONTIER_BWRAP_PATH": binary["path"],
        "FRONTIER_BWRAP_SHA256": binary["sha256"],
        "FRONTIER_BWRAP_ST_DEV": binary["st_dev"],
        "FRONTIER_BWRAP_ST_INO": binary["st_ino"],
        "FRONTIER_BWRAP_PACKAGE": "bubblewrap",
        "FRONTIER_BWRAP_PACKAGE_VERSION": version,
        "FRONTIER_BWRAP_PACKAGE_ARCH": architecture,
        "FRONTIER_BWRAP_ANCHOR_METHOD": ANCHOR_METHOD,
        "FRONTIER_BWRAP_DEB_SHA256": package_record["deb_sha256"],
    }
    evidence = {
        "schema": "FRONTIER-BWRAP-PACKAGE-IDENTITY-1",
        "status": "PASS",
        "anchor_method": ANCHOR_METHOD,
        "apt_package_record": package_record,
        "installed_binary": binary,
        "authenticated_package_binary": package_binary,
    }
    evidence_dir = Path("evidence")
    evidence_dir.mkdir(parents=True, exist_ok=True)
    (evidence_dir / "github_actions_bubblewrap_identity.json").write_text(
        json.dumps(evidence, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    _write_github_env(values)
    print(json.dumps(evidence, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
