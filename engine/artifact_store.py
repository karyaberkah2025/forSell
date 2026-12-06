"""FRONTIER-CANON-1 content-addressed artifact store.

This module provides deterministic serialization, domain-separated artifact IDs,
no-clobber publication, and integrity-checked reads. It is not an OS sandbox and
is not intended to defend a shared storage directory from a hostile administrator.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import secrets
import stat
from pathlib import Path
from typing import Any

CANONICAL_VERSION = "FRONTIER-CANON-1"
MAX_ARTIFACT_SIZE_BYTES = 10 * 1024 * 1024
MAX_INTEGER_DIGITS = 4096
_INTEGER_CHUNK_BASE = 10_000
_ARTIFACT_KIND_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}", re.ASCII)
_ARTIFACT_ID_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)


def validate_artifact_kind(value: str) -> None:
    if type(value) is not str or _ARTIFACT_KIND_RE.fullmatch(value) is None:
        raise ValueError(
            "artifact_kind must be 1-64 lowercase ASCII characters "
            "and start with [a-z0-9]"
        )


def validate_artifact_id(value: str) -> None:
    if type(value) is not str or _ARTIFACT_ID_RE.fullmatch(value) is None:
        raise ValueError(
            "artifact_id must be exactly 64 lowercase hexadecimal characters"
        )


def _validate_scalar_string(value: str, label: str = "string") -> None:
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"{label} contains a non-scalar Unicode surrogate"
        ) from exc


def _quote_json_string(value: str) -> str:
    """Serialize one JSON string with FRONTIER-CANON-1 escaping."""
    _validate_scalar_string(value)
    out = ['"']

    for char in value:
        code = ord(char)

        if char == '"':
            out.append('\\"')
        elif char == "\\":
            out.append('\\\\')
        elif code <= 0x1F:
            out.append(f"\\u{code:04x}")
        else:
            out.append(char)

    out.append('"')
    return "".join(out)


def _parse_integer(token: str) -> int:
    """Parse bounded decimal integers without depending on Python's int digit guard."""
    negative = token.startswith("-")
    digits = token[1:] if negative else token
    if not digits or len(digits) > MAX_INTEGER_DIGITS:
        raise ValueError("integer token exceeds the fixed FRONTIER integer digit limit")
    result = 0
    for offset in range(0, len(digits), 4):
        chunk = digits[offset:offset + 4]
        result = result * (10 ** len(chunk)) + int(chunk)
    return -result if negative else result


def _int_to_decimal(value: int) -> str:
    """Serialize an integer with fixed small chunks, independent of runtime digit guards."""
    if value == 0:
        return "0"
    negative = value < 0
    remaining = -value if negative else value
    chunks: list[int] = []
    while remaining:
        remaining, chunk = divmod(remaining, _INTEGER_CHUNK_BASE)
        chunks.append(chunk)
    result = str(chunks[-1]) + "".join(f"{chunk:04d}" for chunk in reversed(chunks[:-1]))
    if len(result) > MAX_INTEGER_DIGITS:
        raise ValueError("integer exceeds the fixed FRONTIER integer digit limit")
    return "-" + result if negative else result


def _json_string_size(value: str, limit: int) -> int:
    """Count canonical UTF-8 JSON bytes without allocating an encoded copy."""
    size = 2  # quotes
    for char in value:
        code = ord(char)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("string contains a non-scalar Unicode surrogate")
        if char == '"' or char == "\\\\":
            size += 2
        elif code <= 0x1F:
            size += 6
        elif code <= 0x7F:
            size += 1
        elif code <= 0x7FF:
            size += 2
        elif code <= 0xFFFF:
            size += 3
        else:
            size += 4
        if size > limit:
            return size
    return size


def _canonical_size(value: Any, limit: int) -> int:
    """Bound canonical output before materializing it."""
    value_type = type(value)
    if value is None:
        return 4
    if value_type is bool:
        return 4 if value else 5
    if value_type is int:
        return len(_int_to_decimal(value))
    if value_type is float:
        raise ValueError("floating-point values are prohibited by FRONTIER-CANON-1")
    if value_type is str:
        return _json_string_size(value, limit)
    if value_type is list:
        total = 2 + max(0, len(value) - 1)
        for item in value:
            total += _canonical_size(item, limit - total)
            if total > limit:
                return total
        return total
    if value_type is dict:
        total = 2 + max(0, len(value) - 1)
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("JSON object keys must be exact str values")
            total += _json_string_size(key, limit - total) + 1
            if total > limit:
                return total
            total += _canonical_size(item, limit - total)
            if total > limit:
                return total
        return total
    raise TypeError(f"unsupported canonical JSON type: {value_type.__name__}")


def _bounded_utf8_size(value: str, limit: int) -> int:
    """Count UTF-8 bytes without allocating the encoded input."""
    size = 0
    for char in value:
        code = ord(char)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("JSON input contains a non-scalar Unicode surrogate")
        size += 1 if code <= 0x7F else 2 if code <= 0x7FF else 3 if code <= 0xFFFF else 4
        if size > limit:
            return size
    return size


def _encode_value(value: Any) -> str:
    value_type = type(value)

    if value is None:
        return "null"

    if value_type is bool:
        return "true" if value else "false"

    if value_type is int:
        return _int_to_decimal(value)

    if value_type is float:
        raise ValueError(
            "floating-point values are prohibited by FRONTIER-CANON-1"
        )

    if value_type is str:
        return _quote_json_string(value)

    if value_type is list:
        return "[" + ",".join(
            _encode_value(item) for item in value
        ) + "]"

    if value_type is dict:
        keys = list(value.keys())

        for key in keys:
            if type(key) is not str:
                raise ValueError(
                    "JSON object keys must be exact str values"
                )
            _validate_scalar_string(key, "object key")

        keys.sort()

        return "{" + ",".join(
            _quote_json_string(key) + ":" + _encode_value(value[key])
            for key in keys
        ) + "}"

    raise TypeError(
        f"unsupported canonical JSON type: {value_type.__name__}"
    )


def canonicalize_to_bytes(payload: Any) -> bytes:
    """Return exact FRONTIER-CANON-1 UTF-8 bytes."""
    encoded = _encode_value(payload)
    result = encoded.encode("utf-8", errors="strict")

    if result.startswith(b"\xef\xbb\xbf"):
        raise AssertionError(
            "canonical encoder must not emit a UTF-8 BOM"
        )

    return result


def _reject_constant(value: str) -> None:
    raise ValueError(
        f"non-standard JSON numeric constant is prohibited: {value}"
    )


def parse_json_strict(raw: str | bytes) -> Any:
    """Parse JSON while rejecting duplicate object keys and non-standard constants."""

    if type(raw) is bytes:
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError(
                "JSON input is not valid UTF-8"
            ) from exc

    elif type(raw) is str:
        _validate_scalar_string(raw, "JSON input")
        text = raw

    else:
        raise TypeError(
            "JSON input must be exact str or bytes"
        )

    def pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}

        for key, value in pairs:
            if type(key) is not str:
                raise ValueError(
                    "JSON object keys must be strings"
                )

            if key in result:
                raise ValueError(
                    f"duplicate JSON object key: {key!r}"
                )

            result[key] = value

        return result

    try:
        return json.loads(
            text,
            object_pairs_hook=pairs_hook,
            parse_constant=_reject_constant,
            parse_int=_parse_integer,
        )
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(
            f"invalid JSON input: {exc}"
        ) from exc


def compute_artifact_id(
    artifact_kind: str,
    canonical_bytes: bytes,
) -> str:
    validate_artifact_kind(artifact_kind)

    if type(canonical_bytes) is not bytes:
        raise TypeError(
            "canonical_bytes must be exact bytes"
        )

    digest = hashlib.sha256()
    digest.update(b"FRONTIER\x00")
    digest.update(artifact_kind.encode("ascii") + b"\x00")
    digest.update(CANONICAL_VERSION.encode("ascii") + b"\x00")
    digest.update(canonical_bytes)

    return digest.hexdigest()


class ContentAddressedArtifactStore:
    """Filesystem-backed store with no-clobber publication and verified reads."""

    def __init__(
        self,
        storage_dir: str | os.PathLike[str],
        max_artifact_size: int = MAX_ARTIFACT_SIZE_BYTES,
    ):
        if (
            type(max_artifact_size) is not int
            or not 0 < max_artifact_size <= MAX_ARTIFACT_SIZE_BYTES
        ):
            raise ValueError(
                f"max_artifact_size must be an exact integer in [1, {MAX_ARTIFACT_SIZE_BYTES}]"
            )

        root = Path(storage_dir)
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.storage_dir = root.resolve(strict=True)

        directory_stat = os.stat(self.storage_dir, follow_symlinks=False)
        if not stat.S_ISDIR(directory_stat.st_mode):
            raise NotADirectoryError(str(self.storage_dir))
        if directory_stat.st_uid != os.geteuid():
            raise PermissionError("artifact store directory must be owned by the effective UID")
        if stat.S_IMODE(directory_stat.st_mode) & 0o077:
            raise PermissionError("artifact store directory must have owner-only permissions (0700)")

        self.max_artifact_size = max_artifact_size
        self._dir_fd: int | None = None
        self.security_mode = "PATH_BASED_BEST_EFFORT"
        self.directory_fsync_supported = False

        dir_fd_supported = (
            os.name == "posix"
            and os.open in os.supports_dir_fd
            and os.link in os.supports_dir_fd
        )

        if (
            dir_fd_supported
            and hasattr(os, "O_DIRECTORY")
            and hasattr(os, "O_NOFOLLOW")
        ):
            flags = (
                os.O_RDONLY
                | os.O_DIRECTORY
                | getattr(os, "O_CLOEXEC", 0)
            )

            self._dir_fd = os.open(self.storage_dir, flags)
            self.security_mode = "POSIX_DIRFD_NOFOLLOW"
            self.directory_fsync_supported = True

    def close(self) -> None:
        if self._dir_fd is not None:
            os.close(self._dir_fd)
            self._dir_fd = None

    def __enter__(self) -> "ContentAddressedArtifactStore":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    @staticmethod
    def _filename(artifact_id: str) -> str:
        validate_artifact_id(artifact_id)
        return f"art_{artifact_id}.json"

    def _get_physical_path(self, artifact_id: str) -> Path:
        return self.storage_dir / self._filename(artifact_id)

    def _open_read_fd(self, filename: str) -> int:
        flags = (
            os.O_RDONLY
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )

        if self._dir_fd is not None:
            return os.open(
                filename,
                flags,
                dir_fd=self._dir_fd,
            )

        path = self.storage_dir / filename

        if path.is_symlink():
            raise PermissionError(
                "symlink artifact files are prohibited"
            )

        return os.open(path, flags)

    def _read_existing_bytes(self, filename: str) -> bytes:
        fd = self._open_read_fd(filename)

        try:
            info = os.fstat(fd)

            if not stat.S_ISREG(info.st_mode):
                raise RuntimeError(
                    "artifact path is not a regular file"
                )

            if info.st_size > self.max_artifact_size:
                raise ValueError(
                    "stored artifact exceeds configured size limit"
                )

            chunks: list[bytes] = []
            total = 0

            while True:
                chunk = os.read(
                    fd,
                    min(
                        1024 * 1024,
                        self.max_artifact_size + 1 - total,
                    ),
                )

                if not chunk:
                    break

                chunks.append(chunk)
                total += len(chunk)

                if total > self.max_artifact_size:
                    raise ValueError(
                        "stored artifact exceeds configured size limit"
                    )

            return b"".join(chunks)

        finally:
            os.close(fd)

    def _create_temp(self) -> tuple[int, str]:
        for _ in range(100):
            name = f".frontier-tmp-{secrets.token_hex(16)}"

            flags = (
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | getattr(os, "O_BINARY", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )

            try:
                if self._dir_fd is not None:
                    fd = os.open(
                        name,
                        flags,
                        0o600,
                        dir_fd=self._dir_fd,
                    )
                else:
                    fd = os.open(
                        self.storage_dir / name,
                        flags,
                        0o600,
                    )

                return fd, name

            except FileExistsError:
                continue

        raise FileExistsError(
            "unable to allocate unique temporary artifact file"
        )

    def _link_no_clobber(
        self,
        temp_name: str,
        final_name: str,
    ) -> None:
        if self._dir_fd is not None:
            os.link(
                temp_name,
                final_name,
                src_dir_fd=self._dir_fd,
                dst_dir_fd=self._dir_fd,
                follow_symlinks=False,
            )
        else:
            os.link(
                self.storage_dir / temp_name,
                self.storage_dir / final_name,
                follow_symlinks=False,
            )

    def _unlink_temp(self, temp_name: str) -> None:
        try:
            if self._dir_fd is not None:
                os.unlink(
                    temp_name,
                    dir_fd=self._dir_fd,
                )
            else:
                (self.storage_dir / temp_name).unlink(
                    missing_ok=True
                )

        except FileNotFoundError:
            pass

    def _fsync_directory(self) -> bool:
        if self._dir_fd is None:
            return False

        os.fsync(self._dir_fd)
        return True

    def put(
        self,
        artifact_kind: str,
        raw_json: str | bytes,
    ) -> str:
        validate_artifact_kind(artifact_kind)

        if type(raw_json) is bytes:
            raw_size = len(raw_json)
        elif type(raw_json) is str:
            # Character count is a cheap lower bound; reject before UTF-8 allocation.
            if len(raw_json) > self.max_artifact_size:
                raise ValueError("input payload exceeds configured artifact size limit")
            raw_size = _bounded_utf8_size(raw_json, self.max_artifact_size)
        else:
            raise TypeError("raw_json must be exact str or bytes")

        if raw_size > self.max_artifact_size:
            raise ValueError("input payload exceeds configured artifact size limit")

        payload = parse_json_strict(raw_json)
        canonical_size = _canonical_size(payload, self.max_artifact_size)
        if canonical_size > self.max_artifact_size:
            raise ValueError("canonical artifact exceeds configured size limit")
        canonical_bytes = canonicalize_to_bytes(payload)

        artifact_id = compute_artifact_id(
            artifact_kind,
            canonical_bytes,
        )

        final_name = self._filename(artifact_id)

        try:
            existing = self._read_existing_bytes(final_name)

        except FileNotFoundError:
            existing = None

        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK):
                raise RuntimeError(
                    "symlink or unsafe artifact path detected"
                ) from exc
            raise

        if existing is not None:
            self._validate_stored(
                artifact_kind,
                artifact_id,
                existing,
            )

            if existing != canonical_bytes:
                raise RuntimeError(
                    "artifact ID collision or stored content mutation detected"
                )

            return artifact_id

        fd, temp_name = self._create_temp()

        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(canonical_bytes)
                stream.flush()
                os.fsync(stream.fileno())

            try:
                self._link_no_clobber(
                    temp_name,
                    final_name,
                )

            except FileExistsError:
                existing = self._read_existing_bytes(final_name)

                self._validate_stored(
                    artifact_kind,
                    artifact_id,
                    existing,
                )

                if existing != canonical_bytes:
                    raise RuntimeError(
                        "concurrent writer published conflicting content "
                        "for the same artifact ID"
                    )

                return artifact_id

            self._fsync_directory()
            return artifact_id

        finally:
            self._unlink_temp(temp_name)

    def _validate_stored(
        self,
        artifact_kind: str,
        artifact_id: str,
        stored_bytes: bytes,
    ) -> Any:
        if len(stored_bytes) > self.max_artifact_size:
            raise ValueError(
                "stored artifact exceeds configured size limit"
            )

        recomputed = compute_artifact_id(
            artifact_kind,
            stored_bytes,
        )

        if recomputed != artifact_id:
            raise RuntimeError(
                f"artifact digest mismatch: expected {artifact_id}, "
                f"got {recomputed}"
            )

        parsed = parse_json_strict(stored_bytes)

        if canonicalize_to_bytes(parsed) != stored_bytes:
            raise RuntimeError(
                "stored artifact is not canonical FRONTIER-CANON-1 data"
            )

        return parsed

    def get_bytes(
        self,
        artifact_kind: str,
        artifact_id: str,
    ) -> bytes:
        validate_artifact_kind(artifact_kind)
        validate_artifact_id(artifact_id)

        filename = self._filename(artifact_id)

        try:
            stored = self._read_existing_bytes(filename)

        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK):
                raise RuntimeError(
                    "symlink or unsafe artifact path detected"
                ) from exc
            raise

        self._validate_stored(
            artifact_kind,
            artifact_id,
            stored,
        )

        return stored

    def get(
        self,
        artifact_kind: str,
        artifact_id: str,
    ) -> Any:
        return parse_json_strict(
            self.get_bytes(artifact_kind, artifact_id)
        )
