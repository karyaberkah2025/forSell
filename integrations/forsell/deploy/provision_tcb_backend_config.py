#!/usr/bin/env python3
"""Provision the root-owned aSelf TCB trust anchor consumed by the dedicated frontier-backend process."""
from __future__ import annotations

import argparse
import grp
import json
import os
from pathlib import Path
import pwd
import re
import stat
import tempfile

_CONFIG_DIR = Path("/etc/frontier-tcb")
_TCB_CONFIG = _CONFIG_DIR / "config.json"
_BACKEND_CONFIG = _CONFIG_DIR / "backend.json"
_EXPECTED_SOCKET = Path("/run/frontier-tcb/control.sock")
_FINGERPRINT_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)


def derive_backend_config(
    tcb_config: dict,
    *,
    backend_uid: int,
    backend_gid: int,
    tcb_uid: int,
    tcb_gid: int,
) -> dict:
    """Bind the backend trust file to the dedicated backend and TCB accounts."""
    if type(tcb_config) is not dict:
        raise ValueError("TCB daemon config must be a JSON object")
    required = (
        "tcb_uid", "tcb_gid", "backend_uid", "backend_gid",
        "worker_uid", "worker_gid", "allowed_client_uids",
        "socket_path", "expected_public_key_fingerprint",
    )
    missing = [name for name in required if name not in tcb_config]
    if missing:
        raise ValueError("TCB daemon config is missing fields: " + ", ".join(missing))
    for name, expected in (
        ("tcb_uid", tcb_uid), ("tcb_gid", tcb_gid),
        ("backend_uid", backend_uid), ("backend_gid", backend_gid),
    ):
        value = tcb_config[name]
        if type(value) is not int or value != expected:
            raise ValueError(
                f"TCB config {name}={value!r} does not match deployed account value {expected}"
            )
    worker_uid = tcb_config["worker_uid"]
    worker_gid = tcb_config["worker_gid"]
    if (
        type(worker_uid) is not int or worker_uid <= 0 or worker_uid == backend_uid
        or type(worker_gid) is not int or worker_gid <= 0 or worker_gid == backend_gid
    ):
        raise ValueError("TCB worker UID/GID must be valid and distinct from the backend process")
    allowed = tcb_config["allowed_client_uids"]
    if (
        type(allowed) is not list
        or any(type(item) is not int or item <= 0 for item in allowed)
        or backend_uid not in allowed
    ):
        raise ValueError("TCB allowed_client_uids must explicitly authorize the frontier-backend UID")
    socket_path = tcb_config["socket_path"]
    if type(socket_path) is not str or Path(socket_path) != _EXPECTED_SOCKET:
        raise ValueError("TCB socket_path must be /run/frontier-tcb/control.sock")
    fingerprint = tcb_config["expected_public_key_fingerprint"]
    if type(fingerprint) is not str or _FINGERPRINT_RE.fullmatch(fingerprint) is None:
        raise ValueError("TCB public-key fingerprint must be 64 lowercase hexadecimal characters")
    return {
        "schema": "frontier-backend-tcb-config-v1",
        "socket_path": socket_path,
        "tcb_uid": tcb_uid,
        "public_key_fingerprint": fingerprint,
    }


def _read_secure_json(path: Path, *, owner_uid: int, mode: int, maximum: int = 16_384) -> dict:
    parent = path.parent.lstat()
    if (
        not stat.S_ISDIR(parent.st_mode)
        or stat.S_ISLNK(parent.st_mode)
        or parent.st_uid != 0
        or stat.S_IMODE(parent.st_mode) != 0o755
    ):
        raise PermissionError(f"{path.parent} must be a real root-owned 0755 directory")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != owner_uid
            or stat.S_IMODE(info.st_mode) != mode
            or info.st_nlink != 1
            or info.st_size <= 0
            or info.st_size > maximum
        ):
            raise PermissionError(
                f"{path} must be a single-link regular file owned by UID {owner_uid} "
                f"with mode {mode:04o}"
            )
        raw = os.pread(fd, info.st_size, 0)
        if len(raw) != info.st_size:
            raise OSError(f"short read from {path}")
    finally:
        os.close(fd)
    value = json.loads(raw.decode("utf-8", "strict"))
    if type(value) is not dict:
        raise ValueError(f"{path} must contain a JSON object")
    return value


def _validate_live_socket(socket_path: Path, *, tcb_uid: int, tcb_gid: int, backend_gid: int) -> None:
    parent = socket_path.parent.lstat()
    sock = socket_path.lstat()
    if (
        not stat.S_ISDIR(parent.st_mode)
        or stat.S_ISLNK(parent.st_mode)
        or parent.st_uid != tcb_uid
        or parent.st_gid != tcb_gid
        or not (stat.S_IMODE(parent.st_mode) & 0o010)
    ):
        raise PermissionError("TCB runtime directory identity or group-search permission is invalid")
    if (
        not stat.S_ISSOCK(sock.st_mode)
        or stat.S_ISLNK(sock.st_mode)
        or sock.st_uid != tcb_uid
        or sock.st_gid != backend_gid
        or stat.S_IMODE(sock.st_mode) != 0o660
    ):
        raise PermissionError("TCB socket must be TCB-owned and accessible only to the backend group")


def _write_root_owned_config(path: Path, config: dict) -> None:
    encoded = (
        json.dumps(config, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        + "\n"
    ).encode("utf-8", "strict")
    try:
        existing = path.lstat()
    except FileNotFoundError:
        existing = None
    if existing is not None and (
        not stat.S_ISREG(existing.st_mode)
        or stat.S_ISLNK(existing.st_mode)
        or existing.st_uid != 0
        or existing.st_gid != 0
        or stat.S_IMODE(existing.st_mode) != 0o644
        or existing.st_nlink != 1
    ):
        raise PermissionError("existing backend.json is not a safe root-owned 0644 regular file")

    fd, temporary_name = tempfile.mkstemp(prefix=".backend.json.", dir=str(path.parent))
    temporary = Path(temporary_name)
    try:
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o644)
        view = memoryview(encoded)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write while provisioning backend.json")
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def provision(*, check_only: bool = False) -> dict:
    if os.geteuid() != 0:
        raise PermissionError("run this deployment command as root")
    backend = pwd.getpwnam("frontier-backend")
    tcb = pwd.getpwnam("frontier-tcb")
    tcb_group = grp.getgrnam("frontier-tcb")
    backend_group = grp.getgrnam("frontier-backend")
    if tcb.pw_gid != tcb_group.gr_gid or backend.pw_gid != backend_group.gr_gid:
        raise ValueError("TCB/backend account primary group is inconsistent")
    tcb_config = _read_secure_json(_TCB_CONFIG, owner_uid=tcb.pw_uid, mode=0o400)
    backend_config = derive_backend_config(
        tcb_config,
        backend_uid=backend.pw_uid,
        backend_gid=backend.pw_gid,
        tcb_uid=tcb.pw_uid,
        tcb_gid=tcb.pw_gid,
    )
    _validate_live_socket(
        Path(backend_config["socket_path"]),
        tcb_uid=tcb.pw_uid,
        tcb_gid=tcb.pw_gid,
        backend_gid=backend.pw_gid,
    )
    workspace = Path("/var/lib/forsell-research")
    workspace_parent = workspace.parent.lstat()
    if (
        not stat.S_ISDIR(workspace_parent.st_mode)
        or stat.S_ISLNK(workspace_parent.st_mode)
        or workspace_parent.st_uid != 0
        or stat.S_IMODE(workspace_parent.st_mode) != 0o755
    ):
        raise PermissionError("/var/lib must be a real root-owned 0755 directory")
    try:
        workspace_info = workspace.lstat()
    except FileNotFoundError:
        if check_only:
            raise FileNotFoundError("research workspace has not been provisioned")
        workspace.mkdir(mode=0o700)
        os.chown(workspace, backend.pw_uid, backend.pw_gid)
        os.chmod(workspace, 0o700)
        workspace_info = workspace.lstat()
    if (
        not stat.S_ISDIR(workspace_info.st_mode)
        or stat.S_ISLNK(workspace_info.st_mode)
        or workspace_info.st_uid != backend.pw_uid
        or workspace_info.st_gid != backend.pw_gid
        or stat.S_IMODE(workspace_info.st_mode) != 0o700
    ):
        raise PermissionError(
            "/var/lib/forsell-research must be a private 0700 directory owned by frontier-backend"
        )
    if check_only:
        current = _read_secure_json(_BACKEND_CONFIG, owner_uid=0, mode=0o644)
        if current != backend_config:
            raise ValueError("backend.json does not match the active TCB trust anchors")
        status = "VALID"
    else:
        _write_root_owned_config(_BACKEND_CONFIG, backend_config)
        status = "CONFIGURED"
    return {
        "schema": "FORESELL-TCB-BACKEND-CONFIGURATION-1",
        "status": status,
        "backend_uid": backend.pw_uid,
        "backend_gid": backend.pw_gid,
        "api_peer_uid": pwd.getpwnam("bedrock-api").pw_uid,
        "tcb_uid": tcb.pw_uid,
        "socket_path": backend_config["socket_path"],
        "backend_config_path": str(_BACKEND_CONFIG),
        "research_workspace": str(workspace),
        "worker_uid": tcb_config["worker_uid"],
        "worker_gid": tcb_config["worker_gid"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify the existing backend.json without changing it")
    args = parser.parse_args()
    try:
        report = provision(check_only=args.check)
    except Exception as exc:
        print(json.dumps({
            "schema": "FORESELL-TCB-BACKEND-CONFIGURATION-1",
            "status": "NOT_CONFIGURED",
            "error_type": type(exc).__name__,
            "reason": str(exc)[:2_000],
        }, sort_keys=True, separators=(",", ":")))
        return 1
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
