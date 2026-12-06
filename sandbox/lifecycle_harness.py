"""Fixed trusted process-tree canary for cgroup lifecycle verification.

It spawns exactly one source-defined detached-session descendant, announces its
PID, and remains alive until the supervisor kills the containing cgroup.
It accepts no command-line command or environment-selected executable.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

_DESCENDANT_CODE = "import time; time.sleep(600)"


def _cgroup_superblock_fds() -> list[dict[str, object]]:
    """Find inherited/open cgroup v1/v2 FDs even when cgroupfs is not mounted."""
    import ctypes
    import errno

    cgroup_magic = {
        0x63677270: "cgroup2",
        0x27E0EB: "cgroup",
    }
    libc = ctypes.CDLL(None, use_errno=True)
    fstatfs = libc.fstatfs
    fstatfs.argtypes = [ctypes.c_int, ctypes.c_void_p]
    fstatfs.restype = ctypes.c_int
    mask = (1 << (ctypes.sizeof(ctypes.c_long) * 8)) - 1
    matches: list[dict[str, object]] = []

    for raw_fd in os.listdir("/proc/self/fd"):
        try:
            fd = int(raw_fd, 10)
        except ValueError:
            continue
        buffer = ctypes.create_string_buffer(256)
        if fstatfs(fd, ctypes.byref(buffer)) != 0:
            error = ctypes.get_errno()
            # An unrelated FD may close between listdir and fstatfs.
            if error == errno.EBADF:
                continue
            raise OSError(error, os.strerror(error), f"/proc/self/fd/{fd}")
        magic = ctypes.c_long.from_buffer(buffer).value & mask
        filesystem = cgroup_magic.get(magic)
        if filesystem is None:
            continue
        try:
            target = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            target = "<unavailable>"
        matches.append({
            "fd": fd,
            "filesystem": filesystem,
            "target": target,
        })
    return matches


def main() -> int:
    if len(sys.argv) != 1:
        print("unexpected lifecycle harness arguments", file=sys.stderr, flush=True)
        return 125

    # The worker mount namespace must not expose the host cgroup control FS.
    # Without cgroupfs visibility, a worker cannot migrate itself into a
    # sibling/delegated-parent cgroup to evade this run's leaf limits.
    try:
        mountinfo = Path("/proc/self/mountinfo").read_text(encoding="ascii")
        cgroup_mounts = []
        for line in mountinfo.splitlines():
            fields = line.split()
            if "-" not in fields:
                raise RuntimeError("malformed /proc/self/mountinfo entry")
            fs_type = fields[fields.index("-") + 1]
            if fs_type in {"cgroup", "cgroup2"}:
                cgroup_mounts.append(fs_type)
        cgroup_control_path = Path("/sys/fs/cgroup/cgroup.procs")
        cgroup_open_fds = _cgroup_superblock_fds()
        if cgroup_mounts or cgroup_control_path.exists() or cgroup_open_fds:
            raise RuntimeError(
                "cgroup control filesystem is reachable inside worker namespace: "
                f"mounts={cgroup_mounts}, "
                f"cgroup.procs={cgroup_control_path.exists()}, "
                f"open_fds={cgroup_open_fds}"
            )
    except Exception as exc:
        print(
            f"HARNESS_ERROR: cgroup control filesystem probe failed: {type(exc).__name__}: {exc}",
            file=sys.stderr,
            flush=True,
        )
        return 125

    try:
        descendant = subprocess.Popen(
            [sys.executable, "-I", "-S", "-c", _DESCENDANT_CODE],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        )
    except Exception as exc:
        print(f"HARNESS_ERROR: descendant spawn failed: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        return 125

    uid_map = ";".join("/".join(line.split()) for line in Path("/proc/self/uid_map").read_text(encoding="ascii").splitlines())
    gid_map = ";".join("/".join(line.split()) for line in Path("/proc/self/gid_map").read_text(encoding="ascii").splitlines())
    cap_eff = next((line.split(":",1)[1].strip() for line in Path("/proc/self/status").read_text(encoding="ascii").splitlines() if line.startswith("CapEff:")), "missing")
    print(\
        f"HARNESS_READY: descendant_pid={descendant.pid} "
        f"uid={os.getuid()} gid={os.getgid()} "
        f"uid_map={uid_map} gid_map={gid_map} cap_eff={cap_eff} "
        f"cgroup_mounts={len(cgroup_mounts)} cgroup_control_path=absent "
        f"cgroup_fd_count={len(cgroup_open_fds)}",
        flush=True,
    )
    while True:
        time.sleep(60)


if __name__ == "__main__":
    raise SystemExit(main())
