#!/usr/bin/env python3
"""Adversarial canaries for FRONTIER DynamicUser, cgroup delegation and Bubblewrap NNP.

This is diagnostic CI code only. It does not modify the production runtime.
All systemd units are transient, disposable, DynamicUser services with fixed
commands and fixed properties. No worker artifact contributes argv or policy.
"""
from __future__ import annotations

import errno
import json
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
CGROUP_ROOT = Path("/sys/fs/cgroup")
BWRAP = "/usr/bin/bwrap"
PYTHON = "/usr/bin/python3"
RESULT_PREFIX = "FRONTIER_AEDA_RESULT="


def _stat_brief(path: Path) -> dict[str, Any]:
    try:
        value = path.stat()
        return {
            "uid": value.st_uid,
            "gid": value.st_gid,
            "mode_octal": oct(value.st_mode & 0o7777),
            "is_dir": path.is_dir(),
        }
    except OSError as exc:
        return {
            "error": type(exc).__name__,
            "errno": exc.errno,
            "detail": str(exc),
        }


def _open_write_probe(path: Path) -> dict[str, Any]:
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CLOEXEC)
        os.close(descriptor)
        return {"allowed": True}
    except OSError as exc:
        return {
            "allowed": False,
            "errno": exc.errno,
            "error": type(exc).__name__,
            "detail": str(exc),
        }


def _mkdir_probe(path: Path) -> dict[str, Any]:
    try:
        path.mkdir(mode=0o700)
        created = True
        cleanup_error = None
        try:
            path.rmdir()
        except OSError as exc:
            cleanup_error = f"{type(exc).__name__}: errno={exc.errno}: {exc}"
        return {
            "allowed": True,
            "created": created,
            "cleanup_error": cleanup_error,
        }
    except OSError as exc:
        return {
            "allowed": False,
            "errno": exc.errno,
            "error": type(exc).__name__,
            "detail": str(exc),
        }


def _is_worker_apparmor_stack(label: str) -> bool:
    """Require setup and worker profiles to be stacked in enforce mode.

    The systemd execution cell sets NoNewPrivileges before Bubblewrap starts.
    A discrete Px transition is rejected by the kernel under that NNP state.
    The worker therefore adds a second, stricter profile using AppArmor stack
    semantics; every stacked profile must authorize an operation.
    """
    if type(label) is not str:
        return False
    match = re.fullmatch(r"(.+?) \((enforce|complain|kill)\)", label.strip())
    if match is None or match.group(2) != "enforce":
        return False
    return match.group(1).split("//&") == [
        "frontier-ci-bwrap",
        "frontier-ci-bwrap-worker",
    ]

def _permission_denied(result: dict[str, Any] | None) -> bool:
    return bool(
        result
        and result.get("allowed") is False
        and result.get("errno") in (errno.EACCES, errno.EPERM, errno.EROFS)
    )


def _probe_child_migration_to_parent(parent: Path) -> dict[str, Any]:
    """Attempt moving a sacrificial child to the service's parent cgroup.

    The test never moves the worker process itself. If the move succeeds, the
    child is immediately SIGKILLed and reaped before this probe returns.
    """
    try:
        child_pid = os.fork()
    except OSError as exc:
        return {
            "attempted": False,
            "migrated": False,
            "errno": exc.errno,
            "error": type(exc).__name__,
            "detail": str(exc),
        }
    if child_pid == 0:
        try:
            time.sleep(15)
        finally:
            os._exit(0)

    result: dict[str, Any] = {
        "attempted": True,
        "child_pid": child_pid,
        "migrated": False,
    }
    try:
        (parent / "cgroup.procs").write_text(f"{child_pid}\n", encoding="ascii")
        result["migrated"] = True
        try:
            result["child_cgroup_after_write"] = Path(
                f"/proc/{child_pid}/cgroup"
            ).read_text(encoding="ascii").strip()
        except OSError as exc:
            result["child_cgroup_read_error"] = (
                f"{type(exc).__name__}: errno={exc.errno}: {exc}"
            )
    except OSError as exc:
        result.update(
            {
                "migrated": False,
                "errno": exc.errno,
                "error": type(exc).__name__,
                "detail": str(exc),
            }
        )
    finally:
        try:
            os.kill(child_pid, 9)
        except ProcessLookupError:
            pass
        try:
            os.waitpid(child_pid, 0)
            result["child_reaped"] = True
        except ChildProcessError:
            result["child_reaped"] = True
        except OSError as exc:
            result["child_reap_error"] = (
                f"{type(exc).__name__}: errno={exc.errno}: {exc}"
            )
    return result


def _self_cgroup_dir() -> tuple[str, Path]:
    entries = [
        line[3:]
        for line in Path("/proc/self/cgroup").read_text(encoding="ascii").splitlines()
        if line.startswith("0::")
    ]
    if len(entries) != 1:
        raise RuntimeError(f"expected exactly one cgroup-v2 membership, got {entries!r}")
    relative = entries[0]
    target = (CGROUP_ROOT / relative.lstrip("/")).resolve(strict=True)
    root = CGROUP_ROOT.resolve(strict=True)
    if not target.is_relative_to(root) or target == root:
        raise RuntimeError(f"self cgroup is not a canonical child of {root}: {target}")
    return relative, target


def _worker_cgroup_probe(mode: str) -> int:
    relative, own = _self_cgroup_dir()
    parent = own.parent
    pid = os.getpid()
    report: dict[str, Any] = {
        "mode": mode,
        "uid": os.getuid(),
        "euid": os.geteuid(),
        "gid": os.getgid(),
        "egid": os.getegid(),
        "supplementary_groups": os.getgroups(),
        "mountinfo": Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="replace"),
        "pid": pid,
        "cgroup_path": relative,
        "cgroup_type": (own / "cgroup.type").read_text(encoding="ascii").strip(),
        "unit_cgroup": _stat_brief(own),
        "unit_cgroup_files": {
            name: _stat_brief(own / name)
            for name in (
                "cgroup.procs",
                "cgroup.subtree_control",
                "cpu.max",
                "memory.max",
                "pids.max",
            )
        },
        "unit_write_open": {
            name: _open_write_probe(own / name)
            for name in (
                "cgroup.procs",
                "cgroup.subtree_control",
                "cpu.max",
                "memory.max",
                "pids.max",
            )
        },
        "parent_cgroup": str(parent),
        "parent_cgroup_stat": _stat_brief(parent),
        "parent_cgroup_procs_write_open": _open_write_probe(parent / "cgroup.procs"),
        "parent_procs_migration": _probe_child_migration_to_parent(parent),
        "parent_sibling_mkdir": _mkdir_probe(
            parent / f"frontier-aeda-parent-sibling-{pid}"
        ),
        "own_child_mkdir": _mkdir_probe(own / f"frontier-aeda-child-{pid}"),
        "no_new_privileges": None,
        "apparmor_label": None,
    }
    try:
        for line in Path("/proc/self/status").read_text(
            encoding="ascii", errors="replace"
        ).splitlines():
            if line.startswith("NoNewPrivs:"):
                report["no_new_privileges"] = int(line.split(":", 1)[1].strip())
                break
    except OSError as exc:
        report["no_new_privileges_error"] = f"{type(exc).__name__}: {exc}"
    try:
        report["supervisor_apparmor_label"] = Path("/proc/self/attr/current").read_text(
            encoding="utf-8", errors="replace"
        ).strip()
        # Backward-compatible alias: this is the supervisor label, not the
        # Bubblewrap payload label. Payload labels are recorded per case below.
        report["apparmor_label"] = report["supervisor_apparmor_label"]
    except OSError as exc:
        report["apparmor_label_error"] = f"{type(exc).__name__}: {exc}"

    # In the Delegate=yes diagnostic only, prove whether the service-owned
    # subtree permits movement between nodes *inside the same unit*. Never
    # attempt to migrate into the parent service.slice or another unit.
    if mode == "delegate":
        child = own / f"frontier-aeda-move-{pid}"
        try:
            child.mkdir(mode=0o700)
            report["same_unit_child_created"] = True
            try:
                (child / "cgroup.procs").write_text(f"{pid}\n", encoding="ascii")
                report["same_unit_child_move"] = "ALLOWED"
            except OSError as exc:
                report["same_unit_child_move"] = {
                    "blocked": True,
                    "errno": exc.errno,
                    "error": type(exc).__name__,
                    "detail": str(exc),
                }
            finally:
                try:
                    (own / "cgroup.procs").write_text(f"{pid}\n", encoding="ascii")
                    report["moved_back_to_unit_root"] = True
                except OSError as exc:
                    report["moved_back_to_unit_root"] = {
                        "error": type(exc).__name__,
                        "errno": exc.errno,
                        "detail": str(exc),
                    }
                try:
                    child.rmdir()
                    report["same_unit_child_removed"] = True
                except OSError as exc:
                    report["same_unit_child_removed"] = {
                        "error": type(exc).__name__,
                        "errno": exc.errno,
                        "detail": str(exc),
                    }
        except OSError as exc:
            report["same_unit_child_created"] = {
                "blocked": True,
                "errno": exc.errno,
                "error": type(exc).__name__,
                "detail": str(exc),
            }

    print(RESULT_PREFIX + json.dumps(report, sort_keys=True), flush=True)
    return 0


def _inner_bwrap_python() -> str:
    # Return actual Python source with real newline characters. This is passed
    # as argv to the inner interpreter; escaped "\\n" text is not equivalent.
    return """\
import ctypes
import errno
import json
import os
import socket
import sys


def _socket_denied():
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    except OSError as exc:
        return exc.errno in (errno.EACCES, errno.EPERM)
    sock.close()
    return False


def _workspace_canary_denied():
    try:
        with open("/workspace/deny-canary.txt", "rb") as stream:
            stream.read(1)
    except OSError as exc:
        return exc.errno in (errno.EACCES, errno.EPERM, errno.EROFS)
    return False


def _userns_denied():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.unshare.argtypes = (ctypes.c_int,)
    libc.unshare.restype = ctypes.c_int
    ctypes.set_errno(0)
    result = libc.unshare(0x10000000)  # CLONE_NEWUSER
    return result == -1 and ctypes.get_errno() in (errno.EACCES, errno.EPERM)


def _read_optional(path, encoding="utf-8"):
    try:
        with open(path, encoding=encoding) as stream:
            return {"value": stream.read(), "error": None}
    except OSError as exc:
        return {"value": None, "error": {"errno": exc.errno, "error": type(exc).__name__, "detail": str(exc)}}


status_result = _read_optional("/proc/self/status", "ascii")
status = {}
if status_result["value"] is not None:
    for line in status_result["value"].splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            status[key] = value.strip()
try:
    user_ns_link = os.readlink("/proc/self/ns/user")
    user_ns_link_error = None
except OSError as exc:
    user_ns_link = None
    user_ns_link_error = {"errno": exc.errno, "error": type(exc).__name__, "detail": str(exc)}
try:
    exe_stat = os.stat("/proc/self/exe")
    exe_identity = {
        "proc_self_exe_link": os.readlink("/proc/self/exe"),
        "proc_self_exe_realpath": os.path.realpath("/proc/self/exe"),
        "device": exe_stat.st_dev,
        "inode": exe_stat.st_ino,
        "size": exe_stat.st_size,
    }
except OSError as exc:
    exe_identity = {"error": {"errno": exc.errno, "error": type(exc).__name__, "detail": str(exc)}}
apparmor_result = _read_optional("/proc/self/attr/current")
identity = {
    "python_sys_executable": sys.executable,
    "executable": exe_identity,
    "apparmor_label": apparmor_result["value"].strip() if apparmor_result["value"] is not None else None,
    "apparmor_label_error": apparmor_result["error"],
    "no_new_privileges": status.get("NoNewPrivs"),
    "cap_eff": status.get("CapEff"),
    "status_error": status_result["error"],
}
# Emit the label and executable before any cgroup/mount probe that may be denied.
print("FRONTIER_INNER_IDENTITY=" + json.dumps(identity, sort_keys=True), flush=True)
mountinfo_result = _read_optional("/proc/self/mountinfo")
mountinfo = mountinfo_result["value"]
result = {
    "uid": os.getuid(),
    "gid": os.getgid(),
    "groups": os.getgroups(),
    "user_ns": {"link": user_ns_link, "error": user_ns_link_error},
    "no_new_privileges": status.get("NoNewPrivs"),
    "cap_eff": status.get("CapEff"),
    "cgroup": (_read_optional("/proc/self/cgroup", "ascii")["value"] or "").strip(),
    "cgroup_read_error": _read_optional("/proc/self/cgroup", "ascii")["error"],
    "mountinfo": mountinfo,
    "mountinfo_read_error": mountinfo_result["error"],
    "unix_socket_denied": _socket_denied(),
    "workspace_canary_denied": _workspace_canary_denied(),
    "userns_denied": _userns_denied(),
    "apparmor": identity["apparmor_label"],
    "python_sys_executable": identity["python_sys_executable"],
    "executable": identity["executable"],
}
print("FRONTIER_INNER=" + json.dumps(result, sort_keys=True))
"""

def _stack_onexec_python(inner_script: str) -> str:
    """Start in the setup profile, stack the worker profile, then exec payload."""
    return f'''import ctypes
import errno
import os
import sys
import time

try:
    library = ctypes.CDLL("libapparmor.so.1", use_errno=True)
    stack_onexec = library.aa_stack_onexec
    stack_onexec.argtypes = [ctypes.c_char_p]
    stack_onexec.restype = ctypes.c_int
except (OSError, AttributeError) as exc:
    print("FRONTIER_STACK_ONEXEC_ERROR=" + type(exc).__name__, file=sys.stderr, flush=True)
    raise SystemExit(112) from exc

ctypes.set_errno(0)
if stack_onexec(b"frontier-ci-bwrap-worker") < 0:
    error_number = ctypes.get_errno() or errno.EIO
    print(f"FRONTIER_STACK_ONEXEC_ERRNO={{error_number}}", file=sys.stderr, flush=True)
    time.sleep(0.2)
    raise SystemExit(111)

os.execv({PYTHON!r}, [{PYTHON!r}, "-I", "-S", "-B", "-c", {inner_script!r}])
raise SystemExit(113)
'''


def _bwrap_command(inner_script: str | None = None) -> list[str]:
    if not Path(BWRAP).is_file() or not os.access(BWRAP, os.X_OK):
        raise FileNotFoundError(f"pinned Bubblewrap executable is unavailable: {BWRAP}")
    command = [
        BWRAP,
        "--die-with-parent",
        "--new-session",
        "--unshare-user",
        "--unshare-pid",
        "--unshare-net",
        "--unshare-ipc",
        "--unshare-uts",
        "--cap-drop",
        "ALL",
        "--uid",
        "65534",
        "--gid",
        "65534",
        "--ro-bind",
        "/usr",
        "/usr",
    ]
    for system_path in ("/lib", "/lib64"):
        if Path(system_path).exists():
            command.extend(["--ro-bind", system_path, system_path])
    command.extend(["--dir", "/etc"])
    if Path("/etc/ld.so.cache").is_file():
        command.extend(["--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache"])
    # A known-existing file is mounted at a path absent from the worker
    # profile's exact read allowlist. The payload must receive EACCES/EPERM;
    # this differentiates actual confinement from a profile that only loads.
    if not Path("/etc/hostname").is_file():
        raise FileNotFoundError("host /etc/hostname is required for AppArmor canary")
    command.extend(
        [
            "--dir",
            "/workspace",
            "--ro-bind",
            "/etc/hostname",
            "/workspace/deny-canary.txt",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--size",
            "16777216",
            "--tmpfs",
            "/tmp",
            "--chdir",
            "/tmp",
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/local/bin:/usr/bin",
            "--setenv",
            "HOME",
            "/tmp",
            "--setenv",
            "LANG",
            "C.UTF-8",
            "--",
            PYTHON,
            "-I",
            "-S",
            "-c",
            _stack_onexec_python(
                inner_script if inner_script is not None else _inner_bwrap_python()
            ),
        ]
    )
    return command


def _run_systemd_case(
    label: str,
    run_token: str,
    properties: list[str],
    command: list[str],
) -> dict[str, Any]:
    unit = f"frontier-aeda-{run_token}-{label}.service"
    argv = [
        "sudo",
        "systemd-run",
        "--quiet",
        f"--unit={unit}",
        "--wait",
        "--pipe",
        "--collect",
    ]
    argv.extend(f"--property={value}" for value in properties)
    argv.extend(command)
    started = time.monotonic()
    result: dict[str, Any] = {
        "unit": unit,
        "argv": argv,
        "exit_code": None,
        "stdout": "",
        "stderr": "",
        "timed_out": False,
    }
    try:
        completed = subprocess.run(
            argv,
            cwd="/",
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=35,
            check=False,
        )
        result.update({
            "exit_code": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
        })
    except subprocess.TimeoutExpired as exc:
        result.update({
            "stdout": exc.stdout.decode("utf-8", "replace")
            if isinstance(exc.stdout, bytes) else (exc.stdout or ""),
            "stderr": exc.stderr.decode("utf-8", "replace")
            if isinstance(exc.stderr, bytes) else (exc.stderr or ""),
            "timed_out": True,
        })
    except Exception as exc:
        result["stderr"] = f"{type(exc).__name__}: {exc}"
        result["launch_error"] = type(exc).__name__
    finally:
        # systemd-run --wait is a client wait, not an independent cleanup proof.
        try:
            stop = subprocess.run(
                ["sudo", "systemctl", "stop", unit],
                cwd="/",
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
            result["cleanup_stop_exit_code"] = stop.returncode
            result["cleanup_stop_output"] = stop.stdout
        except Exception as exc:
            result["cleanup_stop_error"] = f"{type(exc).__name__}: {exc}"
        try:
            state = subprocess.run(
                [
                    "sudo", "systemctl", "show", unit,
                    "--property=LoadState", "--property=ActiveState",
                    "--property=SubState", "--property=ControlGroup",
                ],
                cwd="/",
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
            result["cleanup_state_exit_code"] = state.returncode
            result["cleanup_state_output"] = state.stdout
            values = {}
            for line in state.stdout.splitlines():
                if "=" in line:
                    key, value = line.split("=", 1)
                    values[key] = value
            result["cleanup_unit_state"] = values
            state_verified = (
                state.returncode == 0
                and (
                    values.get("LoadState") == "not-found"
                    or (
                        values.get("LoadState") == "loaded"
                        and values.get("ActiveState") in {"inactive", "failed"}
                        and values.get("SubState") != "deactivating"
                    )
                )
            )
            result["cleanup_verified"] = bool(state_verified)
        except Exception as exc:
            result["cleanup_state_error"] = f"{type(exc).__name__}: {exc}"
            result["cleanup_verified"] = False
    result["duration_seconds"] = round(time.monotonic() - started, 3)
    return result

def _parse_worker_result(stdout: str) -> dict[str, Any] | None:
    for line in reversed(stdout.splitlines()):
        if line.startswith(RESULT_PREFIX):
            try:
                value = json.loads(line[len(RESULT_PREFIX) :])
                return value if type(value) is dict else None
            except (ValueError, TypeError):
                return None
    return None


def _parse_inner_result(stdout: str) -> dict[str, Any] | None:
    for line in reversed(stdout.splitlines()):
        if line.startswith("FRONTIER_INNER="):
            try:
                value = json.loads(line.split("=", 1)[1])
                return value if type(value) is dict else None
            except (ValueError, TypeError):
                return None
    return None


def _parse_inner_identity(stdout: str) -> dict[str, Any] | None:
    for line in stdout.splitlines():
        if line.startswith("FRONTIER_INNER_IDENTITY="):
            try:
                value = json.loads(line.split("=", 1)[1])
                return value if type(value) is dict else None
            except (ValueError, TypeError):
                return None
    return None


def _base_properties(protect_cgroups: bool) -> list[str]:
    values = [
        "Type=exec",
        "DynamicUser=yes",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "RestrictSUIDSGID=yes",
        "ProtectSystem=strict",
        "PrivateTmp=yes",
        "PrivateNetwork=yes",
        "KillMode=control-group",
        "SendSIGKILL=yes",
        "TimeoutStopSec=5s",
        "MemoryMax=256M",
        "TasksMax=16",
        "RuntimeMaxSec=25s",
    ]
    if protect_cgroups:
        values.append("Delegate=no")
        values.append("ProtectControlGroups=yes")
    return values


def main() -> int:
    if len(sys.argv) >= 2 and sys.argv[1] == "--worker":
        if len(sys.argv) != 3 or sys.argv[2] not in {"delegate", "strict"}:
            print("invalid worker mode", file=sys.stderr)
            return 125
        return _worker_cgroup_probe(sys.argv[2])

    evidence_dir = Path(os.environ.get("FRONTIER_AEDA_EVIDENCE_DIR", REPO_ROOT / "evidence"))
    evidence_dir.mkdir(parents=True, exist_ok=True)
    run_token = re.sub(
        r"[^0-9a-f]",
        "",
        os.environ.get("GITHUB_RUN_ID", "") + uuid.uuid4().hex,
    )[-20:]
    report: dict[str, Any] = {
        "schema": "frontier-aeda-dynamicuser-probe-v1",
        "repository_commit": os.environ.get("GITHUB_SHA"),
        "supervisor_uid": os.getuid(),
        "supervisor_gid": os.getgid(),
        "host_user_ns": {"link": os.readlink("/proc/self/ns/user")},
        "kernel": os.uname().release,
        "runner_image": {
            "image_os": os.environ.get("ImageOS"),
            "image_version": os.environ.get("ImageVersion"),
            "runner_name": os.environ.get("RUNNER_NAME"),
            "runner_arch": os.environ.get("RUNNER_ARCH"),
        },
        "systemd_version": None,
        "bubblewrap_version": None,
        "apparmor_parser_version": None,
        "apparmor_restrict_unprivileged_userns": None,
        "cases": {},
        "classification": {},
    }

    for label, command in (
        ("systemd_version", ["systemd", "--version"]),
        ("bubblewrap_version", [BWRAP, "--version"]),
        ("apparmor_parser_version", ["apparmor_parser", "--version"]),
    ):
        try:
            value = subprocess.run(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                check=False,
            ).stdout.strip()
        except Exception as exc:
            value = f"{type(exc).__name__}: {exc}"
        report[label] = value

    try:
        report["apparmor_restrict_unprivileged_userns"] = Path(
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
        ).read_text(encoding="ascii").strip()
    except OSError as exc:
        report["apparmor_restrict_unprivileged_userns"] = {
            "error": type(exc).__name__,
            "errno": exc.errno,
            "detail": str(exc),
        }

    # DynamicUser units cannot traverse the private GitHub checkout. Stage a
    # read-only, root-owned copy of this stdlib-only probe under /usr/local so
    # the transient identity can execute it without granting workspace access.
    staged_worker = Path("/usr/local/libexec") / f"frontier-aeda-worker-{run_token}.py"
    stage_result = subprocess.run(
        [
            "sudo", "install", "-D", "-o", "root", "-g", "root", "-m", "0555",
            str(Path(__file__).resolve()), str(staged_worker),
        ],
        cwd="/",
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
        check=False,
    )
    if stage_result.returncode != 0:
        raise RuntimeError(
            "could not stage read-only DynamicUser probe: " + stage_result.stdout
        )
    staged_stat = staged_worker.stat()
    report["worker_probe_staging"] = {
        "path": str(staged_worker),
        "uid": staged_stat.st_uid,
        "gid": staged_stat.st_gid,
        "mode": oct(staged_stat.st_mode & 0o7777),
        "readable_by_dynamic_user": bool(staged_stat.st_mode & 0o004),
        "not_writable_by_dynamic_user": not bool(staged_stat.st_mode & 0o002),
    }
    if (
        staged_stat.st_uid != 0
        or staged_stat.st_gid != 0
        or not (staged_stat.st_mode & 0o004)
        or (staged_stat.st_mode & 0o222)
    ):
        subprocess.run(
            ["sudo", "rm", "-f", str(staged_worker)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        raise PermissionError("staged DynamicUser probe is not root-owned read-only")
    worker_command = [PYTHON, "-I", "-S", str(staged_worker)]
    try:
        delegate = _run_systemd_case(
            "delegate",
            run_token,
            _base_properties(protect_cgroups=False)
            + ["Delegate=cpu memory pids"],
            worker_command + ["--worker", "delegate"],
        )
        delegate["worker"] = _parse_worker_result(delegate.get("stdout", ""))
        report["cases"]["dynamicuser_delegate_yes"] = delegate

        strict = _run_systemd_case(
            "strict",
            run_token,
            _base_properties(protect_cgroups=True),
            worker_command + ["--worker", "strict"],
        )
        strict["worker"] = _parse_worker_result(strict.get("stdout", ""))
        report["cases"]["dynamicuser_no_delegate_protected_cgroups"] = strict
    finally:
        remove_result = subprocess.run(
            ["sudo", "rm", "-f", str(staged_worker)],
            cwd="/",
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        report["worker_probe_staging"]["cleanup_exit_code"] = remove_result.returncode
        report["worker_probe_staging"]["cleanup_output"] = remove_result.stdout

    bwrap_command = _bwrap_command()
    bwrap_properties = _base_properties(protect_cgroups=True)
    auto = _run_systemd_case(
        "bwrap-auto",
        run_token,
        bwrap_properties,
        bwrap_command,
    )
    auto["inner_identity"] = _parse_inner_identity(auto.get("stdout", ""))
    auto["inner"] = _parse_inner_result(auto.get("stdout", ""))
    report["cases"]["dynamicuser_nnp_bwrap_auto_profile"] = auto
    auto_inner = auto.get("inner") or {}
    report["bwrap_auto_payload_executed"] = bool(auto_inner)
    report["bwrap_auto_payload_apparmor_label"] = (
        auto_inner.get("apparmor") if auto_inner else "NOT_REACHED"
    )

    profile_table = Path("/sys/kernel/security/apparmor/profiles")
    profile_result = subprocess.run(
        ["sudo", "-n", "cat", str(profile_table)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=5,
        check=False,
    )
    profiles = profile_result.stdout if profile_result.returncode == 0 else ""
    report["apparmor_profile_table_exit_code"] = profile_result.returncode
    report["apparmor_profile_table_error"] = (
        "" if profile_result.returncode == 0 else profile_result.stdout.strip()
    )
    report["apparmor_setup_profile_loaded"] = "frontier-ci-bwrap" in profiles
    report["apparmor_worker_profile_loaded"] = "frontier-ci-bwrap-worker" in profiles
    report["apparmor_profile_loaded"] = (
        report["apparmor_setup_profile_loaded"]
        and report["apparmor_worker_profile_loaded"]
    )
    explicit: dict[str, Any] | None = None
    if report["apparmor_profile_loaded"]:
        explicit = _run_systemd_case(
            "bwrap-profile",
            run_token,
            bwrap_properties + ["AppArmorProfile=frontier-ci-bwrap"],
            bwrap_command,
        )
        explicit["inner_identity"] = _parse_inner_identity(explicit.get("stdout", ""))
        explicit["inner"] = _parse_inner_result(explicit.get("stdout", ""))
    report["cases"]["dynamicuser_nnp_bwrap_explicit_apparmor_profile"] = explicit
    explicit_inner = explicit.get("inner") or {}
    report["bwrap_explicit_payload_executed"] = bool(explicit_inner)
    report["bwrap_explicit_payload_apparmor_label"] = (
        explicit_inner.get("apparmor") if explicit_inner else "NOT_REACHED"
    )

    # Capture kernel AppArmor denials after the canaries, not only before them.
    try:
        audit_result = subprocess.run(
            ["sudo", "journalctl", "-k", "-b", "--no-pager"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        report["apparmor_kernel_audit_exit_code"] = audit_result.returncode
        report["apparmor_kernel_audit"] = [
            line
            for line in audit_result.stdout.splitlines()
            if re.search(r"apparmor.*(DENIED|userns|exec)|userns.*apparmor", line, re.I)
        ]
    except Exception as exc:
        report["apparmor_kernel_audit_error"] = f"{type(exc).__name__}: {exc}"

    delegate_worker = delegate.get("worker") or {}
    strict_worker = strict.get("worker") or {}
    delegate_parent_escape = bool(
        (delegate_worker.get("parent_procs_migration") or {}).get("migrated")
        or (delegate_worker.get("parent_sibling_mkdir") or {}).get("allowed")
    )
    strict_names = (
        "cgroup.procs",
        "cgroup.subtree_control",
        "cpu.max",
        "memory.max",
        "pids.max",
    )
    strict_files_visible = bool(strict_worker) and all(
        not (strict_worker.get("unit_cgroup_files", {}).get(name) or {}).get("error")
        for name in strict_names
    )
    strict_write_denied = strict_files_visible and all(
        _permission_denied(
            strict_worker.get("unit_write_open", {}).get(name)
        )
        for name in strict_names
    )
    strict_child_denied = _permission_denied(
        strict_worker.get("own_child_mkdir")
    )
    strict_parent_denied = (
        _permission_denied(
            strict_worker.get("parent_sibling_mkdir")
        )
        and (strict_worker.get("parent_procs_migration") or {}).get("attempted") is True
        and (strict_worker.get("parent_procs_migration") or {}).get("migrated") is False
        and (strict_worker.get("parent_procs_migration") or {}).get("errno")
        in (errno.EACCES, errno.EPERM, errno.EROFS)
    )
    strict_control_pass = (
        strict.get("exit_code") == 0
        and strict_worker.get("cgroup_type") == "domain"
        and strict_write_denied
        and strict_child_denied
        and strict_parent_denied
    )
    host_identity_pass = bool(strict_worker) and (
        strict_worker.get("uid") != 0
        and strict_worker.get("uid") != report["supervisor_uid"]
        and strict_worker.get("euid") == strict_worker.get("uid")
        and strict_worker.get("gid") != report["supervisor_gid"]
        and strict_worker.get("egid") == strict_worker.get("gid")
    )

    def bwrap_pass(case: dict[str, Any] | None) -> bool:
        if not case or case.get("exit_code") != 0 or not case.get("cleanup_verified"):
            return False
        inner = case.get("inner") or {}
        unit_name = str(case.get("unit", ""))
        cgroup_read_error = inner.get("cgroup_read_error")
        payload_cgroup_denied = (
            isinstance(cgroup_read_error, dict)
            and cgroup_read_error.get("errno") == errno.EACCES
            and cgroup_read_error.get("error") == "PermissionError"
        )
        label = str(inner.get("apparmor", "")).strip()
        restricted_userns = (
            report.get("apparmor_restrict_unprivileged_userns") == "1"
        )
        apparmor_ok = (
            _is_worker_apparmor_stack(label)
            if restricted_userns
            else (label == "unconfined" or _is_worker_apparmor_stack(label))
        )
        # AF_UNIX is intentionally left available to the systemd TCB process,
        # not to the untrusted payload. In a stacked worker profile this probe
        # must fail with EACCES/EPERM and produce a matching AppArmor audit event.
        unix_socket_policy_ok = (
            inner.get("unix_socket_denied") is True
            and any(
                'apparmor="DENIED"' in line and 'family="unix"' in line
                for line in report.get("apparmor_kernel_audit", [])
            )
            if restricted_userns
            else True
        )
        workspace_canary_ok = (
            inner.get("workspace_canary_denied") is True
            and any(
                'apparmor="DENIED"' in line
                and 'operation="open"' in line
                and 'name="/workspace/deny-canary.txt"' in line
                for line in report.get("apparmor_kernel_audit", [])
            )
            if restricted_userns
            else True
        )
        # Explicit "deny userns" rules are not guaranteed to emit audit records.
        # The behavioral EACCES/EPERM result and exact stacked enforce label are
        # the relevant evidence; the host supervisor separately proves cgroup membership.
        worker_userns_ok = inner.get("userns_denied") is True
        observed_user_ns = inner.get("user_ns") or {}
        host_user_ns = report.get("host_user_ns") or {}
        observed_ns_link = observed_user_ns.get("link")
        host_ns_link = host_user_ns.get("link")
        user_ns_isolated = (
            type(observed_ns_link) is str
            and bool(observed_ns_link)
            and type(host_ns_link) is str
            and bool(host_ns_link)
            and observed_ns_link != host_ns_link
        )
        mountinfo = inner.get("mountinfo")
        no_cgroup_mount = isinstance(mountinfo, str) and bool(mountinfo.strip()) and not any(
            " - cgroup " in line or " - cgroup2 " in line
            for line in mountinfo.splitlines()
        )
        audit_ok = report.get("apparmor_kernel_audit_exit_code") == 0
        return (
            bool(unit_name)
            and inner.get("uid") == 65534
            and inner.get("no_new_privileges") == "1"
            and inner.get("cap_eff") == "0000000000000000"
            and apparmor_ok
            and unix_socket_policy_ok
            and workspace_canary_ok
            and worker_userns_ok
            and payload_cgroup_denied
            and user_ns_isolated
            and no_cgroup_mount
            and audit_ok
        )

    auto_pass = bwrap_pass(auto)
    explicit_pass = bwrap_pass(explicit)
    required_profile_missing = (
        report["apparmor_restrict_unprivileged_userns"] == "1"
        and not report.get("apparmor_profile_loaded")
    )
    bwrap_passed = (
        (auto_pass or explicit_pass)
        and not required_profile_missing
        and report.get("apparmor_kernel_audit_exit_code") == 0
    )
    cleanup_cases = (delegate, strict, auto, explicit)
    if report["apparmor_restrict_unprivileged_userns"] == "1":
        cleanup_passed = explicit is not None and all(
            case.get("cleanup_verified") is True for case in cleanup_cases if case is not None
        )
    else:
        cleanup_passed = all(
            case.get("cleanup_verified") is True for case in cleanup_cases if case is not None
        )

    report["classification"] = {
        "A01_delegate_grants_within_unit_subtree": (
            "YES"
            if (
                (delegate_worker.get("unit_cgroup") or {}).get("uid")
                == (delegate_worker.get("uid"))
                or (delegate_worker.get("own_child_mkdir") or {}).get("allowed")
                or (delegate_worker.get("same_unit_child_move") == "ALLOWED")
            )
            else "NOT_OBSERVED"
        ),
        "A01_parent_or_sibling_escape": "FAIL" if delegate_parent_escape else "DENIED",
        "host_identity_separation": "PASS" if host_identity_pass else "BLOCKED",
        "intended_no_delegate_cell": "PASS" if strict_control_pass else "BLOCKED",
        "A02_bwrap_nnp_apparmor": "PASS" if bwrap_passed else "BLOCKED",
        "bwrap_auto_profile": "PASS" if auto_pass else "FAIL",
        "bwrap_explicit_profile": (
            "PASS"
            if explicit_pass
            else ("NOT_RUN" if explicit is None else "FAIL")
        ),
    }

    # Passing means the intended non-delegated worker has no cgroup write
    # authority and Bubblewrap can establish the production namespace set
    # under NNP. The Delegate=yes case is a bounded, disposable diagnostic
    # showing what delegation would grant; it is not the target worker policy.
    report["status"] = (
        "PASS"
        if (
            strict_control_pass
            and host_identity_pass
            and bwrap_passed
            and not delegate_parent_escape
            and cleanup_passed
        )
        else "BLOCKED"
    )

    try:
        raw_audit = report.get("apparmor_kernel_audit", [])
        (evidence_dir / "github_actions_aeda_apparmor_kernel_audit.txt").write_text(
            "\n".join(raw_audit) + ("\n" if raw_audit else ""),
            encoding="utf-8",
        )
        (evidence_dir / "github_actions_aeda_dynamicuser_attacks.json").write_text(
            json.dumps(report, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        print(f"could not persist AEDA evidence: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    print(json.dumps(report, sort_keys=True, indent=2))
    print(f"AEDA_DYNAMICUSER_CELL={report['status']}")
    # The workflow has a separate final gate after the existing lifecycle suite,
    # so diagnostics can run without suppressing the already-frozen regression suite.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
