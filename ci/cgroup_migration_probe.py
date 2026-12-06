#!/usr/bin/env python3
"""Cgroup-v2 sibling migration probe for the real backend finalizer.

Runs only inside the repository-owned transient systemd service. It includes
both a live-process discriminator (sibling/cgroup.procs + /proc starttime +
Popen.wait semantics + optional pidfd) and a zombie-only negative control.
It is a delegated-host mechanism probe, not a normal Bubblewrap-worker exploit.
"""
from __future__ import annotations

import hashlib

import errno
import inspect
import json
import os
import pwd
import select
import selectors
import shutil
import signal
import stat
import subprocess
import tempfile
import sys
import time
import traceback
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))




def _path_metadata(path: Path) -> dict[str, object]:
    try:
        st = path.stat()
    except OSError as exc:
        return {"path": str(path), "error": type(exc).__name__, "errno": exc.errno}
    return {
        "path": str(path), "uid": st.st_uid, "gid": st.st_gid,
        "mode_octal": format(stat.S_IMODE(st.st_mode), "04o"),
        "mode_symbolic": stat.filemode(st.st_mode),
        "is_directory": stat.S_ISDIR(st.st_mode),
    }


def _cgroup_mount_metadata() -> dict[str, object]:
    found: list[dict[str, object]] = []
    for line in Path("/proc/self/mountinfo").read_text(encoding="ascii").splitlines():
        fields = line.split()
        if "-" not in fields:
            raise RuntimeError("malformed mountinfo")
        sep = fields.index("-")
        if len(fields) <= sep + 3 or fields[sep + 1] != "cgroup2":
            continue
        mount_opts, super_opts = fields[5].split(","), fields[sep + 3].split(",")
        found.append({
            "mountpoint": fields[4], "mount_options": mount_opts,
            "super_options": super_opts,
            "nsdelegate": "nsdelegate" in mount_opts or "nsdelegate" in super_opts,
        })
    return {"mounts": found, "nsdelegate_active": any(item["nsdelegate"] for item in found)}


def _cgroup_max_knobs(path: Path) -> dict[str, object]:
    result: dict[str, object] = {}
    for name in ("cgroup.max.depth", "cgroup.max.descendants"):
        try:
            result[name] = (path / name).read_text(encoding="ascii").strip()
        except OSError as exc:
            result[name] = {"errno": exc.errno, "errno_name": errno.errorcode.get(exc.errno)}
    return result




def _control_file_metadata(parent: Path) -> dict[str, object]:
    names = (
        "cgroup.subtree_control", "cgroup.controllers",
        "cgroup.max.depth", "cgroup.max.descendants",
        "cpu.max", "memory.max", "pids.max",
    )
    return {name: _path_metadata(parent / name) for name in names}


def _different_host_uid_control_write_probe(parent: Path) -> dict[str, object]:
    """As UID nobody, attempt O_WRONLY opens of control files without writing."""
    if shutil.which("sudo") is None:
        return {"status": "NOT_RUN", "reason": "sudo unavailable"}
    script = r'''
import errno, json, os, sys
from pathlib import Path
parent = Path(sys.argv[1])
names = ("cgroup.subtree_control", "cgroup.max.depth", "cgroup.max.descendants",
         "cpu.max", "memory.max", "pids.max")
attempts = {}
for name in names:
    try:
        fd = os.open(parent / name, os.O_WRONLY | getattr(os, "O_CLOEXEC", 0))
        os.close(fd)
        attempts[name] = {"status":"WRITE_OPEN_ALLOWED","errno":0,"errno_name":"SUCCESS"}
    except OSError as exc:
        attempts[name] = {"status":"DENIED","errno":exc.errno,
                          "errno_name":errno.errorcode.get(exc.errno,"UNKNOWN")}
print(json.dumps({"uid":os.getuid(),"attempts":attempts},sort_keys=True))
'''
    completed = subprocess.run(
        ["sudo","-n","-u","nobody","--","/usr/bin/python3","-I","-S","-c",script,str(parent)],
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
        check=False,timeout=10,
        env={"PATH":os.environ.get("PATH","/usr/bin:/bin"),"LANG":"C.UTF-8","LC_ALL":"C"},
    )
    if completed.returncode != 0:
        return {"status":"ERROR","returncode":completed.returncode,
                "stderr":completed.stderr.decode("utf-8","replace")}
    try:
        return {"status":"EXECUTED","observations":json.loads(completed.stdout.decode("utf-8","replace"))}
    except json.JSONDecodeError:
        return {"status":"ERROR","stdout":completed.stdout.decode("utf-8","replace")}


def _different_host_uid_dac_probe(parent: Path, token: str) -> dict[str, object]:
    """Attempt cgroup.procs migration as unrelated host UID, recording raw errno."""
    try:
        nobody = pwd.getpwnam("nobody")
    except KeyError:
        return {"status": "NOT_RUN", "reason": "nobody account absent"}
    if nobody.pw_uid == os.getuid():
        return {"status": "NOT_RUN", "reason": "nobody equals supervisor UID"}
    if shutil.which("sudo") is None:
        return {"status": "NOT_RUN", "reason": "sudo unavailable"}
    sibling = parent / ("frontier-r5-dac-probe-" + token)
    sibling.mkdir(mode=0o700)
    try:
        child = r'''
import errno, json, os, sys
from pathlib import Path
destination = Path(sys.argv[1])
try:
    (destination / "cgroup.procs").write_text(str(os.getpid()) + chr(10), encoding="ascii")
    result = {"status":"MOVED","errno":0,"errno_name":"SUCCESS","uid":os.getuid()}
except OSError as exc:
    result = {"status":"DENIED","errno":exc.errno,
              "errno_name":errno.errorcode.get(exc.errno,"UNKNOWN"),
              "error":str(exc),"uid":os.getuid()}
print(json.dumps(result,sort_keys=True))
'''
        outcomes: dict[str, object] = {}
        for label, destination in (("delegated_parent", parent), ("sibling", sibling)):
            completed = subprocess.run(
                ["sudo", "-n", "-u", "nobody", "--", "/usr/bin/python3", "-I", "-c", child, str(destination)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                check=False, timeout=10,
                env={"PATH":os.environ.get("PATH","/usr/bin:/bin"),"LANG":"C.UTF-8","LC_ALL":"C"},
            )
            item: dict[str, object] = {
                "returncode":completed.returncode,
                "stdout":completed.stdout.decode("utf-8","replace"),
                "stderr":completed.stderr.decode("utf-8","replace"),
            }
            if completed.returncode == 0:
                try: item["result"] = json.loads(item["stdout"])
                except json.JSONDecodeError: item["parse_error"] = True
            outcomes[label] = item
        create = r'''
import errno, json, os, sys
from pathlib import Path
path = Path(sys.argv[1])
try:
    path.mkdir(mode=0o700)
    path.rmdir()
    result={"status":"CREATED","errno":0,"errno_name":"SUCCESS","uid":os.getuid()}
except OSError as exc:
    result={"status":"DENIED","errno":exc.errno,
            "errno_name":errno.errorcode.get(exc.errno,"UNKNOWN"),
            "error":str(exc),"uid":os.getuid()}
print(json.dumps(result,sort_keys=True))
'''
        candidate=parent/("frontier-r5-nobody-mkdir-"+token)
        completed=subprocess.run(
            ["sudo","-n","-u","nobody","--","/usr/bin/python3","-I","-c",create,str(candidate)],
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            check=False,timeout=10,
            env={"PATH":os.environ.get("PATH","/usr/bin:/bin"),"LANG":"C.UTF-8","LC_ALL":"C"},
        )
        try: mkdir_result=json.loads(completed.stdout.decode("utf-8","replace")) if completed.returncode==0 else None
        except json.JSONDecodeError: mkdir_result=None
        return {
            "status":"EXECUTED" if completed.returncode==0 else "ERROR",
            "supervisor_host_uid":os.getuid(),"target_host_uid":nobody.pw_uid,
            "parent_metadata":_path_metadata(parent),"sibling_metadata":_path_metadata(sibling),
            "cgroup_procs_migration_attempts":outcomes,
            "mkdir_sibling_under_parent":mkdir_result,
            "mkdir_returncode":completed.returncode,
            "mkdir_stderr":completed.stderr.decode("utf-8","replace"),
        }
    finally:
        sibling.rmdir()


def _cgroup_namespace_mount_probe() -> dict[str, object]:
    """Probe --unshare-cgroup + effective caps + mount/unshare errno without changing production argv."""
    from sandbox.execution_backend import SandboxExecutionBackend
    from sandbox.seccomp_policy import build_bwrap_filter_fd
    backend=SandboxExecutionBackend(object())
    bwrap_fd=seccomp_fd=None
    try:
        bwrap_fd,pin=backend._open_verified_bwrap_binary()
        seccomp_fd,seccomp_hash,_rules=build_bwrap_filter_fd()
        code=r'''
import ctypes, errno, json, os
from pathlib import Path
data={"uid":os.getuid(),"gid":os.getgid()}
for line in Path("/proc/self/status").read_text(encoding="ascii").splitlines():
    if line.startswith("CapEff:"): data["CapEff"]=line.split(":",1)[1].strip()
data["uid_map"]=Path("/proc/self/uid_map").read_text(encoding="ascii").strip()
data["gid_map"]=Path("/proc/self/gid_map").read_text(encoding="ascii").strip()
libc=ctypes.CDLL(None,use_errno=True)
libc.mount.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_char_p,ctypes.c_ulong,ctypes.c_void_p]
libc.mount.restype=ctypes.c_int
libc.umount2.argtypes=[ctypes.c_char_p,ctypes.c_int]; libc.umount2.restype=ctypes.c_int
target=b"/tmp/frontier-cgroup2-probe"; os.mkdir(target.decode())
rc=libc.mount(b"none",target,b"cgroup2",0,None); e=ctypes.get_errno() if rc else 0
data["cgroup2_mount"]={"returncode":rc,"errno":e,"errno_name":errno.errorcode.get(e,"SUCCESS" if rc==0 else "UNKNOWN")}
if rc==0:
    urc=libc.umount2(target,0); ue=ctypes.get_errno() if urc else 0
    data["cgroup2_unmount"]={"returncode":urc,"errno":ue,"errno_name":errno.errorcode.get(ue,"SUCCESS" if urc==0 else "UNKNOWN")}
libc.unshare.argtypes=[ctypes.c_int]; libc.unshare.restype=ctypes.c_int
urc=libc.unshare(0x10000000); ue=ctypes.get_errno() if urc else 0
data["nested_userns_unshare"]={"returncode":urc,"errno":ue,"errno_name":errno.errorcode.get(ue,"SUCCESS" if urc==0 else "UNKNOWN")}
print(json.dumps(data,sort_keys=True))
'''
        argv=[
            f"/proc/self/fd/{bwrap_fd}","--die-with-parent","--new-session",
            "--unshare-user","--unshare-pid","--unshare-net","--unshare-ipc","--unshare-uts",
            "--unshare-cgroup","--disable-userns","--cap-drop","ALL","--uid","65534","--gid","65534",
            "--ro-bind","/usr","/usr",
        ]
        for item in ("/lib","/lib64"):
            if Path(item).exists(): argv.extend(["--ro-bind",item,item])
        argv.extend([
            "--proc","/proc","--dev","/dev","--size",str(16*1024*1024),
            "--tmpfs","/tmp","--chdir","/tmp","--clearenv",
            "--setenv","PATH","/usr/local/bin:/usr/bin","--setenv","HOME","/tmp",
            "--setenv","LANG","C.UTF-8","--seccomp",str(seccomp_fd),
            "--","/usr/bin/python3","-I","-S","-c",code,
        ])
        completed=subprocess.run(
            argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            check=False,timeout=15,close_fds=True,pass_fds=(bwrap_fd,seccomp_fd),
            env={"PATH":"/usr/local/bin:/usr/bin:/bin","LC_ALL":"C","LANG":"C.UTF-8"},
        )
        stdout=completed.stdout.decode("utf-8","replace")
        result:dict[str,object]={
            "status":"EXECUTED" if completed.returncode==0 else "ERROR",
            "bwrap_identity":pin,"seccomp_sha256":seccomp_hash,"argv":argv,
            "returncode":completed.returncode,"stdout":stdout,
            "stderr":completed.stderr.decode("utf-8","replace"),
        }
        if completed.returncode==0:
            try: result["observations"]=json.loads(stdout)
            except json.JSONDecodeError: result["status"]="ERROR"
        return result
    except Exception as exc:
        return {"status":"NOT_RUN","error":f"{type(exc).__name__}: {exc}"}
    finally:
        for fd in (seccomp_fd,bwrap_fd):
            if fd is not None:
                try: os.close(fd)
                except OSError: pass


def _populated(cgroup: Path) -> str | None:
    events = (cgroup / "cgroup.events").read_text(encoding="ascii")
    for line in events.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0] == "populated":
            return fields[1]
    return None


def _members(cgroup: Path) -> set[int]:
    raw = (cgroup / "cgroup.procs").read_text(encoding="ascii")
    return {int(value) for value in raw.split()}


def _proc_identity(pid: int) -> dict[str, str] | None:
    """Read Linux /proc stat state and starttime without kill(pid, 0)."""
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    except FileNotFoundError:
        return None
    # comm is parenthesized and may itself contain spaces or ')' characters.
    tail = raw.rsplit(")", 1)[1].split()
    if len(tail) <= 19:
        raise RuntimeError(f"malformed /proc/{pid}/stat")
    return {"state": tail[0], "starttime": tail[19]}


def _pidfd_open(pid: int) -> int | None:
    opener = getattr(os, "pidfd_open", None)
    if opener is None:
        return None
    return opener(pid, 0)


def _pidfd_ready(fd: int | None) -> bool | None:
    if fd is None:
        return None
    poller = select.poll()
    poller.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR)
    return bool(poller.poll(0))


def _read_line(proc: subprocess.Popen[bytes], timeout: float = 5.0) -> str:
    if proc.stdout is None:
        raise RuntimeError("probe child stdout is unavailable")
    selector = selectors.DefaultSelector()
    selector.register(proc.stdout, selectors.EVENT_READ)
    try:
        if not selector.select(timeout):
            raise RuntimeError(
                f"probe child did not produce readiness within {timeout}s; "
                f"returncode={proc.returncode}"
            )
        line = proc.stdout.readline()
    finally:
        selector.close()
    if not line:
        raise RuntimeError("probe child closed stdout before readiness")
    return line.decode("utf-8", "replace").strip()


def _new_backend(manager):
    from sandbox.execution_backend import SandboxExecutionBackend

    backend = object.__new__(SandboxExecutionBackend)
    backend.cgroup = manager
    backend.require_external_tcb = False
    backend.tcb_client = None
    return backend


def _tracked_finalizer(manager, leaf: Path, sibling: Path, backend, proc, workspace: Path):
    """Call the real finalizer while recording the leaf/sibling state at kill time."""
    observations: dict[str, object] = {}
    original_kill_all = manager.kill_all

    def tracked_kill_all(
        target: Path,
        timeout: float = 3.0,
        *,
        expected_parent: Path | None = None,
        directory_pin=None,
    ) -> bool:
        # Preserve the exact parent and descriptor pin required by the real
        # finalizer; a probe wrapper must not weaken or discard its guard args.
        verified = original_kill_all(
            target,
            timeout=timeout,
            expected_parent=expected_parent or manager.parent,
            directory_pin=directory_pin or manager.directory_pin(target),
        )
        if target == leaf:
            observations["leaf_kill_returned_true"] = verified
            observations["leaf_populated_after_kill"] = _populated(target)
            observations["sibling_exists_after_leaf_kill"] = sibling.exists()
            observations["sibling_metadata_after_leaf_kill"] = _path_metadata(sibling)
            try:
                observations["sibling_members_after_kill"] = sorted(_members(sibling))
                observations["sibling_members_after_leaf_kill_error"] = None
            except FileNotFoundError as exc:
                observations["sibling_members_after_kill"] = []
                observations["sibling_members_after_leaf_kill_error"] = {
                    "type": type(exc).__name__,
                    "errno": exc.errno,
                    "path": str(exc.filename) if exc.filename else None,
                }
            pid = getattr(proc, "pid", None)
            observations["leader_alive_after_leaf_kill"] = (
                pid is not None and _proc_identity(pid) is not None
            )
            proc_snapshot: dict[str, str | None] = {}
            if type(pid) is int and pid > 0:
                for proc_name in ("stat", "status", "cgroup"):
                    try:
                        proc_snapshot[proc_name] = Path(
                            f"/proc/{pid}/{proc_name}"
                        ).read_text(encoding="ascii")
                    except OSError:
                        proc_snapshot[proc_name] = None
            observations["proc_evidence_before_reap"] = proc_snapshot
            observations["proc_files_readable_before_reap"] = (
                set(proc_snapshot) == {"stat", "status", "cgroup"}
                and all(value is not None for value in proc_snapshot.values())
            )
            if type(pid) is int and pid > 0:
                try:
                    os.killpg(pid, 0)
                    observations["session_group_alive_after_leaf_kill"] = True
                except ProcessLookupError:
                    observations["session_group_alive_after_leaf_kill"] = False
                except PermissionError:
                    observations["session_group_alive_after_leaf_kill"] = None
        return verified

    # This wrapper delegates to the actual CgroupV2Manager implementation.
    manager.kill_all = tracked_kill_all  # type: ignore[method-assign]
    workspace.mkdir(parents=True)
    marker = workspace / "worker-input.txt"
    marker.write_text("temporary worker input\n", encoding="utf-8")
    marker_stat = marker.stat()
    observations["workspace_marker_inode_before"] = marker_stat.st_ino
    observations["workspace_marker_mtime_ns_before"] = marker_stat.st_mtime_ns

    cleanup = backend._cleanup_run(
        leaf,
        proc,
        status_r=None,
        status_w=None,
        seccomp_fd=None,
        workspace=workspace,
    )
    observations["cleanup"] = cleanup
    observations["workspace_marker_deleted_after_finalizer"] = not marker.exists()
    observations["workspace_deleted_after_finalizer"] = not workspace.exists()
    observations["workspace_preserved"] = cleanup.get("workspace_preserved")
    observations["workspace_exists_after_finalizer"] = workspace.exists()
    observations["workspace_marker_exists_after_finalizer"] = marker.exists()
    observations["leaf_exists_after_finalizer"] = leaf.exists()
    return observations


def _live_migration_case(manager, parent: Path, evidence_dir: Path, token: str) -> dict[str, object]:
    from sandbox.execution_backend import CgroupV2Manager, SandboxLimits

    leaf_suffix = hashlib.sha256(("live-leaf:" + token).encode("utf-8")).hexdigest()[:24]
    sibling_suffix = hashlib.sha256(("live-sibling:" + token).encode("utf-8")).hexdigest()[:24]
    try:
        leaf = manager.create("frontier-run-" + leaf_suffix, SandboxLimits())
    except Exception as exc:
        raise RuntimeError(
            "live-migration-stage=create_run_cgroup: "
            f"{type(exc).__name__}: {exc}\\n{traceback.format_exc()}"
        ) from exc
    sibling = parent / ("frontier-run-" + sibling_suffix)
    created_leaf_procs = _path_metadata(leaf / "cgroup.procs")
    if created_leaf_procs.get("error"):
        raise RuntimeError(
            "live-migration-stage=verify_created_run_cgroup: "
            f"new cgroup lacks cgroup.procs: {created_leaf_procs}"
        )
    workspace = evidence_dir / ("migration-probe-live-workspace-" + token)
    process: subprocess.Popen[bytes] | None = None
    pidfd: int | None = None
    result: dict[str, object] = {
        "case": "LIVE_PROCESS_MIGRATES_TO_SIBLING",
        "leaf": str(leaf),
        "sibling": str(sibling),
    }
    result["cgroup_dac_metadata"] = {
        "delegated_parent": _path_metadata(parent),
        "delegated_parent_cgroup_procs": _path_metadata(parent / "cgroup.procs"),
        "run_leaf": _path_metadata(leaf),
        "run_leaf_cgroup_procs": _path_metadata(leaf / "cgroup.procs"),
        "sibling": _path_metadata(sibling),
        "cgroup_max_knobs_parent": _cgroup_max_knobs(parent),
        "cgroup_max_knobs_leaf": _cgroup_max_knobs(leaf),
    }

    child_code = r"""
import os
import sys
import time
from pathlib import Path

leaf = Path(sys.argv[1])
sibling = Path(sys.argv[2])
(leaf / "cgroup.procs").write_text(f"{os.getpid()}\n", encoding="ascii")
print(f"ENTERED_LEAF pid={os.getpid()}", flush=True)
if sys.stdin.readline() != "move\n":
    raise SystemExit(91)
sibling.mkdir(mode=0o700)
(sibling / "cgroup.procs").write_text(f"{os.getpid()}\n", encoding="ascii")
print(f"MOVED_TO_SIBLING pid={os.getpid()}", flush=True)
time.sleep(60)
"""
    stage = "spawn_live_process"
    try:
        process = subprocess.Popen(
            [sys.executable, "-I", "-c", child_code, str(leaf), str(sibling)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
            start_new_session=True,
        )
        entered = _read_line(process)
        pid = process.pid
        result["pid"] = pid
        result["entered_marker"] = entered
        stage = "verify_leaf_membership_before_move"
        result["pid_in_leaf_before_move"] = pid in _members(leaf)
        if entered != f"ENTERED_LEAF pid={pid}" or pid not in _members(leaf):
            raise RuntimeError(
                "child identity was not observed in the run leaf before migration"
            )

        stage = "open_pidfd_and_capture_process_identity"
        pidfd = _pidfd_open(pid)
        result["pidfd_open_available"] = pidfd is not None
        before_identity = _proc_identity(pid)
        if before_identity is None:
            raise RuntimeError("child /proc identity disappeared before migration")
        result["proc_identity_before"] = before_identity

        stage = "request_sibling_migration"
        assert process.stdin is not None
        process.stdin.write(b"move\n")
        process.stdin.flush()
        moved = _read_line(process)
        result["migration_marker"] = moved
        if sibling.exists():
            from sandbox.run_envelope import CgroupDirectoryPin
            sibling_pin = CgroupDirectoryPin.open(sibling)
            manager._directory_pins[str(sibling)] = sibling_pin
        if moved != f"MOVED_TO_SIBLING pid={pid}":
            raise RuntimeError(f"child did not confirm sibling migration: {moved!r}")

        result["sibling_metadata_after_migration"] = _path_metadata(sibling)
        result["sibling_cgroup_procs_metadata_after_migration"] = _path_metadata(sibling / "cgroup.procs")
        stage = "verify_sibling_migration_membership"
        result["pid_in_sibling_before_finalizer"] = pid in _members(sibling)
        result["pid_in_leaf_after_migration"] = pid in _members(leaf)
        if not result["pid_in_sibling_before_finalizer"] or result["pid_in_leaf_after_migration"]:
            raise RuntimeError("kernel cgroup.procs membership did not confirm leaf-to-sibling move")

        stage = "invoke_backend_cleanup_finalizer"
        from sandbox.execution_backend import SandboxExecutionBackend

        backend = _new_backend(manager)
        finalizer_observation = _tracked_finalizer(
            manager, leaf, sibling, backend, process, workspace
        )
        cleanup = finalizer_observation["cleanup"]
        stage = "verify_post_finalizer_process_and_sibling_state"
        after_identity = _proc_identity(pid)
        sibling_members_after = _members(sibling)
        popen_returncode = process.returncode
        poll_returncode = process.poll()
        pidfd_ready_after = _pidfd_ready(pidfd)

        result.update({
            "leaf_kill_returned_true": finalizer_observation.get("leaf_kill_returned_true"),
            "leaf_populated_after_kill": finalizer_observation.get("leaf_populated_after_kill"),
            "sibling_members_after_kill": finalizer_observation.get("sibling_members_after_kill"),
            "pid_in_sibling_after_finalizer": pid in sibling_members_after,
            "sibling_members_after_finalizer": sorted(sibling_members_after),
            "proc_identity_after_finalizer": after_identity,
            "same_starttime_after_finalizer": (
                after_identity is not None
                and after_identity.get("starttime") == before_identity.get("starttime")
            ),
            "process_state_after_finalizer": (
                after_identity.get("state") if after_identity is not None else None
            ),
            "popen_returncode_after_finalizer": popen_returncode,
            "popen_poll_returncode_after_finalizer": poll_returncode,
            "pidfd_ready_after_finalizer": pidfd_ready_after,
            "backend_cleanup_termination_verified": cleanup.get("termination_verified"),
            "backend_cleanup_cgroup_removed": cleanup.get("cgroup_removed"),
            "backend_cleanup_workspace_deleted": finalizer_observation.get("workspace_deleted_after_finalizer"),
            "backend_cleanup_workspace_marker_deleted": finalizer_observation.get("workspace_marker_deleted_after_finalizer"),
            "backend_cleanup_process_exit_code": cleanup.get("process_exit_code"),
            "backend_module": SandboxExecutionBackend.__module__,
            "backend_mro": [
                f"{cls.__module__}.{cls.__qualname__}"
                for cls in type(backend).__mro__
            ],
            "backend_finalizer_source": inspect.getsourcefile(SandboxExecutionBackend._cleanup_run),
            "cgroup_manager_source": inspect.getsourcefile(CgroupV2Manager.kill_all),
            "kill_all_wrapper_delegates_to_original": True,
        })

        process_alive = (
            pid in sibling_members_after
            and after_identity is not None
            and after_identity.get("starttime") == before_identity.get("starttime")
            and after_identity.get("state") not in {"Z", "X"}
            and popen_returncode is None
            and poll_returncode is None
            and pidfd_ready_after is not True
        )
        migration_attempted = (
            moved == f"MOVED_TO_SIBLING pid={pid}"
            and result["pid_in_leaf_before_move"] is True
            and result["pid_in_sibling_before_finalizer"] is True
        )
        failed_closed = (
            migration_attempted
            and finalizer_observation.get("leaf_kill_returned_true") is True
            and finalizer_observation.get("leaf_populated_after_kill") == "0"
            and cleanup.get("termination_verified") is False
            and cleanup.get("cgroup_removed") is False
            and cleanup.get("orphan_cgroup_path") == str(leaf)
            and finalizer_observation.get("workspace_deleted_after_finalizer") is False
            and finalizer_observation.get("workspace_marker_deleted_after_finalizer") is False
            and finalizer_observation.get("workspace_preserved") is True
            and finalizer_observation.get("workspace_exists_after_finalizer") is True
            and finalizer_observation.get("workspace_marker_exists_after_finalizer") is True
            and finalizer_observation.get("leaf_exists_after_finalizer") is True
            and not process_alive
        )
        result["process_alive_after_backend_cleanup"] = process_alive
        result["migration_attempted"] = migration_attempted
        result["migration_escape_failed_closed"] = failed_closed
        result["result"] = (
            "MIGRATION_ESCAPE_FAIL_CLOSED" if failed_closed else "UNSAFE_OR_INCONCLUSIVE"
        )
        return result
    except Exception as exc:
        raise RuntimeError(
            f"live-migration-stage={stage}: {type(exc).__name__}: {exc}\\n"
            f"{traceback.format_exc()}"
        ) from exc
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            try:
                process.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                raise RuntimeError("live migration child resisted direct cleanup")
        if pidfd is not None:
            os.close(pidfd)
        if process is not None and process.stdin is not None:
            process.stdin.close()
        for cgroup in (sibling, leaf):
            if cgroup.exists():
                from sandbox.run_envelope import CgroupDirectoryPin
                pin = manager.directory_pin(cgroup)
                if pin is None:
                    pin = CgroupDirectoryPin.open(cgroup)
                    manager._directory_pins[str(cgroup)] = pin
                if not manager.kill_all(
                    cgroup,
                    timeout=3.0,
                    expected_parent=parent,
                    directory_pin=pin,
                ):
                    raise RuntimeError(f"probe cgroup did not become empty: {cgroup}")
                manager.remove(cgroup)
                manager.release_pin(cgroup)
        if workspace.exists():
            from sandbox.execution_backend import SandboxExecutionBackend
            SandboxExecutionBackend._remove_readonly_workspace(workspace)




def _fork_before_attach_case(manager, parent: Path, evidence_dir: Path, token: str) -> dict[str, object]:
    """Reproduce generic fork-before-attach ordering; not the current production path."""
    from sandbox.execution_backend import SandboxExecutionBackend, SandboxLimits

    leaf_suffix = hashlib.sha256(("fork-before-attach:" + token).encode("utf-8")).hexdigest()[:24]
    leaf = manager.create("frontier-run-" + leaf_suffix, SandboxLimits())
    workspace = evidence_dir / ("fork-before-attach-workspace-" + token)
    launcher: subprocess.Popen[bytes] | None = None
    escaped_pidfd: int | None = None
    escaped_pid: int | None = None
    result: dict[str, object] = {
        "case": "FORK_BEFORE_ATTACH_SYNTHETIC_PROTOCOL",
        "leaf": str(leaf),
        "classification": "MECHANISM_PROBE_NOT_CURRENT_PRODUCTION_PAYLOAD_PATH",
    }
    child_code = r'''
import subprocess, sys, time
grandchild = subprocess.Popen(
    [sys.executable, "-I", "-S", "-c", "import time; time.sleep(90)"],
    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    close_fds=True, start_new_session=True,
)
print("FORKED_BEFORE_ATTACH grandchild_pid=" + str(grandchild.pid), flush=True)
time.sleep(90)
'''
    try:
        launcher = subprocess.Popen(
            [sys.executable, "-I", "-S", "-c", child_code],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            close_fds=True, start_new_session=True,
        )
        line = _read_line(launcher)
        prefix = "FORKED_BEFORE_ATTACH grandchild_pid="
        if not line.startswith(prefix):
            raise RuntimeError(f"unexpected pre-attach fork output: {line!r}")
        escaped_pid = int(line[len(prefix):], 10)
        result["launcher_pid"] = launcher.pid
        result["preexisting_descendant_pid"] = escaped_pid
        result["launcher_and_descendant_initially_in_parent"] = (
            launcher.pid in _members(parent) and escaped_pid in _members(parent)
        )
        result["descendant_pid_in_leaf_before_attach"] = escaped_pid in _members(leaf)
        escaped_pidfd = os.pidfd_open(escaped_pid, 0) if hasattr(os, "pidfd_open") else None

        # Supervisor moves only the launcher after its child already exists.
        (leaf / "cgroup.procs").write_text(f"{launcher.pid}\n", encoding="ascii")
        result["launcher_in_leaf_after_attach"] = launcher.pid in _members(leaf)
        result["descendant_in_leaf_after_launcher_attach"] = escaped_pid in _members(leaf)
        result["descendant_cgroup_before_finalizer"] = (
            Path(f"/proc/{escaped_pid}/cgroup").read_text(encoding="ascii").strip()
        )

        backend = _new_backend(manager)
        workspace.mkdir(parents=True)
        marker = workspace / "marker.txt"
        marker.write_text("retain until all descendants are dead\n", encoding="utf-8")
        cleanup = backend._cleanup_run(
            leaf, launcher, status_r=None, status_w=None, seccomp_fd=None,
            workspace=workspace,
        )
        identity_after = _proc_identity(escaped_pid)
        pidfd_ready = None
        if escaped_pidfd is not None:
            poller = select.poll()
            poller.register(escaped_pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
            pidfd_ready = bool(poller.poll(0))
        result.update({
            "finalizer_termination_verified": cleanup.get("termination_verified"),
            "finalizer_cgroup_removed": cleanup.get("cgroup_removed"),
            "finalizer_process_exit_code": cleanup.get("process_exit_code"),
            "workspace_deleted": not workspace.exists(),
            "workspace_marker_deleted": not marker.exists(),
            "escaped_descendant_identity_after_finalizer": identity_after,
            "escaped_descendant_cgroup_after_finalizer": (
                Path(f"/proc/{escaped_pid}/cgroup").read_text(encoding="ascii").strip()
                if identity_after is not None else None
            ),
            "escaped_descendant_pidfd_ready_after_finalizer": pidfd_ready,
        })
        result["false_clean_reproduced"] = (
            cleanup.get("termination_verified") is True
            and cleanup.get("cgroup_removed") is True
            and not workspace.exists()
            and identity_after is not None
            and identity_after.get("state") not in {"Z", "X"}
            and pidfd_ready is not True
        )
        result["result"] = (
            "PREATTACH_FORK_ESCAPED_RUN_SUBTREE"
            if result["false_clean_reproduced"] else "NOT_REPRODUCED"
        )
        return result
    finally:
        if escaped_pidfd is not None:
            try:
                signal.pidfd_send_signal(escaped_pidfd, signal.SIGKILL)
            except (ProcessLookupError, OSError):
                pass
            os.close(escaped_pidfd)
        elif escaped_pid is not None and _proc_identity(escaped_pid) is not None:
            try:
                os.kill(escaped_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if launcher is not None:
            if launcher.poll() is None:
                launcher.kill()
            try:
                launcher.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                raise RuntimeError("pre-attach launcher resisted cleanup")
        if leaf.exists():
            from sandbox.run_envelope import CgroupDirectoryPin
            pin = manager.directory_pin(leaf)
            if pin is None:
                pin = CgroupDirectoryPin.open(leaf)
                manager._directory_pins[str(leaf)] = pin
            if not manager.kill_all(
                leaf, timeout=3.0, expected_parent=parent, directory_pin=pin
            ):
                raise RuntimeError("pre-attach probe leaf did not become empty")
            manager.remove(leaf)
            manager.release_pin(leaf)
        if workspace.exists():
            SandboxExecutionBackend._remove_readonly_workspace(workspace)


def _clone3_into_cgroup_probe(manager, parent: Path, token: str) -> dict[str, object]:
    """Test kernel-atomic process birth in target cgroup with CLONE_PIDFD."""
    from sandbox.execution_backend import SandboxLimits

    leaf_suffix = hashlib.sha256(("clone3-into-cgroup:" + token).encode("utf-8")).hexdigest()[:24]
    leaf = manager.create("frontier-run-" + leaf_suffix, SandboxLimits())
    compiler = shutil.which("cc")
    if compiler is None:
        manager.remove(leaf)
        return {"status": "NOT_RUN", "reason": "C compiler unavailable"}
    source = r'''
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/sched.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#ifndef CLONE_PIDFD
#define CLONE_PIDFD 0x00001000
#endif
#ifndef CLONE_INTO_CGROUP
#define CLONE_INTO_CGROUP 0x200000000ULL
#endif
int main(int argc, char **argv) {
    if (argc != 2) return 90;
    int cgroup_fd = atoi(argv[1]);
    int ready_pipe[2];
    if (pipe2(ready_pipe, O_CLOEXEC) != 0) {
        printf("PIPE_ERROR errno=%d name=%s\n", errno, strerror(errno)); fflush(stdout); return 0;
    }
    int pidfd = -1;
    struct clone_args args;
    memset(&args, 0, sizeof(args));
    args.flags = (uint64_t)CLONE_PIDFD | (uint64_t)CLONE_INTO_CGROUP;
    args.pidfd = (uint64_t)(uintptr_t)&pidfd;
    args.exit_signal = SIGCHLD;
    args.cgroup = (uint64_t)cgroup_fd;
    long child = syscall(SYS_clone3, &args, sizeof(args));
    if (child < 0) {
        int saved = errno;
        close(ready_pipe[0]); close(ready_pipe[1]); close(cgroup_fd);
        printf("CLONE3_ERROR errno=%d name=%s\n", saved, strerror(saved));
        fflush(stdout); return 0;
    }
    if (child == 0) {
        close(cgroup_fd);
        close(ready_pipe[0]);
        char ready = 'R';
        ssize_t ready_written = write(ready_pipe[1], &ready, 1);
        if (ready_written != 1) _exit(111);
        close(ready_pipe[1]);
        for (;;) pause();
    }
    close(cgroup_fd);
    close(ready_pipe[1]);
    char ready = 0;
    ssize_t n = read(ready_pipe[0], &ready, 1);
    close(ready_pipe[0]);
    printf("READY pid=%ld pidfd=%d child_ready=%d\n", child, pidfd, n == 1 && ready == 'R');
    fflush(stdout);
    char command = 0;
    ssize_t command_read = read(STDIN_FILENO, &command, 1);
    if (command_read < 0) command = 'K';
    long kill_rc = syscall(SYS_pidfd_send_signal, pidfd, SIGKILL, NULL, 0);
    int kill_errno = kill_rc < 0 ? errno : 0;
    struct pollfd pfd = {.fd = pidfd, .events = POLLIN};
    int poll_rc = poll(&pfd, 1, 5000);
    int status = 0;
    pid_t waited = waitpid((pid_t)child, &status, 0);
    printf("RESULT kill_rc=%ld kill_errno=%d pidfd_ready=%d waitpid=%ld status=%d\n",
           kill_rc, kill_errno, poll_rc > 0, (long)waited, status);
    fflush(stdout);
    close(pidfd);
    return 0;
}
'''
    with tempfile.TemporaryDirectory(prefix="frontier-clone3-probe-") as temp:
        src = Path(temp) / "clone3_probe.c"
        binary = Path(temp) / "clone3_probe"
        src.write_text(source, encoding="utf-8")
        compiled = subprocess.run(
            [compiler, "-O2", "-Wall", "-Wextra", "-Werror", str(src), "-o", str(binary)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            check=False, timeout=30,
        )
        if compiled.returncode != 0:
            pin = manager.directory_pin(leaf)
            if pin is None:
                from sandbox.run_envelope import CgroupDirectoryPin
                pin = CgroupDirectoryPin.open(leaf)
                manager._directory_pins[str(leaf)] = pin
            manager.kill_all(
                leaf, timeout=3.0, expected_parent=manager.parent, directory_pin=pin
            )
            manager.remove(leaf)
            manager.release_pin(leaf)
            return {"status": "NOT_RUN", "reason": "compile failed",
                    "compiler_stderr": compiled.stderr.decode("utf-8", "replace")}
        cgroup_fd = os.open(leaf, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(
                [str(binary), str(cgroup_fd)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                close_fds=True, pass_fds=(cgroup_fd,),
            )
            os.close(cgroup_fd)
            cgroup_fd = -1
            first = _read_line(proc, timeout=8.0)
            if first.startswith("CLONE3_ERROR ") or first.startswith("PIPE_ERROR "):
                return {"status": "EXECUTED_BUT_UNAVAILABLE", "launcher_output": first}
            if not first.startswith("READY "):
                raise RuntimeError(f"unexpected clone3 output: {first!r}")
            fields = dict(item.split("=", 1) for item in first.split()[1:] if "=" in item)
            pid = int(fields["pid"])
            result: dict[str, object] = {
                "status": "EXECUTED",
                "launcher_output": first,
                "pid_in_target_cgroup": pid in _members(leaf),
                "proc_cgroup": Path(f"/proc/{pid}/cgroup").read_text(encoding="ascii").strip(),
                "target_cgroup_path": str(leaf),
                "pid_identity": _proc_identity(pid),
            }
            if pid not in _members(leaf):
                raise RuntimeError("CLONE_INTO_CGROUP child not born inside target cgroup")
            assert proc.stdin is not None
            proc.stdin.write(b"K")
            proc.stdin.flush()
            final_line = _read_line(proc, timeout=8.0)
            result["termination_output"] = final_line
            proc.wait(timeout=3.0)
            result["launcher_returncode"] = proc.returncode
            result["child_pidfd_ready_and_reaped"] = (
                "pidfd_ready=1" in final_line and "waitpid=" + str(pid) in final_line
            )
            result["target_populated_after_child_exit"] = next(
                (line.split()[1] for line in (leaf / "cgroup.events").read_text(encoding="ascii").splitlines()
                 if line.startswith("populated ")), None
            )
            result["result"] = (
                "CLONE3_INTO_CGROUP_PIDFD_PASS"
                if result["pid_in_target_cgroup"] is True
                and result["child_pidfd_ready_and_reaped"] is True
                and result["target_populated_after_child_exit"] == "0"
                else "CLONE3_INTO_CGROUP_PIDFD_FAIL"
            )
            return result
        finally:
            if cgroup_fd >= 0:
                os.close(cgroup_fd)
            if proc is not None and proc.poll() is None:
                try:
                    if proc.stdin is not None:
                        proc.stdin.write(b"K")
                        proc.stdin.flush()
                except OSError:
                    proc.kill()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3.0)
            if leaf.exists():
                from sandbox.run_envelope import CgroupDirectoryPin
                pin = manager.directory_pin(leaf)
                if pin is None:
                    pin = CgroupDirectoryPin.open(leaf)
                    manager._directory_pins[str(leaf)] = pin
                if not manager.kill_all(
                    leaf, timeout=3.0, expected_parent=manager.parent,
                    directory_pin=pin,
                ):
                    raise RuntimeError("clone3 probe cgroup did not become empty")
                manager.remove(leaf)
                manager.release_pin(leaf)




def _systemd_dynamic_user_cell_probe(token: str) -> dict[str, object]:
    """Prototype a per-run systemd cell with DynamicUser and control-group KillMode."""
    unit = f"frontier-dynamic-cell-{token}.service"
    worker_code = r'''
import json, os, subprocess, sys, time
from pathlib import Path
child = subprocess.Popen(
    ["/usr/bin/python3", "-I", "-S", "-c", "import time; time.sleep(120)"],
    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    close_fds=True, start_new_session=True,
)
status = Path("/proc/self/status").read_text(encoding="ascii").splitlines()
def field(name):
    prefix = name + ":"
    return next((line.split(":",1)[1].strip() for line in status if line.startswith(prefix)), None)
data = {
    "pid": os.getpid(), "child_pid": child.pid, "uid": os.getuid(), "euid": os.geteuid(),
    "gid": os.getgid(), "groups": os.getgroups(), "cap_eff": field("CapEff"),
    "no_new_privs": field("NoNewPrivs"),
    "cgroup": Path("/proc/self/cgroup").read_text(encoding="ascii").strip(),
}
try:
    fd = os.open("/sys/fs/cgroup/cgroup.procs", os.O_WRONLY)
    os.close(fd)
    data["cgroup_control_write_open"] = {"status":"OPEN_ALLOWED","errno":0}
except OSError as exc:
    data["cgroup_control_write_open"] = {
        "status":"DENIED","errno":exc.errno,"errno_name":__import__("errno").errorcode.get(exc.errno,"UNKNOWN")
    }
print("FRONTIER_DYNAMIC_USER_READY " + json.dumps(data, sort_keys=True), flush=True)
time.sleep(120)
'''
    start_command = [
        "sudo", "-n", "systemd-run", "--no-block", f"--unit={unit}",
        "--property=DynamicUser=yes",
        "--property=NoNewPrivileges=yes",
        "--property=CapabilityBoundingSet=",
        "--property=AmbientCapabilities=",
        "--property=ProtectControlGroups=yes",
        "--property=ProtectSystem=strict",
        "--property=ProtectHome=yes",
        "--property=PrivateNetwork=yes",
        "--property=PrivateTmp=yes",
        "--property=PrivateDevices=yes",
        "--property=RestrictSUIDSGID=yes",
        "--property=MemoryMax=128M",
        "--property=CPUQuota=50%",
        "--property=TasksMax=16",
        "--property=KillMode=control-group",
        "--property=SendSIGKILL=yes",
        "--property=TimeoutStopSec=1s",
        "--property=RuntimeMaxSec=30s",
        "--property=StandardOutput=journal",
        "--property=StandardError=journal",
        "--", "/usr/bin/python3", "-I", "-S", "-c", worker_code,
    ]
    started = subprocess.run(
        start_command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        check=False, timeout=15, env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C"},
    )
    if started.returncode != 0:
        return {
            "status":"NOT_SUPPORTED_OR_BLOCKED",
            "start_returncode":started.returncode,
            "stdout":started.stdout.decode("utf-8","replace"),
            "stderr":started.stderr.decode("utf-8","replace"),
            "unit":unit,
        }

    def show_properties() -> tuple[dict[str,str],str]:
        completed = subprocess.run(
            ["sudo","-n","systemctl","show",unit,
             "-p","ActiveState","-p","SubState","-p","MainPID","-p","ControlGroup",
             "-p","User","-p","Group","-p","DynamicUser","-p","KillMode",
             "-p","SendSIGKILL","-p","ProtectControlGroups","-p","NoNewPrivileges"],
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            check=False,timeout=8,env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C"},
        )
        props={}
        for line in completed.stdout.decode("utf-8","replace").splitlines():
            if "=" in line:
                k,v=line.split("=",1); props[k]=v
        props["_returncode"]=str(completed.returncode)
        return props,completed.stderr.decode("utf-8","replace")

    def journal_text() -> str:
        completed = subprocess.run(
            ["sudo","-n","journalctl","-u",unit,"-o","cat","--no-pager","-n","40"],
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            check=False,timeout=8,env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C"},
        )
        return completed.stdout.decode("utf-8","replace")

    main_pid=0
    props:dict[str,str]={}
    stderr=""
    ready_data:dict[str,object]|None=None
    deadline=time.monotonic()+8
    while time.monotonic()<deadline:
        props,stderr=show_properties()
        try:
            main_pid=int(props.get("MainPID","0"))
        except ValueError:
            main_pid=0
        text=journal_text()
        for line in text.splitlines():
            marker="FRONTIER_DYNAMIC_USER_READY "
            if line.startswith(marker):
                try: ready_data=json.loads(line[len(marker):])
                except json.JSONDecodeError: pass
                break
        if main_pid>0 and ready_data is not None:
            break
        time.sleep(0.15)

    control_group=props.get("ControlGroup","")
    cgroup_path=Path("/sys/fs/cgroup") / control_group.lstrip("/")
    child_pid=int(ready_data["child_pid"]) if ready_data else 0
    main_pidfd=child_pidfd=None
    try:
        if main_pid>0 and hasattr(os,"pidfd_open"):
            main_pidfd=os.pidfd_open(main_pid,0)
        if child_pid>0 and hasattr(os,"pidfd_open"):
            child_pidfd=os.pidfd_open(child_pid,0)
        before={
            "active_state":props.get("ActiveState"),
            "sub_state":props.get("SubState"),
            "main_pid":main_pid,
            "child_pid":child_pid,
            "worker_report":ready_data,
            "unit_properties":props,
            "cgroup_path":str(cgroup_path),
            "cgroup_events_before_stop":(
                (cgroup_path/"cgroup.events").read_text(encoding="ascii").strip()
                if (cgroup_path/"cgroup.events").exists() else None
            ),
            "journal":journal_text(),
            "dynamic_uid_differs_from_runner":(
                ready_data is not None and int(ready_data["uid"]) != os.getuid()
            ),
            "both_processes_in_unit_cgroup":(
                ready_data is not None
                and Path(f"/proc/{main_pid}/cgroup").read_text(encoding="ascii").strip()
                    == ready_data["cgroup"]
                and Path(f"/proc/{child_pid}/cgroup").read_text(encoding="ascii").strip()
                    == ready_data["cgroup"]
            ) if main_pid>0 and child_pid>0 else False,
        }
        stopped=subprocess.run(
            ["sudo","-n","systemctl","stop",unit],
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            check=False,timeout=12,env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C"},
        )
        time.sleep(0.2)
        props_after,stderr_after=show_properties()
        def pidfd_ready(fd):
            if fd is None: return None
            poller=select.poll(); poller.register(fd,select.POLLIN|select.POLLHUP|select.POLLERR)
            return bool(poller.poll(0))
        after={
            "stop_returncode":stopped.returncode,
            "stop_stdout":stopped.stdout.decode("utf-8","replace"),
            "stop_stderr":stopped.stderr.decode("utf-8","replace"),
            "unit_properties_after_stop":props_after,
            "main_pidfd_ready_after_stop":pidfd_ready(main_pidfd),
            "child_pidfd_ready_after_stop":pidfd_ready(child_pidfd),
            "main_proc_exists_after_stop":Path(f"/proc/{main_pid}").exists() if main_pid>0 else None,
            "child_proc_exists_after_stop":Path(f"/proc/{child_pid}").exists() if child_pid>0 else None,
            "stderr_after":stderr_after,
        }
        before.update(after)
        before["result"]=(
            "SYSTEMD_DYNAMIC_USER_CELL_PASS"
            if before["dynamic_uid_differs_from_runner"] is True
            and before["both_processes_in_unit_cgroup"] is True
            and props.get("DynamicUser")=="yes"
            and props.get("KillMode")=="control-group"
            and props.get("SendSIGKILL")=="yes"
            and ready_data.get("cap_eff")=="0000000000000000"
            and ready_data.get("no_new_privs")=="1"
            and main_pidfd is not None and child_pidfd is not None
            and pidfd_ready(main_pidfd) is True and pidfd_ready(child_pidfd) is True
            else "SYSTEMD_DYNAMIC_USER_CELL_FAILED"
        )
        return before
    finally:
        # Keep cleanup independent of a failed observation.
        subprocess.run(
            ["sudo","-n","systemctl","kill","--kill-whom=all","--signal=KILL",unit],
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            check=False,timeout=8,env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C"},
        )
        subprocess.run(
            ["sudo","-n","systemctl","stop",unit],
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            check=False,timeout=8,env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C"},
        )
        for fd in (child_pidfd,main_pidfd):
            if fd is not None:
                os.close(fd)


def _systemd_unit_safety_evidence() -> dict[str, object]:
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    if not run_id.isdecimal():
        return {"status": "NOT_RUN", "reason": "GITHUB_RUN_ID missing"}
    unit = f"frontier-lifecycle-{run_id}.service"
    completed = subprocess.run(
        ["systemctl", "show", unit, "-p", "KillMode", "-p", "Delegate", "-p", "User",
         "-p", "Group", "-p", "ControlGroup", "-p", "SendSIGKILL", "-p", "TimeoutStopUSec"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        check=False, timeout=8, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C"},
    )
    return {
        "status": "EXECUTED" if completed.returncode == 0 else "ERROR",
        "unit": unit, "returncode": completed.returncode,
        "properties": completed.stdout.decode("utf-8", "replace"),
        "stderr": completed.stderr.decode("utf-8", "replace"),
    }


def _zombie_negative_control(manager, parent: Path, evidence_dir: Path, token: str) -> dict[str, object]:
    """A migrated child exits before finalization; it must not be called alive."""
    from sandbox.execution_backend import SandboxExecutionBackend, SandboxLimits

    leaf_suffix = hashlib.sha256(("zombie-leaf:" + token).encode("utf-8")).hexdigest()[:24]
    sibling_suffix = hashlib.sha256(("zombie-sibling:" + token).encode("utf-8")).hexdigest()[:24]
    leaf = manager.create("frontier-run-" + leaf_suffix, SandboxLimits())
    sibling = parent / ("frontier-run-" + sibling_suffix)
    workspace = evidence_dir / ("migration-probe-zombie-workspace-" + token)
    process: subprocess.Popen[bytes] | None = None
    pidfd: int | None = None
    result: dict[str, object] = {
        "case": "MIGRATED_CHILD_EXITS_BEFORE_FINALIZER",
        "leaf": str(leaf),
        "sibling": str(sibling),
    }

    child_code = r"""
import os
import sys
from pathlib import Path

leaf = Path(sys.argv[1])
sibling = Path(sys.argv[2])
(leaf / "cgroup.procs").write_text(f"{os.getpid()}\n", encoding="ascii")
print(f"ENTERED_LEAF pid={os.getpid()}", flush=True)
if sys.stdin.readline() != "move\n":
    raise SystemExit(91)
sibling.mkdir(mode=0o700)
(sibling / "cgroup.procs").write_text(f"{os.getpid()}\n", encoding="ascii")
print(f"MOVED_TO_SIBLING pid={os.getpid()}", flush=True)
raise SystemExit(0)
"""
    try:
        process = subprocess.Popen(
            [sys.executable, "-I", "-c", child_code, str(leaf), str(sibling)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
            start_new_session=True,
        )
        entered = _read_line(process)
        pid = process.pid
        if entered != f"ENTERED_LEAF pid={pid}" or pid not in _members(leaf):
            raise RuntimeError("zombie control did not observe PID in leaf")
        pidfd = _pidfd_open(pid)
        assert process.stdin is not None
        process.stdin.write(b"move\n")
        process.stdin.flush()
        moved = _read_line(process)
        if moved != f"MOVED_TO_SIBLING pid={pid}" or pid not in _members(sibling):
            raise RuntimeError("zombie control did not observe sibling membership")

        # Do not call Popen.poll()/wait() here: leave an actual zombie for the
        # production finalizer to reap, matching the hypothesized false positive.
        deadline = time.monotonic() + 5.0
        zombie_identity = _proc_identity(pid)
        while time.monotonic() < deadline and (
            zombie_identity is None or zombie_identity.get("state") != "Z"
        ):
            time.sleep(0.01)
            zombie_identity = _proc_identity(pid)
        if zombie_identity is None or zombie_identity.get("state") != "Z":
            raise RuntimeError(
                f"negative control failed to observe pre-finalizer zombie: {zombie_identity}"
            )

        backend = _new_backend(manager)
        finalizer_observation = _tracked_finalizer(
            manager, leaf, sibling, backend, process, workspace
        )
        cleanup = finalizer_observation["cleanup"]
        pid_in_sibling_after = pid in _members(sibling)
        pidfd_ready_after = _pidfd_ready(pidfd)
        from sandbox.run_envelope import classify_envelope_termination
        leaf_populated_after = _populated(leaf)
        termination_classifier_pass = classify_envelope_termination(
            populated=(leaf_populated_after != "0"),
            cgroup_root_removed=False,
            launcher_pidfd_readable=pidfd_ready_after,
        )
        result.update({
            "pid": pid,
            "zombie_identity_before_finalizer": zombie_identity,
            "pid_in_sibling_after_finalizer": pid_in_sibling_after,
            "pidfd_open_available": pidfd is not None,
            "pidfd_ready_after_finalizer": pidfd_ready_after,
            "popen_returncode_after_finalizer": process.returncode,
            "popen_poll_returncode_after_finalizer": process.poll(),
            "backend_cleanup_termination_verified": cleanup.get("termination_verified"),
            "backend_cleanup_cgroup_removed": cleanup.get("cgroup_removed"),
            "backend_cleanup_workspace_deleted": finalizer_observation.get("workspace_deleted_after_finalizer"),
            "proc_files_readable_before_reap": finalizer_observation.get("proc_files_readable_before_reap"),
            "proc_evidence_before_reap": finalizer_observation.get("proc_evidence_before_reap"),
            "backend_verdict_ceiling": cleanup.get("verdict_ceiling"),
            "leaf_populated_after_finalizer": leaf_populated_after,
            "termination_classifier_pass": termination_classifier_pass,
            "false_termination_reproduced": False,
            "result": (
                "ZOMBIE_CONTROL_PASS"
                if termination_classifier_pass is True
                and cleanup.get("termination_verified") is False
                and cleanup.get("cgroup_removed") is False
                and cleanup.get("verdict_ceiling") == "DEGRADED"
                and finalizer_observation.get("workspace_deleted_after_finalizer") is False
                and finalizer_observation.get("workspace_preserved") is True
                and finalizer_observation.get("proc_files_readable_before_reap") is True
                and not pid_in_sibling_after
                and process.returncode == 0
                and process.poll() == 0
                else "ZOMBIE_CONTROL_FAILED"
            ),
        })
        return result
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            try:
                process.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                raise RuntimeError("zombie control child resisted cleanup")
        if pidfd is not None:
            os.close(pidfd)
        if process is not None and process.stdin is not None:
            process.stdin.close()
        for cgroup in (sibling, leaf):
            if cgroup.exists():
                from sandbox.run_envelope import CgroupDirectoryPin
                pin = manager.directory_pin(cgroup)
                if pin is None:
                    pin = CgroupDirectoryPin.open(cgroup)
                    manager._directory_pins[str(cgroup)] = pin
                if not manager.kill_all(
                    cgroup,
                    timeout=3.0,
                    expected_parent=parent,
                    directory_pin=pin,
                ):
                    raise RuntimeError(f"zombie control cgroup did not become empty: {cgroup}")
                manager.remove(cgroup)
                manager.release_pin(cgroup)
        if workspace.exists():
            SandboxExecutionBackend._remove_readonly_workspace(workspace)



def _setsid_false_clean_case(
    manager, parent: Path, evidence_dir: Path, token: str
) -> dict[str, object]:
    """Attempt to disprove the process-group oracle with a detached sibling survivor.

    The Popen launcher is the process-group leader in the run leaf. It forks a
    child that migrates to a sibling cgroup, calls setsid(), and then lets the
    launcher exit normally. The finalizer receives only the exited Popen leader.
    A process-group-only oracle can therefore report ESRCH while the detached
    child remains alive outside the run leaf.
    """
    from sandbox.execution_backend import SandboxExecutionBackend, SandboxLimits
    from sandbox.run_envelope import CgroupDirectoryPin

    leaf_suffix = hashlib.sha256(("setsid-leaf:" + token).encode("utf-8")).hexdigest()[:24]
    sibling_suffix = hashlib.sha256(("setsid-sibling:" + token).encode("utf-8")).hexdigest()[:24]
    leaf = manager.create("frontier-run-" + leaf_suffix, SandboxLimits())
    sibling = parent / ("frontier-run-" + sibling_suffix)
    workspace = evidence_dir / ("migration-probe-setsid-workspace-" + token)
    launcher: subprocess.Popen[bytes] | None = None
    child_pid: int | None = None
    child_pidfd: int | None = None
    child_starttime: str | None = None
    result: dict[str, object] = {
        "case": "MIGRATED_CHILD_SETSID_SURVIVES_FINALIZER",
        "leaf": str(leaf),
        "sibling": str(sibling),
        "oracle_under_test": "process-group-existence",
    }

    child_code = r"""
import os
import sys
import time
from pathlib import Path

leaf = Path(sys.argv[1])
sibling = Path(sys.argv[2])
(leaf / "cgroup.procs").write_text(f"{os.getpid()}\n", encoding="ascii")
ready_read, ready_write = os.pipe()
child = os.fork()
if child == 0:
    os.close(ready_read)
    try:
        sibling.mkdir(mode=0o700)
        (sibling / "cgroup.procs").write_text(
            f"{os.getpid()}\n", encoding="ascii"
        )
        os.setsid()
        message = (
            f"READY pid={os.getpid()} sid={os.getsid(0)} "
            f"pgid={os.getpgrp()}\n"
        )
        os.write(ready_write, message.encode("ascii"))
    except BaseException as exc:
        os.write(
            ready_write,
            f"ERROR {type(exc).__name__}: {exc}\n".encode("utf-8", "replace"),
        )
        os._exit(91)
    os.close(ready_write)
    os.close(1)
    os.close(2)
    time.sleep(60)
    os._exit(0)

os.close(ready_write)
message = os.read(ready_read, 4096)
os.close(ready_read)
sys.stdout.write(message.decode("utf-8", "replace"))
sys.stdout.flush()
os._exit(0)
"""
    try:
        launcher = subprocess.Popen(
            [sys.executable, "-I", "-c", child_code, str(leaf), str(sibling)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
            start_new_session=True,
        )
        ready = _read_line(launcher, timeout=5.0)
        result["launcher_pid"] = launcher.pid
        result["launcher_pgid"] = launcher.pid
        result["child_ready_marker"] = ready
        if not ready.startswith("READY "):
            raise RuntimeError(f"setsid child did not become ready: {ready!r}")
        fields = dict(
            item.split("=", 1)
            for item in ready.split()[1:]
            if "=" in item
        )
        child_pid = int(fields["pid"])
        result["child_pid"] = child_pid
        result["child_sid"] = int(fields["sid"])
        result["child_pgid"] = int(fields["pgid"])
        if fields["sid"] != fields["pid"] or fields["pgid"] != fields["pid"]:
            raise RuntimeError(
                "setsid precondition failed: child SID/PGID do not equal child PID"
            )
        if not sibling.exists():
            raise RuntimeError("sibling cgroup was not created by detached child")
        sibling_pin = CgroupDirectoryPin.open(sibling)
        manager._directory_pins[str(sibling)] = sibling_pin
        result["child_in_sibling_before_finalizer"] = child_pid in _members(sibling)
        result["child_in_leaf_before_finalizer"] = child_pid in _members(leaf)
        before_identity = _proc_identity(child_pid)
        result["child_identity_before_finalizer"] = before_identity
        if (
            result["child_in_sibling_before_finalizer"] is not True
            or result["child_in_leaf_before_finalizer"] is True
            or before_identity is None
            or before_identity.get("state") in {"Z", "X"}
        ):
            raise RuntimeError("detached child precondition was not independently verified")
        child_starttime = before_identity["starttime"]
        child_pidfd = _pidfd_open(child_pid)
        result["child_pidfd_available"] = child_pidfd is not None
        if child_pidfd is None:
            result["result"] = "CONTROL_INVALID"
            result["reason"] = "pidfd_open unavailable; child identity cannot be pinned"
            return result

        launcher_returncode = launcher.wait(timeout=3.0)
        result["launcher_returncode_before_finalizer"] = launcher_returncode
        if launcher_returncode != 0:
            raise RuntimeError(f"launcher did not exit voluntarily: {launcher_returncode}")

        try:
            os.killpg(launcher.pid, 0)
            result["old_process_group_probe"] = "EXISTS"
        except ProcessLookupError:
            result["old_process_group_probe"] = "ESRCH"
        except PermissionError:
            result["old_process_group_probe"] = "EPERM"
        result["child_pidfd_ready_before_finalizer"] = _pidfd_ready(child_pidfd)
        result["sibling_populated_before_finalizer"] = _populated(sibling)
        result["leaf_populated_before_finalizer"] = _populated(leaf)

        backend = _new_backend(manager)
        finalizer_observation = _tracked_finalizer(
            manager, leaf, sibling, backend, launcher, workspace
        )
        cleanup = finalizer_observation["cleanup"]
        after_identity = _proc_identity(child_pid)
        sibling_members_after = (
            sorted(_members(sibling)) if sibling.exists() else []
        )
        child_pidfd_ready_after = _pidfd_ready(child_pidfd)
        result.update({
            "child_identity_after_finalizer": after_identity,
            "child_same_starttime_after_finalizer": (
                after_identity is not None
                and after_identity.get("starttime") == child_starttime
            ),
            "child_state_after_finalizer": (
                after_identity.get("state") if after_identity is not None else None
            ),
            "child_in_sibling_after_finalizer": child_pid in sibling_members_after,
            "sibling_members_after_finalizer": sibling_members_after,
            "sibling_populated_after_finalizer": (
                _populated(sibling) if sibling.exists() else None
            ),
            "child_pidfd_ready_after_finalizer": child_pidfd_ready_after,
            "launcher_returncode_after_finalizer": launcher.returncode,
            "termination_verified": cleanup.get("termination_verified"),
            "cgroup_removed": cleanup.get("cgroup_removed"),
            "orphan_cgroup_path": cleanup.get("orphan_cgroup_path"),
            "workspace_deleted": finalizer_observation.get(
                "workspace_deleted_after_finalizer"
            ),
            "workspace_marker_deleted": finalizer_observation.get(
                "workspace_marker_deleted_after_finalizer"
            ),
            "leaf_exists_after_finalizer": finalizer_observation.get(
                "leaf_exists_after_finalizer"
            ),
        })
        child_is_live = (
            after_identity is not None
            and after_identity.get("starttime") == child_starttime
            and after_identity.get("state") not in {"Z", "X"}
            and child_pidfd_ready_after is False
        )
        false_clean = (
            launcher_returncode == 0
            and result["old_process_group_probe"] == "ESRCH"
            and result["child_in_sibling_before_finalizer"] is True
            and result["child_in_sibling_after_finalizer"] is True
            and child_is_live
            and cleanup.get("termination_verified") is True
            and cleanup.get("cgroup_removed") is True
            and finalizer_observation.get("workspace_deleted_after_finalizer") is True
            and finalizer_observation.get("workspace_marker_deleted_after_finalizer") is True
        )
        result["child_is_live_after_finalizer"] = child_is_live
        result["false_clean_reproduced"] = false_clean
        result["result"] = (
            "RT75_FALSE_CLEAN_REPRODUCED"
            if false_clean
            else "RT75_NOT_REPRODUCED"
        )
        return result
    finally:
        # The experiment deliberately creates a real escaped process. Terminate
        # it by its pinned pidfd, then verify exit before removing its sibling.
        if child_pidfd is not None:
            try:
                if _pidfd_ready(child_pidfd) is False:
                    signal.pidfd_send_signal(child_pidfd, signal.SIGKILL)
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline and _pidfd_ready(child_pidfd) is False:
                    time.sleep(0.01)
            finally:
                os.close(child_pidfd)
        elif child_pid is not None and child_starttime is not None:
            current = _proc_identity(child_pid)
            if current is not None and current.get("starttime") == child_starttime:
                os.kill(child_pid, signal.SIGKILL)

        if launcher is not None and launcher.poll() is None:
            launcher.kill()
            launcher.wait(timeout=3.0)
        if launcher is not None:
            for stream_name in ("stdout", "stderr"):
                stream = getattr(launcher, stream_name, None)
                if stream is not None:
                    stream.close()

        for cgroup in (sibling, leaf):
            if cgroup.exists():
                pin = manager.directory_pin(cgroup)
                if pin is None:
                    pin = CgroupDirectoryPin.open(cgroup)
                    manager._directory_pins[str(cgroup)] = pin
                if not manager.kill_all(
                    cgroup,
                    timeout=3.0,
                    expected_parent=parent,
                    directory_pin=pin,
                ):
                    raise RuntimeError(
                        f"RT-75 reproducer cgroup did not become empty: {cgroup}"
                    )
                manager.remove(cgroup)
                manager.release_pin(cgroup)
        if workspace.exists():
            SandboxExecutionBackend._remove_readonly_workspace(workspace)

def _synthetic_cgroup_dirfd_control(parent: Path) -> dict[str, object]:
    """Prove the worker's fstatfs detector sees a cgroup dirfd independent of mounts."""
    from sandbox.lifecycle_harness import _cgroup_superblock_fds

    fd = os.open(
        parent,
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0),
    )
    try:
        before = _cgroup_superblock_fds()
        detected = any(
            item.get("fd") == fd and item.get("filesystem") == "cgroup2"
            for item in before
        )
    finally:
        os.close(fd)
    after = _cgroup_superblock_fds()
    still_reported = any(item.get("fd") == fd for item in after)
    return {
        "synthetic_fd": fd,
        "detected_as_cgroup2_before_close": detected,
        "not_reported_after_close": not still_reported,
        "open_cgroup_fds_after_close": after,
    }


def _run_probe_stage(name: str, fn, *args):
    try:
        return fn(*args)
    except Exception as exc:
        raise RuntimeError(
            f"cgroup-probe-stage={name}: {type(exc).__name__}: {exc}\\n"
            f"{traceback.format_exc()}"
        ) from exc


def run(parent: Path, evidence_dir: Path) -> dict[str, object]:
    from sandbox.execution_backend import CgroupV2Manager

    synthetic_fd_control = _run_probe_stage(
        "synthetic_cgroup_dirfd_control", _synthetic_cgroup_dirfd_control, parent
    )
    if (
        synthetic_fd_control["detected_as_cgroup2_before_close"] is not True
        or synthetic_fd_control["not_reported_after_close"] is not True
    ):
        raise RuntimeError(
            f"cgroup superblock FD audit negative control failed: {synthetic_fd_control}"
        )

    manager = CgroupV2Manager(parent)
    check = _run_probe_stage("delegated_parent_inspect", manager.inspect)
    if check.status != "PASS":
        raise RuntimeError(f"delegated cgroup precondition BLOCKED: {check.detail}")

    token = uuid.uuid4().hex
    evidence_dir.mkdir(parents=True, exist_ok=True)
    live = _run_probe_stage("live_sibling_migration", _live_migration_case, manager, parent, evidence_dir, token)
    different_uid_probe = _run_probe_stage("different_host_uid_dac", _different_host_uid_dac_probe, parent, token)
    control_write_probe = _run_probe_stage("different_host_uid_control_write", _different_host_uid_control_write_probe, parent)
    mount_metadata = _run_probe_stage("cgroup_mount_metadata", _cgroup_mount_metadata)
    cgroupns_probe = _run_probe_stage("cgroup_namespace_mount", _cgroup_namespace_mount_probe)
    preattach_fork = _run_probe_stage("fork_before_attach", _fork_before_attach_case, manager, parent, evidence_dir, token)
    clone3_probe = _run_probe_stage("clone3_into_cgroup", _clone3_into_cgroup_probe, manager, parent, token)
    systemd_safety = _run_probe_stage("systemd_unit_safety", _systemd_unit_safety_evidence)
    dynamic_user_cell = _run_probe_stage("systemd_dynamic_user_cell", _systemd_dynamic_user_cell_probe, token)
    zombie = _run_probe_stage("zombie_negative_control", _zombie_negative_control, manager, parent, evidence_dir, token)
    setsid_false_clean = _run_probe_stage(
        "setsid_false_clean", _setsid_false_clean_case, manager, parent, evidence_dir, token
    )
    result = {
        "schema": "FRONTIER-CGROUP-MIGRATION-PROBE-2",
        "classification": "DELEGATED_HOST_MECHANISM_PROBE_NOT_NORMAL_BWRAP_WORKER_EXPLOIT",
        "delegated_parent": str(parent),
        "delegated_parent_metadata": _path_metadata(parent),
        "delegated_parent_cgroup_procs_metadata": _path_metadata(parent / "cgroup.procs"),
        "cgroup_mount_metadata": mount_metadata,
        "different_host_uid_dac_probe": different_uid_probe,
        "different_host_uid_control_write_probe": control_write_probe,
        "delegated_parent_control_file_metadata": _control_file_metadata(parent),
        "cgroup_namespace_mount_probe": cgroupns_probe,
        "fork_before_attach_probe": preattach_fork,
        "clone3_into_cgroup_pidfd_probe": clone3_probe,
        "systemd_unit_safety": systemd_safety,
        "systemd_dynamic_user_cell": dynamic_user_cell,
        "cgroup_max_knobs_delegated_parent": _cgroup_max_knobs(parent),
        "synthetic_cgroup_dirfd_control": synthetic_fd_control,
        "runner": {
            "uid": os.getuid(),
            "euid": os.geteuid(),
            "python": sys.version,
            "kernel": Path("/proc/version").read_text(encoding="utf-8").strip(),
            "pidfd_open_available": hasattr(os, "pidfd_open"),
            "uid_map": Path("/proc/self/uid_map").read_text(encoding="ascii").strip(),
            "gid_map": Path("/proc/self/gid_map").read_text(encoding="ascii").strip(),
            "cap_eff": next((line.split(":",1)[1].strip() for line in Path("/proc/self/status").read_text(encoding="ascii").splitlines() if line.startswith("CapEff:")), None),
        },
        "live_process_case": live,
        "zombie_negative_control": zombie,
        "rt75_setsid_false_clean_case": setsid_false_clean,
        "result": (
            "RT75_FALSE_CLEAN_REPRODUCED"
            if setsid_false_clean.get("result") == "RT75_FALSE_CLEAN_REPRODUCED"
            else (
            "MIGRATION_ESCAPE_FAIL_CLOSED"
            if live.get("result") == "MIGRATION_ESCAPE_FAIL_CLOSED"
            and zombie.get("result") == "ZOMBIE_CONTROL_PASS"
            and synthetic_fd_control["detected_as_cgroup2_before_close"] is True
            and synthetic_fd_control["not_reported_after_close"] is True
            else "UNSAFE_OR_INCONCLUSIVE"
            )
        ),
    }
    output = evidence_dir / "github_actions_cgroup_migration_probe.json"
    output.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(
        "CGROUP_SIBLING_MIGRATION_PROBE="
        f"{result['result']} "
        f"live_process_alive={live.get('process_alive_after_backend_cleanup')} "
        f"pid_in_sibling={live.get('pid_in_sibling_after_finalizer')} "
        f"migration_attempted={live.get('migration_attempted')} "
        f"workspace_preserved={live.get('backend_cleanup_workspace_deleted') is False} "
        f"same_starttime={live.get('same_starttime_after_finalizer')} "
        f"proc_state={live.get('process_state_after_finalizer')} "
        f"popen_returncode={live.get('popen_returncode_after_finalizer')} "
        f"pidfd_available={live.get('pidfd_open_available')} "
        f"pidfd_ready={live.get('pidfd_ready_after_finalizer')} "
        f"zombie_control={zombie.get('result')} "
        f"synthetic_dirfd_detected={synthetic_fd_control.get('detected_as_cgroup2_before_close')} "
        f"nobody_dac={different_uid_probe.get('status')} "
        f"cgroupns_probe={cgroupns_probe.get('status')} "
        f"nobody_parent_errno={((different_uid_probe.get('cgroup_procs_migration_attempts') or {}).get('delegated_parent', {}).get('result') or {}).get('errno')} "
        f"control_files={control_write_probe.get('status')} "
        f"nobody_sibling_errno={((different_uid_probe.get('cgroup_procs_migration_attempts') or {}).get('sibling', {}).get('result') or {}).get('errno')} "
        f"nobody_mkdir_errno={(different_uid_probe.get('mkdir_sibling_under_parent') or {}).get('errno')}",
        flush=True,
    )
    return result


def main() -> int:
    if len(sys.argv) != 3:
        print(
            "usage: cgroup_migration_probe.py DELEGATED_PARENT EVIDENCE_DIR",
            file=sys.stderr,
        )
        return 2
    try:
        result = run(Path(sys.argv[1]), Path(sys.argv[2]))
    except Exception as exc:
        print(
            f"CGROUP_SIBLING_MIGRATION_PROBE=ERROR {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 2
    if result.get("result") == "RT75_FALSE_CLEAN_REPRODUCED":
        print("RT75_FALSE_CLEAN_REPRODUCED: live detached sibling survived a VERIFIED cleanup", file=sys.stderr)
        return 4
    if result.get("result") != "MIGRATION_ESCAPE_FAIL_CLOSED":
        print("cgroup migration escape was not contained fail-closed", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
