#!/usr/bin/env python3
"""Live systemd adversarial probes for RT-85 placeholder death and RT-86 OOM restart."""
from __future__ import annotations

import json
import os
import select
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path

# Running this script by path sets sys.path[0] to ci/, and sudo may discard
# PYTHONPATH. Anchor imports to the checked-out repository, not the caller env.
_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from sandbox.run_envelope import classify_envelope_termination


def _run(argv: list[str], timeout: float = 10.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
        check=False, timeout=timeout,
    )


def _show(unit: str, prop: str) -> str:
    result = _run(["/usr/bin/systemctl", "show", "--property", prop, "--value", unit])
    if result.returncode != 0:
        return ""
    return result.stdout.strip()


def _pidfd_ready(fd: int) -> bool:
    poller = select.poll()
    poller.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR)
    return bool(poller.poll(0))


def _wait_pidfd(fd: int, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _pidfd_ready(fd):
            return True
        time.sleep(0.02)
    return _pidfd_ready(fd)


def _wait_unit_inactive(unit: str, timeout: float = 8.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _show(unit, "ActiveState") in {"inactive", "failed"}:
            return True
        time.sleep(0.05)
    return _show(unit, "ActiveState") in {"inactive", "failed"}


def _stop_unit(unit: str) -> None:
    _run(["/usr/bin/systemctl", "stop", unit], timeout=10.0)


def rt82_delegate_default_oom_policy_probe() -> dict[str, object]:
    token = uuid.uuid4().hex[:12]
    unit = f"frontier-rt82-default-{token}.service"
    result: dict[str, object] = {"case": "RT82_DELEGATE_DEFAULT_OOM_POLICY", "unit": unit}
    try:
        start = _run([
            "/usr/bin/systemd-run", "--quiet", f"--unit={unit}",
            "--property=Type=exec", "--property=KillMode=control-group",
            "--property=Restart=no", "--property=Delegate=yes",
            "--property=DelegateSubgroup=init", "--property=MemoryAccounting=yes",
            "--", "/usr/bin/sleep", "infinity",
        ], timeout=15.0)
        if start.returncode != 0:
            raise RuntimeError(f"RT-82 default unit failed: {start.stderr.strip()}")
        deadline = time.monotonic() + 8.0
        control_group = ""
        while time.monotonic() < deadline:
            control_group = _show(unit, "ControlGroup")
            if control_group.startswith("/"):
                break
            time.sleep(0.05)
        if not control_group.startswith("/"):
            raise RuntimeError("RT-82 default unit did not publish ControlGroup")
        cgroup_dir = Path("/sys/fs/cgroup") / control_group.lstrip("/")
        result.update({
            "delegate": _show(unit, "Delegate"),
            "delegate_subgroup": _show(unit, "DelegateSubgroup"),
            "default_oom_policy": _show(unit, "OOMPolicy"),
            "memory_oom_group": (
                (cgroup_dir / "memory.oom.group").read_text(encoding="ascii").strip()
                if (cgroup_dir / "memory.oom.group").exists() else "MISSING"
            ),
            "restart": _show(unit, "Restart"),
            "kill_mode": _show(unit, "KillMode"),
        })
        result["status"] = (
            "PASS"
            if result["default_oom_policy"] == "continue"
            and result["memory_oom_group"] == "0"
            and result["restart"] == "no"
            and result["kill_mode"] == "control-group"
            else "FAIL"
        )
        return result
    finally:
        _stop_unit(unit)


def rt85_placeholder_mainpid_probe() -> dict[str, object]:
    token = uuid.uuid4().hex[:12]
    unit = f"frontier-rt85-{token}.service"
    child: subprocess.Popen | None = None
    child_pidfd = main_pidfd = None
    result: dict[str, object] = {"case": "RT85_PLACEHOLDER_MAINPID_DEATH", "unit": unit}
    try:
        start = _run([
            "/usr/bin/systemd-run", "--quiet", f"--unit={unit}",
            "--property=Type=exec", "--property=KillMode=control-group",
            "--property=Restart=no", "--property=OOMPolicy=kill",
            "--property=Delegate=yes",
            "--property=MemoryAccounting=yes", "--property=TimeoutStopSec=3s",
            "--", "/usr/bin/sleep", "infinity",
        ], timeout=15.0)
        if start.returncode != 0:
            raise RuntimeError(f"systemd-run failed: {start.stderr.strip()}")
        deadline = time.monotonic() + 8.0
        main_pid = 0
        control_group = ""
        while time.monotonic() < deadline:
            main_pid = int(_show(unit, "MainPID") or "0")
            control_group = _show(unit, "ControlGroup")
            if main_pid > 0 and control_group.startswith("/"):
                break
            time.sleep(0.05)
        if main_pid <= 0 or not control_group.startswith("/"):
            raise RuntimeError("placeholder unit did not publish MainPID/ControlGroup")

        child = subprocess.Popen(
            ["/usr/bin/sleep", "60"], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True,
            start_new_session=True,
        )
        child_pidfd = os.pidfd_open(child.pid, 0)
        cgroup_dir = Path("/sys/fs/cgroup") / control_group.lstrip("/")
        (cgroup_dir / "cgroup.procs").write_text(f"{child.pid}\n", encoding="ascii")
        child_cgroup = Path(f"/proc/{child.pid}/cgroup").read_text(encoding="ascii")
        result.update({
            "main_pid": main_pid, "worker_pid": child.pid,
            "main_pid_is_worker": main_pid == child.pid,
            "control_group": control_group,
            "kill_mode": _show(unit, "KillMode"),
            "restart": _show(unit, "Restart"),
            "invocation_id_before": _show(unit, "InvocationID"),
            "worker_cgroup_after_move": child_cgroup,
            "worker_in_unit_cgroup": control_group in child_cgroup,
            "memory_oom_group": (
                (cgroup_dir / "memory.oom.group").read_text(encoding="ascii").strip()
                if (cgroup_dir / "memory.oom.group").exists() else "MISSING"
            ),
        })
        if main_pid == child.pid or control_group not in child_cgroup:
            raise RuntimeError(
                "RT-85 probe precondition failed: "
                f"main_pid={main_pid} worker_pid={child.pid} "
                f"control_group={control_group!r} worker_cgroup={child_cgroup!r}"
            )

        main_pidfd = os.pidfd_open(main_pid, 0)
        signal.pidfd_send_signal(main_pidfd, signal.SIGKILL, None, 0)
        child_exited = _wait_pidfd(child_pidfd, 8.0)
        main_exited = _wait_pidfd(main_pidfd, 8.0)
        inactive = _wait_unit_inactive(unit)
        cgroup_events_after = (
            (cgroup_dir / "cgroup.events").read_text(encoding="ascii")
            if (cgroup_dir / "cgroup.events").exists() else "CGROUP_ROOT_REMOVED"
        )
        cgroup_root_removed = (
            cgroup_events_after == "CGROUP_ROOT_REMOVED" and not cgroup_dir.exists()
        )
        classifier_verified = classify_envelope_termination(
            populated=None,
            cgroup_root_removed=cgroup_root_removed,
            launcher_pidfd_readable=main_exited,
        )
        result.update({
            "main_pidfd_readable_after_kill": main_exited,
            "worker_pidfd_readable_after_mainpid_kill": child_exited,
            "unit_inactive_or_failed": inactive,
            "result_property": _show(unit, "Result"),
            "n_restarts": _show(unit, "NRestarts"),
            "invocation_id_after": _show(unit, "InvocationID"),
            "cgroup_events_after": cgroup_events_after,
            "cgroup_root_removed_observed": cgroup_root_removed,
            "finalizer_verdict": "VERIFIED" if classifier_verified else "INCOMPLETE",
        })
        result["status"] = (
            "PASS"
            if result["kill_mode"] == "control-group"
            and result["restart"] == "no"
            and result["memory_oom_group"] == "1"
            and child_exited and main_exited and inactive
            and classifier_verified
            and result["finalizer_verdict"] == "VERIFIED"
            and result["n_restarts"] == "0"
            and result["invocation_id_after"] == result["invocation_id_before"]
            else "FAIL"
        )
        return result
    finally:
        if child_pidfd is not None:
            if not _pidfd_ready(child_pidfd):
                try:
                    signal.pidfd_send_signal(child_pidfd, signal.SIGKILL, None, 0)
                except OSError:
                    pass
            if child is not None:
                try:
                    child.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    pass
            os.close(child_pidfd)
        if main_pidfd is not None:
            os.close(main_pidfd)
        _stop_unit(unit)


def rt85_process_killmode_survivor_control() -> dict[str, object]:
    token = uuid.uuid4().hex[:12]
    unit = f"frontier-rt85-negative-{token}.service"
    child: subprocess.Popen | None = None
    child_pidfd = main_pidfd = -1
    result: dict[str, object] = {
        "case": "RT85_NEGATIVE_CONTROL_PROCESS_KILLMODE_SURVIVOR",
        "unit": unit,
    }
    try:
        start = _run([
            "/usr/bin/systemd-run", "--quiet", f"--unit={unit}",
            "--property=Type=exec", "--property=KillMode=process",
            "--property=Restart=no", "--property=OOMPolicy=continue",
            "--property=Delegate=yes", "--property=MemoryAccounting=yes",
            "--property=TimeoutStopSec=3s",
            "--", "/usr/bin/sleep", "infinity",
        ], timeout=15.0)
        if start.returncode != 0:
            raise RuntimeError(
                f"RT-85 negative-control systemd-run failed: {start.stderr.strip()}"
            )
        deadline = time.monotonic() + 8.0
        main_pid = 0
        control_group = ""
        while time.monotonic() < deadline:
            main_pid = int(_show(unit, "MainPID") or "0")
            control_group = _show(unit, "ControlGroup")
            if main_pid > 0 and control_group.startswith("/"):
                break
            time.sleep(0.05)
        if main_pid <= 0 or not control_group.startswith("/"):
            raise RuntimeError("RT-85 negative control did not publish MainPID/ControlGroup")

        child = subprocess.Popen(
            ["/usr/bin/sleep", "60"], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            close_fds=True, start_new_session=True,
        )
        child_pidfd = os.pidfd_open(child.pid, 0)
        cgroup_dir = Path("/sys/fs/cgroup") / control_group.lstrip("/")
        (cgroup_dir / "cgroup.procs").write_text(f"{child.pid}\n", encoding="ascii")
        child_cgroup = Path(f"/proc/{child.pid}/cgroup").read_text(encoding="ascii")
        if control_group not in child_cgroup or main_pid == child.pid:
            raise RuntimeError(
                "RT-85 negative-control placement failed: "
                f"main_pid={main_pid} worker_pid={child.pid} "
                f"worker_cgroup={child_cgroup!r}"
            )
        main_pidfd = os.pidfd_open(main_pid, 0)
        signal.pidfd_send_signal(main_pidfd, signal.SIGKILL, None, 0)
        main_exited = _wait_pidfd(main_pidfd, 8.0)
        inactive = _wait_unit_inactive(unit)
        worker_still_live = not _pidfd_ready(child_pidfd)
        events_path = cgroup_dir / "cgroup.events"
        events = _memory_events(events_path)
        result.update({
            "main_pid": main_pid,
            "worker_pid": child.pid,
            "kill_mode": _show(unit, "KillMode"),
            "worker_cgroup": child_cgroup,
            "main_pidfd_readable": main_exited,
            "unit_inactive_or_failed": inactive,
            "worker_pidfd_readable": not worker_still_live,
            "cgroup_events": events,
            "populated": events.get("populated"),
            "finalizer_verdict": (
                "INCOMPLETE"
                if not classify_envelope_termination(
                    populated=(events.get("populated") == 1),
                    cgroup_root_removed=False,
                    launcher_pidfd_readable=main_exited,
                )
                else "VERIFIED"
            ),
        })
        result["status"] = (
            "PASS"
            if result["kill_mode"] == "process"
            and main_exited and inactive and worker_still_live
            and events.get("populated") == 1
            and result["finalizer_verdict"] == "INCOMPLETE"
            else "FAIL"
        )
        return result
    finally:
        if child_pidfd >= 0:
            if not _pidfd_ready(child_pidfd):
                try:
                    signal.pidfd_send_signal(child_pidfd, signal.SIGKILL, None, 0)
                except OSError:
                    pass
            if child is not None:
                try:
                    child.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    pass
            os.close(child_pidfd)
        if main_pidfd >= 0:
            os.close(main_pidfd)
        _stop_unit(unit)


def _memory_events(path: Path) -> dict[str, int]:
    try:
        rows = path.read_text(encoding="ascii").splitlines()
    except OSError:
        return {}
    values: dict[str, int] = {}
    for row in rows:
        fields = row.split()
        if len(fields) == 2 and fields[1].isdecimal():
            values[fields[0]] = int(fields[1], 10)
    return values


def _memory_events_fd_snapshot(fd: int, path: Path) -> dict[str, object]:
    """Read one pinned memory.events object and preserve enough provenance to audit it."""
    import fcntl
    import stat

    descriptor = os.fstat(fd)
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    try:
        raw = os.pread(fd, 4096, 0)
    except OSError as exc:
        return {
            "path": str(path), "fd": fd, "flags": flags,
            "dev": descriptor.st_dev, "ino": descriptor.st_ino,
            "bytes_read": 0, "raw": "", "read_error": f"{type(exc).__name__}:{exc}",
            "values": {}, "complete": False,
        }
    path_present = True
    try:
        path_stat = os.stat(path, follow_symlinks=False)
        path_identity_matches = (
            stat.S_ISREG(descriptor.st_mode)
            and descriptor.st_dev == path_stat.st_dev
            and descriptor.st_ino == path_stat.st_ino
        )
    except FileNotFoundError:
        # systemd may remove the cgroup pathname after OOM while this already
        # opened descriptor still pins the original kernfs object.
        path_present = False
        path_identity_matches = stat.S_ISREG(descriptor.st_mode)
    except OSError:
        path_identity_matches = False
    raw_text = raw.decode("ascii", "replace")
    values: dict[str, int] = {}
    for row in raw_text.splitlines():
        fields = row.split()
        if len(fields) == 2 and fields[1].isdecimal():
            values[fields[0]] = int(fields[1], 10)
    required = {"low", "high", "max", "oom", "oom_kill", "oom_group_kill"}
    return {
        "path": str(path), "fd": fd, "flags": flags,
        "dev": descriptor.st_dev, "ino": descriptor.st_ino,
        "path_present": path_present,
        "bytes_read": len(raw), "raw": raw_text,
        "path_identity_matches": path_identity_matches,
        "values": values,
        "missing_keys": sorted(required - values.keys()),
        "complete": bool(raw) and required.issubset(values) and path_identity_matches,
    }


def _memory_events_evidence_state(
    *,
    read_errors: list[str | None],
    leaf_missing: bool,
    localevents: bool,
    raw_complete: bool,
    root_before_bytes: int,
    root_after_bytes: int,
    leaf_before_bytes: int,
    leaf_after_bytes: int,
    counter_delta: bool,
) -> str:
    if any(read_errors):
        return "EVIDENCE_READ_ERROR"
    if localevents and leaf_missing:
        return "EVIDENCE_OBJECT_MISSING"
    if root_before_bytes == 0 or root_after_bytes == 0 or (
        localevents and (leaf_before_bytes == 0 or leaf_after_bytes == 0)
    ):
        return "EVIDENCE_READ_EMPTY"
    if not raw_complete:
        return "EVIDENCE_READ_INVALID"
    return "COUNTER_INCREMENTED" if counter_delta else "COUNTER_ZERO"


def _proc_cgroup_path(pid: int) -> str:
    rows = Path(f"/proc/{pid}/cgroup").read_text(encoding="ascii").splitlines()
    for row in rows:
        fields = row.split(":", 2)
        if len(fields) == 3 and fields[0] == "0" and fields[1] == "":
            value = fields[2]
            if value.startswith("/") and ".." not in Path(value).parts:
                return value
    raise RuntimeError(f"PID {pid} has no unified cgroup-v2 membership")


def _cgroup_controller_snapshot(path: Path) -> dict[str, object]:
    def read(name: str) -> str:
        try:
            return (path / name).read_text(encoding="ascii").strip()
        except OSError:
            return "MISSING"
    return {
        "path": str(path),
        "controllers": read("cgroup.controllers"),
        "subtree_control": read("cgroup.subtree_control"),
        "type": read("cgroup.type"),
        "memory.max": read("memory.max"),
        "pids.max": read("pids.max"),
        "cpu.max": read("cpu.max"),
    }


def _cgroup_ancestor_resource_snapshot(workload_dir: Path, envelope_dir: Path) -> list[dict[str, str]]:
    """Record resource-control files from the workload cgroup up to its envelope."""
    snapshots: list[dict[str, str]] = []
    current = workload_dir
    while True:
        def read(name: str) -> str:
            try:
                return (current / name).read_text(encoding="ascii").strip()
            except OSError:
                return "MISSING"
        snapshots.append({
            "path": str(current),
            "memory.max": read("memory.max"),
            "pids.max": read("pids.max"),
            "cpu.max": read("cpu.max"),
            "cgroup.controllers": read("cgroup.controllers"),
            "cgroup.subtree_control": read("cgroup.subtree_control"),
            "cgroup.type": read("cgroup.type"),
        })
        if current == envelope_dir:
            break
        if envelope_dir not in current.parents:
            raise RuntimeError("workload cgroup is not beneath the envelope directory")
        current = current.parent
    return snapshots


def _cgroup_mount_has_memory_localevents() -> bool:
    try:
        for row in Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines():
            if " - cgroup2 " in row:
                options = row.split(" - ", 1)[1].split()
                return any("memory_localevents" in item.split(",") for item in options)
    except OSError:
        pass
    return False


def rt86_oom_kill_policy_probe() -> dict[str, object]:
    """Verify systemd's kill-on-OOM policy and no-restart contract."""
    token = uuid.uuid4().hex[:12]
    unit = f"frontier-rt86-kill-{token}.service"
    code = (
        "import time\n"
        "time.sleep(2.0)\n"
        "chunks=[]\n"
        "while True:\n"
        " b=bytearray(1024*1024)\n"
        " for i in range(0,len(b),4096): b[i]=1\n"
        " chunks.append(b)\n"
        " time.sleep(0.02)\n"
    )
    result: dict[str, object] = {"case": "RT86_OOM_KILL_POLICY_NO_RESTART", "unit": unit}
    try:
        start = _run([
            "/usr/bin/systemd-run", "--quiet", "--no-block", f"--unit={unit}",
            "--property=Type=exec", "--property=KillMode=control-group",
            "--property=Restart=no", "--property=OOMPolicy=kill",
            "--property=MemoryMax=48M", "--property=MemorySwapMax=0",
            "--property=RuntimeMaxSec=20s", "--property=Delegate=yes",
            "--property=DelegateSubgroup=init", "--property=MemoryAccounting=yes",
            "--property=StandardOutput=null", "--property=StandardError=journal", "--",
            "/usr/bin/python3", "-I", "-S", "-c", code,
        ], timeout=15.0)
        if start.returncode != 0:
            raise RuntimeError(f"RT-86 kill-policy unit failed: {start.stderr.strip()}")
        deadline = time.monotonic() + 8.0
        invocation_before = ""
        while time.monotonic() < deadline:
            invocation_before = _show(unit, "InvocationID")
            if len(invocation_before) == 32:
                break
            time.sleep(0.05)
        if len(invocation_before) != 32:
            raise RuntimeError("RT-86 kill-policy unit did not publish InvocationID")
        inactive = _wait_unit_inactive(unit, timeout=20.0)
        result.update({
            "oom_policy": _show(unit, "OOMPolicy"),
            "restart": _show(unit, "Restart"),
            "kill_mode": _show(unit, "KillMode"),
            "memory_oom_group": _show(unit, "MemoryOOMGroup"),
            "invocation_id_before": invocation_before,
            "invocation_id_after": _show(unit, "InvocationID"),
            "result_property": _show(unit, "Result"),
            "n_restarts": _show(unit, "NRestarts"),
            "unit_inactive_or_failed": inactive,
            "counter_capture": "SEPARATE_CONTINUE_POLICY_OBSERVER_CASE",
        })
        result["status"] = (
            "PASS"
            if result["restart"] == "no"
            and result["oom_policy"] == "kill"
            and result["kill_mode"] == "control-group"
            and result["result_property"] == "oom-kill"
            and result["n_restarts"] in {"", "0"}
            and inactive
            and result["invocation_id_after"] == invocation_before
            else "FAIL"
        )
        return result
    finally:
        _stop_unit(unit)


def rt86_oom_counter_capture_probe() -> dict[str, object]:
    """Keep the envelope alive after worker OOM so its own counter can be sealed."""
    token = uuid.uuid4().hex[:12]
    unit = f"frontier-rt86-counter-{token}.service"
    report_path = Path(f"/tmp/frontier-rt86-counter-{token}.json")
    result: dict[str, object] = {"case": "RT86_OOM_COUNTER_ON_LIVE_ENVELOPE", "unit": unit}
    code = (
        "import os,select,signal,json,time\n"
        "from pathlib import Path\n"
        "unit_dir=Path(__UNIT_DIR__)\n"
        "report_path=Path(__REPORT_PATH__)\n"
        "worker_code=__WORKER_CODE__\n"
        "events_path=unit_dir/'memory.events'\n"
        "fd=os.open(events_path,os.O_RDONLY|os.O_CLOEXEC)\n"
        "before_error=None\n"
        "try: before=os.pread(fd,4096,0)\n"
        "except OSError as exc: before=b''; before_error=f'{type(exc).__name__}:{exc}'\n"
        "self_cgroup=Path('/proc/self/cgroup').read_text()\n"
        "worker_path=next(row.split(':',2)[2] for row in self_cgroup.splitlines() if row.startswith('0::'))\n"
        "leaf_events_path=Path('/sys/fs/cgroup')/worker_path.lstrip('/')/'memory.events'\n"
        "leaf_fd=None\n"
        "leaf_before=b''\n"
        "leaf_before_error=None\n"
        "try:\n"
        " leaf_fd=os.open(leaf_events_path,os.O_RDONLY|os.O_CLOEXEC)\n"
        " try: leaf_before=os.pread(leaf_fd,4096,0)\n"
        " except OSError as exc: leaf_before_error=f'{type(exc).__name__}:{exc}'\n"
        "except FileNotFoundError: pass\n"
        "pid=os.fork()\n"
        "if pid==0:\n"
        " os.execv('/usr/bin/python3',['/usr/bin/python3','-I','-S','-c',worker_code])\n"
        "worker_cgroup=Path(f'/proc/{pid}/cgroup').read_text()\n"
        "pidfd=os.pidfd_open(pid,0)\n"
        "poller=select.poll(); poller.register(pidfd,select.POLLIN|select.POLLHUP|select.POLLERR)\n"
        "ready=bool(poller.poll(20000))\n"
        "proc_snapshot={}\n"
        "for name in ('stat','status','cgroup'):\n"
        " try: proc_snapshot[name]=Path(f'/proc/{pid}/{name}').read_text()\n"
        " except OSError as exc: proc_snapshot[name]=f'{type(exc).__name__}:{exc}'\n"
        "after_error=None\n"
        "try: after=os.pread(fd,4096,0)\n"
        "except OSError as exc: after=b''; after_error=f'{type(exc).__name__}:{exc}'\n"
        "leaf_after=b''; leaf_after_error=None\n"
        "if leaf_fd is not None:\n"
        " try: leaf_after=os.pread(leaf_fd,4096,0)\n"
        " except OSError as exc: leaf_after_error=f'{type(exc).__name__}:{exc}'\n"
        "waited,status=os.waitpid(pid,0)\n"
        "values=lambda raw:{row.split()[0]:int(row.split()[1]) for row in raw.decode('ascii','replace').splitlines() if len(row.split())==2 and row.split()[1].isdecimal()}\n"
        "b=values(before); a=values(after)\n"
        "leaf_b=values(leaf_before); leaf_a=values(leaf_after)\n"
        "event_stat=os.stat(events_path,follow_symlinks=False); event_fd_stat=os.fstat(fd)\n"
        "leaf_identity=(os.fstat(leaf_fd).st_dev==os.stat(leaf_events_path,follow_symlinks=False).st_dev and os.fstat(leaf_fd).st_ino==os.stat(leaf_events_path,follow_symlinks=False).st_ino) if leaf_fd is not None else False\n"
        "report={'worker_pid':pid,'worker_cgroup':worker_cgroup,'pidfd_ready':ready,'proc_before_reap':proc_snapshot,'waitpid_pid':waited,'wait_status':status,'exit_code':os.waitstatus_to_exitcode(status),'before_raw':before.decode('ascii','replace'),'after_raw':after.decode('ascii','replace'),'before_bytes':len(before),'after_bytes':len(after),'before_error':before_error,'after_error':after_error,'leaf_before_error':leaf_before_error,'leaf_after_error':leaf_after_error,'fd':fd,'fd_dev':event_fd_stat.st_dev,'fd_ino':event_fd_stat.st_ino,'path_dev':event_stat.st_dev,'path_ino':event_stat.st_ino,'path_identity_matches':event_fd_stat.st_dev==event_stat.st_dev and event_fd_stat.st_ino==event_stat.st_ino,'leaf_path':str(leaf_events_path),'leaf_present':leaf_fd is not None,'leaf_before_raw':leaf_before.decode('ascii','replace'),'leaf_after_raw':leaf_after.decode('ascii','replace'),'leaf_before_bytes':len(leaf_before),'leaf_after_bytes':len(leaf_after),'leaf_fd':leaf_fd,'leaf_identity_matches':leaf_identity,'leaf_oom_kill_delta':max(0,leaf_a.get('oom_kill',0)-leaf_b.get('oom_kill',0)),'leaf_oom_group_kill_delta':max(0,leaf_a.get('oom_group_kill',0)-leaf_b.get('oom_group_kill',0)),'oom_kill_delta':max(0,a.get('oom_kill',0)-b.get('oom_kill',0)),'oom_group_kill_delta':max(0,a.get('oom_group_kill',0)-b.get('oom_group_kill',0))}\n"
        "report_path.write_text(json.dumps(report,sort_keys=True),encoding='utf-8')\n"
        "time.sleep(10)\n"
    )
    worker_code = (
        "import time\n"
        "time.sleep(2.0)\n"
        "chunks=[]\n"
        "while True:\n"
        " b=bytearray(1024*1024)\n"
        " for i in range(0,len(b),4096): b[i]=1\n"
        " chunks.append(b)\n"
        " time.sleep(0.02)\n"
    )
    try:
        start = _run([
            "/usr/bin/systemd-run", "--quiet", "--no-block", f"--unit={unit}",
            "--property=Type=exec", "--property=KillMode=control-group",
            "--property=Restart=no", "--property=OOMPolicy=continue",
            "--property=MemoryMax=48M",
            "--property=MemorySwapMax=0", "--property=RuntimeMaxSec=30s",
            "--property=Delegate=yes", "--property=DelegateSubgroup=init",
            "--property=MemoryAccounting=yes", "--property=StandardOutput=null",
            "--property=StandardError=journal", "--",
            "/usr/bin/python3", "-I", "-S", "-c",
            code.replace("__UNIT_DIR__", repr(str(Path("/sys/fs/cgroup/system.slice") / unit)))
                .replace("__REPORT_PATH__", repr(str(report_path)))
                .replace("__WORKER_CODE__", repr(worker_code)),
        ], timeout=15.0)
        if start.returncode != 0:
            raise RuntimeError(f"RT-86 counter unit failed: {start.stderr.strip()}")
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline and not report_path.is_file():
            time.sleep(0.02)
        if not report_path.is_file():
            raise RuntimeError("RT-86 counter observer did not seal its evidence report")
        worker_report = json.loads(report_path.read_text(encoding="utf-8"))
        control_group = _show(unit, "ControlGroup")
        invocation_before_stop = _show(unit, "InvocationID")
        active_state = _show(unit, "ActiveState")
        oom_policy = _show(unit, "OOMPolicy")
        restart = _show(unit, "Restart")
        n_restarts = _show(unit, "NRestarts")
        memory_oom_group = (
            (Path("/sys/fs/cgroup") / control_group.lstrip("/") / "memory.oom.group")
            .read_text(encoding="ascii").strip()
            if control_group.startswith("/") else "MISSING"
        )
        worker_cgroup = worker_report.get("worker_cgroup", "")
        worker_path = (
            worker_cgroup[3:].rstrip("\n")
            if isinstance(worker_cgroup, str) and worker_cgroup.startswith("0::")
            else ""
        )
        within = bool(
            worker_path
            and (worker_path == control_group
                 or worker_path.startswith(control_group.rstrip("/") + "/"))
        )
        workload_dir = Path("/sys/fs/cgroup") / worker_path.lstrip("/")
        unit_dir = Path("/sys/fs/cgroup") / control_group.lstrip("/")
        localevents = _cgroup_mount_has_memory_localevents()
        leaf_values_before = {
            row.split()[0]: int(row.split()[1])
            for row in worker_report.get("leaf_before_raw", "").splitlines()
            if len(row.split()) == 2 and row.split()[1].isdecimal()
        }
        leaf_values_after = {
            row.split()[0]: int(row.split()[1])
            for row in worker_report.get("leaf_after_raw", "").splitlines()
            if len(row.split()) == 2 and row.split()[1].isdecimal()
        }
        before_values = {
            row.split()[0]: int(row.split()[1])
            for row in worker_report.get("before_raw", "").splitlines()
            if len(row.split()) == 2 and row.split()[1].isdecimal()
        }
        after_values = {
            row.split()[0]: int(row.split()[1])
            for row in worker_report.get("after_raw", "").splitlines()
            if len(row.split()) == 2 and row.split()[1].isdecimal()
        }
        required = {"low", "high", "max", "oom", "oom_kill", "oom_group_kill"}
        root_raw_complete = (
            worker_report.get("before_bytes", 0) > 0
            and worker_report.get("after_bytes", 0) > 0
            and required.issubset(before_values)
            and required.issubset(after_values)
            and worker_report.get("path_identity_matches") is True
            and not worker_report.get("before_error")
            and not worker_report.get("after_error")
        )
        leaf_raw_complete = (
            worker_report.get("leaf_present") is True
            and worker_report.get("leaf_before_bytes", 0) > 0
            and worker_report.get("leaf_after_bytes", 0) > 0
            and required.issubset(leaf_values_before)
            and required.issubset(leaf_values_after)
            and worker_report.get("leaf_identity_matches") is True
            and not worker_report.get("leaf_before_error")
            and not worker_report.get("leaf_after_error")
        )
        raw_complete = root_raw_complete and (not localevents or leaf_raw_complete)
        read_errors = [
            worker_report.get("before_error"),
            worker_report.get("after_error"),
        ]
        if localevents:
            read_errors.extend([
                worker_report.get("leaf_before_error"),
                worker_report.get("leaf_after_error"),
            ])
        counter_delta = (
            (worker_report.get("leaf_oom_kill_delta", 0) > 0
             or worker_report.get("leaf_oom_group_kill_delta", 0) > 0)
            if localevents else
            (worker_report.get("oom_kill_delta", 0) > 0
             or worker_report.get("oom_group_kill_delta", 0) > 0)
        )
        evidence_state = _memory_events_evidence_state(
            read_errors=read_errors,
            leaf_missing=not worker_report.get("leaf_present"),
            localevents=localevents,
            raw_complete=raw_complete,
            root_before_bytes=worker_report.get("before_bytes", 0),
            root_after_bytes=worker_report.get("after_bytes", 0),
            leaf_before_bytes=worker_report.get("leaf_before_bytes", 0),
            leaf_after_bytes=worker_report.get("leaf_after_bytes", 0),
            counter_delta=counter_delta,
        )
        exit_code = worker_report.get("exit_code")
        result.update({
            "control_group": control_group,
            "worker_cgroup": worker_cgroup,
            "worker_is_within_envelope": within,
            "worker_pid": worker_report.get("worker_pid"),
            "worker_pidfd_ready": worker_report.get("pidfd_ready"),
            "worker_proc_snapshot_before_reap": worker_report.get("proc_before_reap"),
            "worker_exit_code": exit_code,
            "worker_terminated_by_sigkill": exit_code == -signal.SIGKILL,
            "memory_events_before_raw": worker_report.get("before_raw"),
            "memory_events_after_raw": worker_report.get("after_raw"),
            "memory_events_before_bytes": worker_report.get("before_bytes"),
            "memory_events_after_bytes": worker_report.get("after_bytes"),
            "memory_events_fd": worker_report.get("fd"),
            "memory_events_fd_dev": worker_report.get("fd_dev"),
            "memory_events_fd_ino": worker_report.get("fd_ino"),
            "memory_events_path_dev": worker_report.get("path_dev"),
            "memory_events_path_ino": worker_report.get("path_ino"),
            "memory_events_path_identity_matches": worker_report.get("path_identity_matches"),
            "memory_events_leaf_path": worker_report.get("leaf_path"),
            "memory_events_leaf_present": worker_report.get("leaf_present"),
            "memory_events_leaf_before_raw": worker_report.get("leaf_before_raw"),
            "memory_events_leaf_after_raw": worker_report.get("leaf_after_raw"),
            "memory_events_leaf_identity_matches": worker_report.get("leaf_identity_matches"),
            "memory_localevents_mount_option": localevents,
            "controller_layout": {
                "unit": _cgroup_controller_snapshot(unit_dir),
                "workload": _cgroup_controller_snapshot(workload_dir),
            },
            "resource_constraints_workload_to_envelope": _cgroup_ancestor_resource_snapshot(
                workload_dir, unit_dir
            ),
            "oom_kill_delta": worker_report.get("oom_kill_delta"),
            "oom_group_kill_delta": worker_report.get("oom_group_kill_delta"),
            "leaf_oom_kill_delta": worker_report.get("leaf_oom_kill_delta"),
            "leaf_oom_group_kill_delta": worker_report.get("leaf_oom_group_kill_delta"),
            "memory_events_keys_complete": required.issubset(before_values) and required.issubset(after_values),
            "restart": restart,
            "n_restarts": n_restarts,
            "oom_policy": oom_policy,
            "memory_oom_group": memory_oom_group,
            "invocation_id_before_stop": invocation_before_stop,
            "active_state_when_counter_sealed": active_state,
            "raw_counter_evidence_complete": raw_complete,
            "memory_events_evidence_state": evidence_state,
            "memory_events_read_errors": {
                "before": worker_report.get("before_error"),
                "after": worker_report.get("after_error"),
                "leaf_before": worker_report.get("leaf_before_error"),
                "leaf_after": worker_report.get("leaf_after_error"),
            },
            "counter_incremented": counter_delta,
        })
        result["status"] = (
            "PASS"
            if within and worker_report.get("pidfd_ready") is True
            and worker_report.get("wait_status") is not None
            and worker_report.get("worker_pid") != int(_show(unit, "MainPID") or "0")
            and worker_report.get("worker_cgroup", "").startswith("0::")
            and worker_report.get("exit_code") == -signal.SIGKILL
            and raw_complete and counter_delta
            and restart == "no" and n_restarts in {"", "0"}
            and oom_policy == "continue" and memory_oom_group == "0"
            and active_state == "active"
            else "INCOMPLETE" if not raw_complete else "FAIL"
        )
        return result
    finally:
        _stop_unit(unit)
        try:
            report_path.unlink()
        except OSError:
            pass


def main() -> int:
    if os.geteuid() != 0:
        print("RT85_RT86_SYSTEMD_PROBE=BLOCKED reason=requires_root", file=sys.stderr)
        return 2
    rt82 = rt82_delegate_default_oom_policy_probe()
    rt85 = rt85_placeholder_mainpid_probe()
    rt85_negative = rt85_process_killmode_survivor_control()
    rt86_kill = rt86_oom_kill_policy_probe()
    rt86_counter = rt86_oom_counter_capture_probe()
    report = {
        "schema": "FRONTIER-RT82-RT85-RT86-SYSTEMD-PROBE-2",
        "rt82": rt82,
        "rt85": rt85,
        "rt85_negative_control": rt85_negative,
        "rt86_kill_policy": rt86_kill,
        "rt86_counter_capture": rt86_counter,
        "status": (
            "PASS"
            if all(item.get("status") == "PASS" for item in (
                rt82, rt85, rt85_negative, rt86_kill, rt86_counter
            ))
            else "FAIL"
        ),
    }
    Path("evidence").mkdir(exist_ok=True)
    Path("evidence/github_actions_rt85_rt86_systemd_probe.json").write_text(
        json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )
    print("RT85_RT86_SYSTEMD_PROBE=" + report["status"])
    print(json.dumps(report, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
