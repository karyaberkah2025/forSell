from __future__ import annotations

import os
from pathlib import Path

import pytest

from sandbox.worker_process_identity import WorkerIdentityError, open_worker_pidfd


def _write_process(
    proc: Path,
    procfs_pid: int,
    *,
    parent_procfs_pid: int,
    nspid: str,
    cgroup: str,
    namespace_file: Path,
    start: str = "12345",
    comm: str = "frontier-worker",
) -> None:
    process = proc / str(procfs_pid)
    (process / "ns").mkdir(parents=True)
    (process / "task" / str(procfs_pid)).mkdir(parents=True)
    fields = ["S", str(parent_procfs_pid)] + ["0"] * 17 + [start]
    (process / "stat").write_text(
        f"{procfs_pid} ({comm}) " + " ".join(fields),
        encoding="ascii",
    )
    (process / "status").write_text(
        f"Name:\tpython3\nNSpid:\t{nspid}\n",
        encoding="ascii",
    )
    (process / "cgroup").write_text(f"0::{cgroup}\n", encoding="ascii")
    (process / "ns" / "pid").hardlink_to(namespace_file)
    (process / "task" / str(procfs_pid) / "children").write_text("", encoding="ascii")


def _fixture(
    tmp_path: Path,
    *,
    worker_inner_pid: int = 2,
    worker_cgroup: str = "/frontier/run-1",
):
    proc = tmp_path / "proc"
    (proc / "self").mkdir(parents=True)
    (proc / "self" / "fdinfo").mkdir()
    (proc / "self" / "status").write_text(
        f"Name:\tpytest\nNSpid:\t9000 {os.getpid()}\n",
        encoding="ascii",
    )
    cgroup_root = tmp_path / "sys" / "fs" / "cgroup"
    leaf = cgroup_root / "frontier" / "run-1"
    leaf.mkdir(parents=True)

    worker_namespace = tmp_path / "pidns-worker"
    worker_namespace.write_text("worker namespace", encoding="ascii")
    outer_namespace = tmp_path / "pidns-outer"
    outer_namespace.write_text("outer namespace", encoding="ascii")

    # Procfs sees host PIDs; the supervisor's caller namespace sees the
    # second NSpid entry. Bubblewrap's JSON status PID is 300 in that namespace.
    _write_process(
        proc, 1000, parent_procfs_pid=1, nspid="1000 100",
        cgroup="/frontier/run-1", namespace_file=outer_namespace,
        start="10000", comm="bwrap-monitor",
    )
    _write_process(
        proc, 4000, parent_procfs_pid=1000, nspid="4000 300 1",
        cgroup="/frontier/run-1", namespace_file=worker_namespace,
        start="11111", comm="bwrap-init",
    )
    _write_process(
        proc, 4321, parent_procfs_pid=4000,
        nspid=f"4321 301 {worker_inner_pid}",
        cgroup=worker_cgroup, namespace_file=worker_namespace,
        start="12345", comm="a) (S 0 0 0",
    )
    (proc / "4000" / "task" / "4000" / "children").write_text(
        "4321\n", encoding="ascii"
    )
    (leaf / "cgroup.procs").write_text("1000\n4000\n4321\n", encoding="ascii")
    status_fd = os.open(tmp_path / "pidfd-status", os.O_CREAT | os.O_RDWR, 0o600)
    worker_fd = os.open(tmp_path / "pidfd-worker", os.O_CREAT | os.O_RDWR, 0o600)
    info = {
        status_fd: {"procfs_pid": 4000, "nspid": (4000, 300, 1)},
        worker_fd: {"procfs_pid": 4321, "nspid": (4321, 301, worker_inner_pid)},
    }

    def opener(pid, flags):
        if pid == 300:
            return status_fd
        if pid == 301:
            return worker_fd
        raise OSError(3, f"unexpected pidfd_open pid={pid}")

    def info_reader(fd):
        return info[fd]

    return proc, cgroup_root, leaf, status_fd, worker_fd, opener, info_reader


def _close_if_open(fd: int) -> None:
    try:
        os.close(fd)
    except OSError:
        pass


def test_maps_bwrap_status_pid_to_procfs_and_actual_worker_pidfd(tmp_path):
    proc, cgroup_root, leaf, status_fd, worker_fd, opener, info_reader = _fixture(tmp_path)
    try:
        result_fd, identity = open_worker_pidfd(
            300, leaf, proc_root=proc, cgroup_root=cgroup_root,
            pidfd_open=opener, pidfd_info=info_reader,
        )
        assert result_fd == worker_fd
        assert identity["status_pid"] == 300
        assert identity["status_procfs_pid"] == 4000
        assert identity["status_pid_role"] == "pid_namespace_init"
        assert identity["caller_pid_namespace_index"] == 1
        assert identity["pid"] == 301
        assert identity["procfs_pid"] == 4321
        assert identity["parent_procfs_pid"] == 4000
        assert identity["nspid"] == [4321, 301, 2]
        assert identity["start_time"] == "12345"
        assert identity["identity_verified"] is True
    finally:
        _close_if_open(status_fd)
        _close_if_open(worker_fd)


def test_accepts_status_pid_when_bubblewrap_reports_application_worker(tmp_path):
    proc, cgroup_root, leaf, status_fd, worker_fd, opener, info_reader = _fixture(
        tmp_path, worker_inner_pid=7
    )

    def direct_opener(pid, flags):
        if pid == 301:
            return worker_fd
        raise OSError(3, f"unexpected pidfd_open pid={pid}")

    def direct_info(fd):
        return info_reader(fd)

    try:
        result_fd, identity = open_worker_pidfd(
            301, leaf, proc_root=proc, cgroup_root=cgroup_root,
            pidfd_open=direct_opener, pidfd_info=direct_info,
        )
        assert result_fd == worker_fd
        assert identity["status_pid_role"] == "application_worker"
        assert identity["pid"] == 301
        assert identity["nspid"] == [4321, 301, 7]
    finally:
        _close_if_open(status_fd)
        _close_if_open(worker_fd)


def test_accepts_cgroup_procs_ids_in_caller_pid_namespace(tmp_path):
    proc, cgroup_root, leaf, status_fd, worker_fd, opener, info_reader = _fixture(tmp_path)
    (leaf / "cgroup.procs").write_text("100\n300\n301\n", encoding="ascii")
    try:
        result_fd, _identity = open_worker_pidfd(
            300, leaf, proc_root=proc, cgroup_root=cgroup_root,
            pidfd_open=opener, pidfd_info=info_reader,
        )
        assert result_fd == worker_fd
    finally:
        _close_if_open(status_fd)
        _close_if_open(worker_fd)


def test_rejects_ambiguous_multiple_direct_application_children(tmp_path):
    proc, cgroup_root, leaf, status_fd, worker_fd, opener, info_reader = _fixture(tmp_path)
    namespace = proc / "4321" / "ns" / "pid"
    _write_process(
        proc, 4322, parent_procfs_pid=4000, nspid="4322 302 3",
        cgroup="/frontier/run-1", namespace_file=namespace, start="12346",
    )
    (proc / "4000" / "task" / "4000" / "children").write_text(
        "4321 4322\n", encoding="ascii"
    )
    (leaf / "cgroup.procs").write_text("1000\n4000\n4321\n4322\n", encoding="ascii")
    try:
        with pytest.raises(WorkerIdentityError, match="exactly one direct application child"):
            open_worker_pidfd(
                300, leaf, proc_root=proc, cgroup_root=cgroup_root,
                pidfd_open=opener, pidfd_info=info_reader,
            )
    finally:
        _close_if_open(status_fd)
        _close_if_open(worker_fd)


def test_rejects_worker_outside_exact_run_cgroup(tmp_path):
    proc, cgroup_root, leaf, status_fd, worker_fd, opener, info_reader = _fixture(
        tmp_path, worker_cgroup="/frontier/other-run"
    )
    (leaf / "cgroup.procs").write_text("1000\n4000\n", encoding="ascii")
    try:
        with pytest.raises(WorkerIdentityError, match="exactly one direct application child"):
            open_worker_pidfd(
                300, leaf, proc_root=proc, cgroup_root=cgroup_root,
                pidfd_open=opener, pidfd_info=info_reader,
            )
    finally:
        _close_if_open(status_fd)
        _close_if_open(worker_fd)


def test_rejects_worker_in_another_pid_namespace(tmp_path):
    proc, cgroup_root, leaf, status_fd, worker_fd, opener, info_reader = _fixture(tmp_path)
    other_namespace = tmp_path / "pidns-other"
    other_namespace.write_text("other namespace", encoding="ascii")
    worker_ns = proc / "4321" / "ns" / "pid"
    worker_ns.unlink()
    worker_ns.hardlink_to(other_namespace)
    try:
        with pytest.raises(WorkerIdentityError, match="exactly one direct application child"):
            open_worker_pidfd(
                300, leaf, proc_root=proc, cgroup_root=cgroup_root,
                pidfd_open=opener, pidfd_info=info_reader,
            )
    finally:
        _close_if_open(status_fd)
        _close_if_open(worker_fd)


def test_rejects_status_pidfd_nspid_that_does_not_match_bwrap_status_pid(tmp_path):
    proc, cgroup_root, leaf, status_fd, worker_fd, opener, info_reader = _fixture(tmp_path)

    def wrong_info(fd):
        result = info_reader(fd)
        if fd == status_fd:
            return {"procfs_pid": 4000, "nspid": (4000, 999, 1)}
        return result

    try:
        with pytest.raises(WorkerIdentityError, match="does not map"):
            open_worker_pidfd(
                300, leaf, proc_root=proc, cgroup_root=cgroup_root,
                pidfd_open=opener, pidfd_info=wrong_info,
            )
    finally:
        _close_if_open(status_fd)
        _close_if_open(worker_fd)


def test_rejects_pidfd_for_different_worker_process(tmp_path):
    proc, cgroup_root, leaf, status_fd, worker_fd, opener, info_reader = _fixture(tmp_path)

    def wrong_worker_info(fd):
        result = info_reader(fd)
        if fd == worker_fd:
            return {"procfs_pid": 4000, "nspid": (4000, 300, 1)}
        return result

    try:
        with pytest.raises(WorkerIdentityError, match="does not identify"):
            open_worker_pidfd(
                300, leaf, proc_root=proc, cgroup_root=cgroup_root,
                pidfd_open=opener, pidfd_info=wrong_worker_info,
            )
    finally:
        _close_if_open(status_fd)
        _close_if_open(worker_fd)


def test_rejects_pid_reuse_during_worker_pidfd_open(tmp_path):
    proc, cgroup_root, leaf, status_fd, worker_fd, opener, info_reader = _fixture(tmp_path)

    def racing_opener(pid, flags):
        fd = opener(pid, flags)
        if pid == 301:
            stat_path = proc / "4321" / "stat"
            raw = stat_path.read_text(encoding="ascii")
            stat_path.write_text(raw.rsplit(" ", 1)[0] + " 99999", encoding="ascii")
        return fd

    try:
        with pytest.raises(WorkerIdentityError, match="identity changed"):
            open_worker_pidfd(
                300, leaf, proc_root=proc, cgroup_root=cgroup_root,
                pidfd_open=racing_opener, pidfd_info=info_reader,
            )
    finally:
        _close_if_open(status_fd)
        _close_if_open(worker_fd)


def test_rejects_empty_run_cgroup_procs(tmp_path):
    proc, cgroup_root, leaf, status_fd, worker_fd, opener, info_reader = _fixture(tmp_path)
    (leaf / "cgroup.procs").write_text("", encoding="ascii")
    (leaf / "cgroup.events").write_text("populated 1\n", encoding="ascii")
    try:
        with pytest.raises(WorkerIdentityError, match="cgroup.procs is empty"):
            open_worker_pidfd(
                300, leaf, proc_root=proc, cgroup_root=cgroup_root,
                pidfd_open=opener, pidfd_info=info_reader,
            )
    finally:
        _close_if_open(status_fd)
        _close_if_open(worker_fd)
