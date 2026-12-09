"""Regression tests for aSelf Unit-root cgroup evidence integration."""
from __future__ import annotations

from pathlib import Path

import pytest

from engine.forsell_worker_evidence import ForSellLinuxOSEvidenceCollector


class _CaptureCollector:
    def collect(self, pid, cgroup_leaf, limits, run_id):
        leaf = Path(cgroup_leaf)
        return {
            "pid": pid,
            "run_id": run_id,
            "leaf_path": str(leaf),
            "memory_max": (cgroup_leaf / "memory.max").read_text(encoding="ascii"),
            "pids_max": (cgroup_leaf / "pids.max").read_text(encoding="ascii"),
            "cpu_max": (cgroup_leaf / "cpu.max").read_text(encoding="ascii"),
        }


def _make_run_tree(tmp_path: Path) -> tuple[Path, Path]:
    unit_root = tmp_path / ("frontier-run@run-" + "a" * 24 + ".service")
    leaf = unit_root / "init"
    leaf.mkdir(parents=True)
    (unit_root / "memory.max").write_text("2147483648\n", encoding="ascii")
    (unit_root / "pids.max").write_text("64\n", encoding="ascii")
    (unit_root / "cpu.max").write_text("200000 100000\n", encoding="ascii")
    (leaf / "cgroup.procs").write_text("123\n", encoding="ascii")
    return unit_root, leaf


def test_os_evidence_keeps_membership_on_init_leaf_and_reads_limits_from_unit_root(tmp_path):
    unit_root, leaf = _make_run_tree(tmp_path)
    collector = ForSellLinuxOSEvidenceCollector(_CaptureCollector())

    evidence = collector.collect(123, leaf, object(), "run-" + "b" * 24)

    assert evidence["leaf_path"] == str(leaf)
    assert evidence["memory_max"] == "2147483648\n"
    assert evidence["pids_max"] == "64\n"
    assert evidence["cpu_max"] == "200000 100000\n"
    assert not (leaf / "memory.max").exists()
    assert (unit_root / "memory.max").is_file()


def test_os_evidence_fails_closed_when_unit_root_control_file_is_missing(tmp_path):
    unit_root, leaf = _make_run_tree(tmp_path)
    (unit_root / "memory.max").unlink()
    collector = ForSellLinuxOSEvidenceCollector(_CaptureCollector())

    with pytest.raises(RuntimeError, match="Unit-root resource-control file is unavailable: memory.max"):
        collector.collect(123, leaf, object(), "run-" + "c" * 24)


def test_os_evidence_rejects_non_tcb_cgroup_layout(tmp_path):
    leaf = tmp_path / "ordinary-cgroup"
    leaf.mkdir()
    (tmp_path / "memory.max").write_text("max\n", encoding="ascii")
    (tmp_path / "pids.max").write_text("max\n", encoding="ascii")
    (tmp_path / "cpu.max").write_text("max 100000\n", encoding="ascii")
    collector = ForSellLinuxOSEvidenceCollector(_CaptureCollector())

    with pytest.raises(RuntimeError, match="frontier-run Unit root with an init leaf"):
        collector.collect(123, leaf, object(), "run-" + "d" * 24)


def test_resource_usage_reads_unit_root_not_init_leaf(tmp_path):
    unit_root, leaf = _make_run_tree(tmp_path)
    (unit_root / "memory.peak").write_text("123456\\n", encoding="ascii")
    (unit_root / "cpu.stat").write_text("usage_usec 7654321\\n", encoding="ascii")

    class _CaptureManager:
        def __init__(self):
            self.paths = []

        @staticmethod
        def resource_usage(path):
            return {
                "memory_bytes": int((path / "memory.peak").read_text().strip()),
                "cpu_time_ms": int(
                    (path / "cpu.stat").read_text().split()[1]
                ) // 1000,
            }

        def remove(self, path):
            self.paths.append(path)

    from engine.forsell_worker_evidence import ForSellCgroupV2Manager

    delegate = _CaptureManager()
    manager = ForSellCgroupV2Manager(delegate)
    assert manager.resource_usage(leaf) == {
        "memory_bytes": 123456,
        "cpu_time_ms": 7654,
    }
    assert not (leaf / "memory.peak").exists()
    assert (unit_root / "memory.peak").is_file()
