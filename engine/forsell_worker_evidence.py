"""forSell adapter for aSelf's Unit-root cgroup resource-control evidence.

aSelf deliberately places memory.max, pids.max and cpu.max on the systemd
Unit cgroup root. Its "init" child cgroup is the clone3 placement and process
membership target. The pinned aSelf collector currently reads both categories
from the leaf; this adapter routes only the three control-file lookups to the
Unit root while preserving the leaf path for /proc membership verification.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import stat
from typing import Any

_RESOURCE_CONTROL_FILES = frozenset({"memory.max", "pids.max", "cpu.max"})
_RUN_UNIT_RE = re.compile(r"frontier-run@run-[0-9a-f]{24}\.service", re.ASCII)


class _CgroupLeafEvidencePath:
    """Path-like leaf whose three resource files resolve at the Unit root."""

    __slots__ = ("leaf", "unit_root")

    def __init__(self, leaf: Path):
        self.leaf = leaf
        self.unit_root = leaf.parent

    def __fspath__(self) -> str:
        return os.fspath(self.leaf)

    def __str__(self) -> str:
        return str(self.leaf)

    def __truediv__(self, child: str) -> Path:
        if type(child) is str and child in _RESOURCE_CONTROL_FILES:
            return self.unit_root / child
        return self.leaf / child


class ForSellLinuxOSEvidenceCollector:
    """Adapt cgroup resource-control reads without changing worker membership evidence."""

    def __init__(self, delegate: Any):
        if not callable(getattr(delegate, "collect", None)):
            raise TypeError("evidence collector delegate must implement collect()")
        self.delegate = delegate

    @staticmethod
    def _validate_cgroup_layout(cgroup_leaf: Path) -> None:
        leaf = Path(cgroup_leaf)
        unit_root = leaf.parent
        try:
            leaf_stat = leaf.lstat()
            root_stat = unit_root.lstat()
        except OSError as exc:
            raise RuntimeError("aSelf Unit-root/init cgroup layout is unavailable") from exc
        if (
            not stat.S_ISDIR(leaf_stat.st_mode)
            or stat.S_ISLNK(leaf_stat.st_mode)
            or not stat.S_ISDIR(root_stat.st_mode)
            or stat.S_ISLNK(root_stat.st_mode)
            or leaf.name != "init"
            or _RUN_UNIT_RE.fullmatch(unit_root.name) is None
        ):
            raise RuntimeError("aSelf cgroup must be a real frontier-run Unit root with an init leaf")
        for name in sorted(_RESOURCE_CONTROL_FILES):
            control = unit_root / name
            try:
                control_stat = control.lstat()
            except OSError as exc:
                raise RuntimeError(
                    "aSelf Unit-root resource-control file is unavailable: " + name
                ) from exc
            if not stat.S_ISREG(control_stat.st_mode) or stat.S_ISLNK(control_stat.st_mode):
                raise RuntimeError(
                    "aSelf Unit-root resource-control path is not a regular cgroup file: " + name
                )

    def collect(self, pid: int, cgroup_leaf: Path, limits: Any, run_id: str):
        leaf = Path(cgroup_leaf)
        self._validate_cgroup_layout(leaf)
        return self.delegate.collect(
            pid,
            _CgroupLeafEvidencePath(leaf),
            limits,
            run_id,
        )


class ForSellCgroupV2Manager:
    """Read resource counters from the aSelf Unit root, not its init leaf."""

    def __init__(self, delegate: Any):
        if not callable(getattr(delegate, "resource_usage", None)):
            raise TypeError("cgroup manager delegate must implement resource_usage()")
        self.delegate = delegate

    def __getattr__(self, name: str):
        return getattr(self.delegate, name)

    def resource_usage(self, cgroup_leaf: Path) -> dict[str, int]:
        leaf = Path(cgroup_leaf)
        ForSellLinuxOSEvidenceCollector._validate_cgroup_layout(leaf)
        return self.delegate.resource_usage(leaf.parent)
