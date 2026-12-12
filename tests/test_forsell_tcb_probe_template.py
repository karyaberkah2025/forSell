"""The disposable-host probe must render a run template that systemd can start."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = (ROOT / "systemd" / "frontier-run@.service").read_text(encoding="utf-8")


def _probe():
    name = "forsell_tcb_math_runtime_probe_under_test"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, ROOT / "ci" / "forsell_tcb_math_runtime_probe.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def test_rendered_template_no_longer_depends_on_opt_frontier():
    rendered = _probe().render_run_template(TEMPLATE, Path("/usr/libexec/frontier-tcb-runtime-x/helper.py"))
    assert "/opt/frontier" not in rendered
    assert "WorkingDirectory=/\n" in rendered


def test_rendered_template_points_at_the_disposable_helper():
    helper = Path("/usr/libexec/frontier-tcb-runtime-x/helper.py")
    rendered = _probe().render_run_template(TEMPLATE, helper)
    assert f"ExecStartPost=+/usr/bin/python3 {helper} %n" in rendered
    assert "/usr/libexec/frontier/cgroup_delegate_setup.py" not in rendered


def test_rendering_changes_exactly_two_lines_of_the_pinned_template():
    rendered = _probe().render_run_template(TEMPLATE, Path("/h/helper.py"))
    before, after = TEMPLATE.splitlines(), rendered.splitlines()
    assert len(before) == len(after)
    assert sum(1 for a, b in zip(before, after) if a != b) == 2


def test_rendering_fails_closed_if_the_pinned_template_changes():
    probe = _probe()
    with pytest.raises(RuntimeError, match="working directory contract"):
        probe.render_run_template(TEMPLATE.replace("WorkingDirectory=/opt/frontier", "WorkingDirectory=/srv/x"), Path("/h"))
    with pytest.raises(RuntimeError, match="helper path"):
        probe.render_run_template(TEMPLATE.replace("/usr/libexec/frontier/cgroup_delegate_setup.py", "/x"), Path("/h"))
