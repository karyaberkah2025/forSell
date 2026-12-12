"""ExecStartPost of a delegated unit runs in the unit's .control subgroup (systemd >= 254)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from sandbox.cgroup_delegate_setup import resolve_unit_cgroup

ROOT = Path(__file__).resolve().parents[1]
UNIT = "frontier-run@run-" + "a" * 24 + ".service"
OTHER = "frontier-run@run-" + "b" * 24 + ".service"
BASE = "/system.slice/" + UNIT


@pytest.mark.parametrize("suffix", ["", "/init", "/.control"])
def test_exact_unit_cgroup_and_its_two_known_children_are_accepted(suffix):
    assert resolve_unit_cgroup(UNIT, "0::" + BASE + suffix + "\n") == BASE


@pytest.mark.parametrize(
    "membership",
    [
        BASE + "/.control/x",
        BASE + "/init/x",
        BASE + "/.control/",
        BASE + "/other",
        "/system.slice/" + OTHER + "/.control",
        "/system.slice",
        "/",
        "/user.slice/" + UNIT + "/.control",
    ],
)
def test_everything_else_is_refused(membership):
    with pytest.raises(ValueError, match="exact delegated run cgroup"):
        resolve_unit_cgroup(UNIT, "0::" + membership + "\n")


def test_refusal_reports_the_observed_membership():
    with pytest.raises(ValueError) as excinfo:
        resolve_unit_cgroup(UNIT, "0::/system.slice/surprise\n")
    assert "/system.slice/surprise" in str(excinfo.value)


def test_active_helper_is_pinned_as_derived_and_donor_bytes_are_kept():
    pins = json.loads((ROOT / "integrations" / "source-pins.json").read_text(encoding="utf-8"))
    helper = "sandbox/cgroup_delegate_setup.py"
    assert helper not in pins["sources"]["aSelf"]["files"]
    derived = pins["derived"][helper]
    vendor = ROOT / derived["original"]
    data = vendor.read_bytes()
    blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
    assert blob == derived["based_on_blob"]
    assert pins["sources"]["aSelf"]["files"][derived["original"]] == blob
    assert b".control" not in data
    assert b".control" in (ROOT / helper).read_bytes()
