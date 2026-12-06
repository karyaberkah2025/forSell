#!/usr/bin/env python3
"""Require every declared strict lifecycle test to execute exactly once and pass.

CI-JUNIT-001 (provisional finding ID): reject duplicate required testcases and
non-JUnit/misplaced testcase elements so metadata cannot be mistaken for a run.
This verifier targets pytest's unnamespaced JUnit XML output used by the
lifecycle workflow. Namespaced XML is intentionally rejected until a specific
namespace URI is part of the tested workflow contract.
"""
from __future__ import annotations

import sys
import xml.etree.ElementTree as ET
from pathlib import Path

# Exact contract for the strict lifecycle pytest invocation. Each case must be
# present exactly once, under its expected module, and pass (no skips).
REQUIRED_CLASSNAMES = {
    "test_cgroup_primitive_termination": {
        "test_lifecycle_primitive",
        "tests.test_lifecycle_primitive",
    },
    "test_full_sandbox_lifecycle_via_bubblewrap": {
        "test_lifecycle_full",
        "tests.test_lifecycle_full",
    },
    "test_cpu_quota_causes_observable_kernel_throttling": {
        "tests.test_lifecycle_resource_enforcement",
    },
    "test_pids_max_denies_excess_process_creation": {
        "tests.test_lifecycle_resource_enforcement",
    },
    "test_memory_max_triggers_cgroup_oom_kill_not_only_rlimit": {
        "tests.test_lifecycle_resource_enforcement",
    },
    "test_cgroup_exec_preserves_exit_and_signal_semantics[raise SystemExit(37)-37]": {
        "tests.test_lifecycle_exit_signal",
    },
    "test_cgroup_exec_preserves_exit_and_signal_semantics[import os, signal; os.kill(os.getpid(), signal.SIGTERM)--15]": {
        "tests.test_lifecycle_exit_signal",
    },
    "test_cgroup_exec_preserves_exit_and_signal_semantics[import os, signal; os.kill(os.getpid(), signal.SIGKILL)--9]": {
        "tests.test_lifecycle_exit_signal",
    },
    "test_execve_fd_survives_path_replacement_and_runs_original_inode": {
        "tests.test_lifecycle_fd_pinning",
    },
    "test_fd_digest_mismatch_fails_closed_before_exec": {
        "tests.test_lifecycle_fd_pinning",
    },
    "test_helper_rejects_implicit_path_execution_mode": {
        "tests.test_lifecycle_fd_pinning",
    },
}
REQUIRED = set(REQUIRED_CLASSNAMES)
SUITE_CHILDREN = {"testcase", "properties", "system-out", "system-err"}
CASE_CHILDREN = {"failure", "error", "skipped", "system-out", "system-err"}
COUNT_ATTRIBUTES = ("tests", "failures", "errors", "skipped")


class JUnitFormatError(ValueError):
    """Raised when the report is not structurally consistent pytest JUnit XML."""


def _parse_nonnegative_count(suite: ET.Element, attribute: str) -> int:
    raw = suite.attrib.get(attribute)
    if raw is None:
        raise JUnitFormatError(f"testsuite missing required {attribute!r} count")
    try:
        value = int(raw, 10)
    except ValueError as exc:
        raise JUnitFormatError(
            f"testsuite has invalid {attribute!r} count {raw!r}"
        ) from exc
    if value < 0:
        raise JUnitFormatError(f"testsuite has negative {attribute!r} count")
    return value


def _suite_elements(root: ET.Element) -> list[ET.Element]:
    if root.tag == "testsuite":
        return [root]
    if root.tag != "testsuites":
        raise JUnitFormatError(
            f"unexpected XML root {root.tag!r}; expected 'testsuites' or 'testsuite'"
        )

    suites = list(root)
    if not suites or any(suite.tag != "testsuite" for suite in suites):
        raise JUnitFormatError("'testsuites' must contain one or more direct 'testsuite' children")
    return suites


def _validate_suite(suite: ET.Element) -> list[ET.Element]:
    children = list(suite)
    if any(child.tag not in SUITE_CHILDREN for child in children):
        unexpected = sorted({child.tag for child in children if child.tag not in SUITE_CHILDREN})
        raise JUnitFormatError(f"testsuite contains unexpected child elements: {unexpected}")

    for child in children:
        if child.tag == "properties":
            if any(prop.tag != "property" or list(prop) for prop in list(child)):
                raise JUnitFormatError("testsuite properties must contain leaf 'property' elements")
        elif child.tag in {"system-out", "system-err"} and list(child):
            raise JUnitFormatError(f"testsuite {child.tag!r} must contain text only")

    cases = [child for child in children if child.tag == "testcase"]
    # A testcase embedded in properties/system-out is not a JUnit testcase.
    descendant_cases = list(suite.iter("testcase"))
    if len(descendant_cases) != len(cases):
        raise JUnitFormatError("testcase elements must be direct children of testsuite")

    actual_counts = {attribute: 0 for attribute in COUNT_ATTRIBUTES}
    actual_counts["tests"] = len(cases)

    for case in cases:
        name = case.attrib.get("name", "")
        classname = case.attrib.get("classname", "")
        if not name or not classname:
            raise JUnitFormatError("testcase must have non-empty 'name' and 'classname' attributes")
        if any(child.tag not in CASE_CHILDREN for child in list(case)):
            unexpected = sorted({child.tag for child in list(case) if child.tag not in CASE_CHILDREN})
            raise JUnitFormatError(f"testcase contains unexpected child elements: {unexpected}")

        for child in list(case):
            if list(child):
                raise JUnitFormatError(
                    f"testcase {name!r} child element {child.tag!r} must contain text only"
                )

        outcome_nodes = [child for child in list(case) if child.tag in {"failure", "error", "skipped"}]
        if len(outcome_nodes) > 1:
            raise JUnitFormatError(
                f"testcase {name!r} has contradictory or repeated outcome elements"
            )
        if outcome_nodes:
            counter_for_outcome = {
                "failure": "failures",
                "error": "errors",
                "skipped": "skipped",
            }[outcome_nodes[0].tag]
            actual_counts[counter_for_outcome] += 1

    for attribute, actual in actual_counts.items():
        declared = _parse_nonnegative_count(suite, attribute)
        if declared != actual:
            raise JUnitFormatError(
                f"testsuite {attribute!r} count mismatch: declared={declared}, actual={actual}"
            )
    return cases


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: verify_lifecycle_junit.py PATH", file=sys.stderr)
        return 2

    path = Path(sys.argv[1])
    try:
        root = ET.parse(path).getroot()
        suites = _suite_elements(root)
        cases: list[ET.Element] = []
        for suite in suites:
            cases.extend(_validate_suite(suite))

        # A testcase outside the accepted suite structure must not be counted.
        if len(list(root.iter("testcase"))) != len(cases):
            raise JUnitFormatError("all testcase elements must belong directly to a testsuite")

        # Some JUnit producers place aggregate counters on the <testsuites> root.
        # If present, these must agree with the per-suite counters we just checked.
        if root.tag == "testsuites":
            totals = {
                "tests": sum(len(suite.findall("testcase")) for suite in suites),
                "failures": sum(
                    1 for suite in suites for case in suite.findall("testcase")
                    if case.find("failure") is not None
                ),
                "errors": sum(
                    1 for suite in suites for case in suite.findall("testcase")
                    if case.find("error") is not None
                ),
                "skipped": sum(
                    1 for suite in suites for case in suite.findall("testcase")
                    if case.find("skipped") is not None
                ),
            }
            for attribute, actual in totals.items():
                if attribute in root.attrib:
                    declared = _parse_nonnegative_count(root, attribute)
                    if declared != actual:
                        raise JUnitFormatError(
                            f"testsuites {attribute!r} count mismatch: declared={declared}, actual={actual}"
                        )
    except Exception as exc:
        print(f"JUNIT_INVALID: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    found: dict[str, list[tuple[str, str]]] = {}
    for case in cases:
        name = case.attrib["name"]
        if name not in REQUIRED:
            continue

        classname = case.attrib["classname"]
        if classname not in REQUIRED_CLASSNAMES[name]:
            status = f"INVALID_CLASSNAME:{classname}"
        elif case.find("failure") is not None or case.find("error") is not None:
            status = "FAIL"
        elif case.find("skipped") is not None:
            status = "SKIPPED"
        else:
            status = "PASS"
        found.setdefault(name, []).append((status, classname))

    missing = sorted(REQUIRED - found.keys())
    invalid = {
        name: outcomes
        for name, outcomes in found.items()
        if len(outcomes) != 1 or outcomes[0][0] != "PASS"
    }
    unexpected = sorted({case.attrib["name"] for case in cases} - REQUIRED)
    if missing or invalid or unexpected:
        print(
            "LIFECYCLE_ACCEPTANCE=FAIL "
            f"missing={missing} outcomes={invalid} unexpected={unexpected}",
            file=sys.stderr,
        )
        return 1

    print("LIFECYCLE_ACCEPTANCE=PASS")
    for name in sorted(REQUIRED):
        print(f"{name}=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
