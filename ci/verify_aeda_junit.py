#!/usr/bin/env python3
"""Exact JUnit gate for the AEDA adversarial contract suite."""
from __future__ import annotations

import sys
import xml.etree.ElementTree as ET
from pathlib import Path

REQUIRED = {
    "test_nt01_apparmor_mismatch_blocks_and_exact_profile_passes",
    "test_nt02_orphaned_identity_lease_blocks_uid_reuse",
    "test_nt03_cgroup_bind_and_visible_mount_are_blocked",
    "test_nt04_pre_attach_descendant_escape_blocks_even_when_leaf_empty",
    "test_nt04_reparented_worker_is_detected_without_ppid_link",
    "test_nt04_incomplete_global_scan_is_not_pass",
    "test_nt04_uid_isolation_must_be_independently_verified",
    "test_i08_forged_receipt_cannot_release_dirty_uid",
    "test_i08_receipt_is_bound_to_current_dirty_lease",
    "test_i10_two_phase_judge_preserves_pre_cleanup_compromise",
    "test_i10_positive_two_phase_receipt_requires_clean_post_state",
    "test_i10_missing_external_invariant_evidence_is_incomplete",
    "test_i10_rejects_evidence_tampering_and_deactivating_state",
    "test_aeda_stack_rule_adds_worker_restrictions_under_setup_domain",
    "test_aeda_worker_negative_controls_include_nested_userns_network_and_path",
    "test_aeda_worker_requires_exact_stacked_enforce_profile[frontier-ci-bwrap//&frontier-ci-bwrap-worker (enforce)-True]",
    "test_aeda_worker_requires_exact_stacked_enforce_profile[frontier-ci-bwrap//&frontier-ci-bwrap-worker (complain)-False]",
    "test_aeda_worker_requires_exact_stacked_enforce_profile[frontier-ci-bwrap//&frontier-ci-bwrap-worker (kill)-False]",
    "test_aeda_worker_requires_exact_stacked_enforce_profile[frontier-ci-bwrap-worker (enforce)-False]",
    "test_aeda_worker_requires_exact_stacked_enforce_profile[frontier-ci-bwrap (enforce)-False]",
    "test_aeda_worker_requires_exact_stacked_enforce_profile[unconfined-False]",
    "test_aeda_worker_requires_exact_stacked_enforce_profile[frontier-ci-bwrap//&frontier-ci-bwrap-worker-False]",
    "test_aeda_worker_requires_exact_stacked_enforce_profile[frontier-ci-bwrap//&frontier-ci-bwrap-worker (enforce)\\n-True]",
    "test_aeda_worker_requires_exact_stacked_enforce_profile[None-False]",
    "test_aeda_inner_probe_source_is_real_multiline_python",
}
ALLOWED_CLASSNAMES = {"test_aeda_security_contracts", "tests.test_aeda_security_contracts"}


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: verify_aeda_junit.py PATH", file=sys.stderr)
        return 2
    try:
        root = ET.parse(Path(sys.argv[1])).getroot()
        if root.tag != "testsuites" or any(child.tag != "testsuite" for child in list(root)):
            raise ValueError("expected unnamespaced testsuites with direct testsuite children")
        suites = list(root)
        cases = [case for suite in suites for case in list(suite) if case.tag == "testcase"]
        for suite in suites:
            if any(child.tag not in {"testcase", "properties", "system-out", "system-err"} for child in list(suite)):
                raise ValueError("unexpected testsuite child")
        found: dict[str, list[tuple[str, str]]] = {}
        for case in cases:
            name = case.attrib.get("name", "")
            classname = case.attrib.get("classname", "")
            if not name or not classname:
                raise ValueError("testcase missing name/classname")
            outcome = [node.tag for node in list(case) if node.tag in {"failure", "error", "skipped"}]
            if any(node.tag not in {"failure", "error", "skipped", "system-out", "system-err"} for node in list(case)):
                raise ValueError(f"unexpected testcase child for {name}")
            if len(outcome) > 1:
                raise ValueError(f"contradictory outcomes for {name}")
            status = "PASS" if not outcome else outcome[0].upper()
            found.setdefault(name, []).append((status, classname))
        missing = sorted(REQUIRED - found.keys())
        unexpected = sorted(found.keys() - REQUIRED)
        invalid = {
            name: values
            for name, values in found.items()
            if len(values) != 1 or values[0][0] != "PASS" or values[0][1] not in ALLOWED_CLASSNAMES
        }
        for suite in suites:
            suite_cases = [case for case in list(suite) if case.tag == "testcase"]
            declared_tests = suite.attrib.get("tests")
            if declared_tests is None or int(declared_tests) != len(suite_cases):
                raise ValueError("testsuite test count missing or inconsistent")
            for attribute, tag in (("failures", "failure"), ("errors", "error"), ("skipped", "skipped")):
                declared = suite.attrib.get(attribute)
                if declared is None:
                    raise ValueError(f"testsuite missing {attribute} count")
                actual = sum(1 for case in suite_cases for node in list(case) if node.tag == tag)
                if int(declared) != actual:
                    raise ValueError(f"testsuite {attribute} count inconsistent")
        if missing or unexpected or invalid:
            print(
                f"AEDA_JUNIT_ACCEPTANCE=FAIL missing={missing} unexpected={unexpected} invalid={invalid}",
                file=sys.stderr,
            )
            return 1
    except Exception as exc:
        print(f"AEDA_JUNIT_INVALID: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    print("AEDA_JUNIT_ACCEPTANCE=PASS")
    for name in sorted(REQUIRED):
        print(f"{name}=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
