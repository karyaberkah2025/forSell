#!/usr/bin/env python3
"""Fail closed when a required CI JUnit suite contains skipped or invalid tests."""
from __future__ import annotations

import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def verify(path: Path) -> tuple[bool, str]:
    try:
        root = ET.parse(path).getroot()
    except Exception as exc:
        return False, f"invalid JUnit XML: {type(exc).__name__}: {exc}"
    if root.tag == "testsuite":
        suites = [root]
    elif root.tag == "testsuites":
        suites = [node for node in list(root) if node.tag == "testsuite"]
        if not suites:
            return False, "JUnit XML contains no testsuite elements"
    else:
        return False, f"unsupported JUnit root element: {root.tag!r}"

    total = passed = skipped = failures = errors = 0
    problems: list[str] = []
    for suite_index, suite in enumerate(suites):
        cases = [node for node in list(suite) if node.tag == "testcase"]
        try:
            declared = int(suite.attrib["tests"])
        except (KeyError, ValueError):
            problems.append(f"suite[{suite_index}] has no valid tests count")
            declared = -1
        if declared != len(cases):
            problems.append(
                f"suite[{suite_index}] declared tests={declared}, observed={len(cases)}"
            )
        total += len(cases)
        for case in cases:
            name = case.attrib.get("name", "<unnamed>")
            outcomes = [
                node.tag for node in list(case)
                if node.tag in {"failure", "error", "skipped"}
            ]
            if len(outcomes) > 1:
                problems.append(f"{name}: contradictory JUnit outcomes {outcomes}")
                continue
            if not outcomes:
                passed += 1
            elif outcomes[0] == "skipped":
                skipped += 1
                problems.append(f"{name}: skipped tests are not accepted")
            elif outcomes[0] == "failure":
                failures += 1
                problems.append(f"{name}: test failure")
            else:
                errors += 1
                problems.append(f"{name}: test error")
        for attr, tag in (
            ("failures", "failure"),
            ("errors", "error"),
            ("skipped", "skipped"),
        ):
            observed = sum(
                1 for case in cases for child in list(case) if child.tag == tag
            )
            try:
                declared_count = int(suite.attrib[attr])
            except (KeyError, ValueError):
                problems.append(f"suite[{suite_index}] has no valid {attr} count")
            else:
                if declared_count != observed:
                    problems.append(
                        f"suite[{suite_index}] declared {attr}={declared_count}, observed={observed}"
                    )
    if total == 0:
        problems.append("JUnit suite is empty")
    summary = (
        f"tests={total} passed={passed} skipped={skipped} "
        f"failures={failures} errors={errors}"
    )
    return not problems, summary + (("; " + "; ".join(problems)) if problems else "")


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: verify_junit_no_skips.py PATH", file=sys.stderr)
        return 2
    ok, detail = verify(Path(sys.argv[1]))
    print(("JUNIT_NO_SKIPS=PASS " if ok else "JUNIT_NO_SKIPS=FAIL ") + detail)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
