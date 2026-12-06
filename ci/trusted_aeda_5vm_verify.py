#!/usr/bin/env python3
"""Trusted, fail-closed verifier for the FRONTIER five-runner AEDA evidence set.

This verifier intentionally consumes raw evidence from five separately named
GitHub Actions artifacts. It never imports or executes candidate repository code.
A PASS requires five distinct runner boots, a different pinned verifier SHA,
clean JUnit reports, direct cgroup-empty evidence, and PASS_FULL Gate C.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

SHA40 = re.compile(r"^[0-9a-f]{40}$")
SHA64 = re.compile(r"^[0-9a-f]{64}$")
UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
REQUIRED_SYSCTLS = (
    "kernel.unprivileged_bpf_disabled",
    "kernel.yama.ptrace_scope",
    "kernel.dmesg_restrict",
    "kernel.kptr_restrict",
    "kernel.apparmor_restrict_unprivileged_userns",
)
REQUIRED_JUNIT = (
    "github_actions_aeda_acceptance_unit.junit.xml",
    "github_actions_aeda_negative_controls.junit.xml",
    "github_actions_aeda_supervisor_unit_tests.junit.xml",
    "github_actions_junit_verifier.junit.xml",
    "github_actions_lifecycle.junit.xml",
)


def read_json(path: Path) -> dict[str, Any]:
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
        raise ValueError(f"not a regular non-symlink file: {path}")
    raw = path.read_bytes()
    if len(raw) > 32 * 1024 * 1024:
        raise ValueError(f"evidence file too large: {path}")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError(f"JSON root is not an object: {path}")
    return value


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def junit_totals(root: Path) -> tuple[dict[str, int], list[str]]:
    totals = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
    errors: list[str] = []
    for name in REQUIRED_JUNIT:
        matches = [p for p in root.rglob(name) if p.is_file() and not p.is_symlink()]
        if len(matches) != 1:
            errors.append(f"JUNIT_FILE_COUNT:{name}:{len(matches)}")
            continue
        try:
            tree = ET.parse(matches[0])
            suite = tree.getroot()
            suites = [suite] if suite.tag == "testsuite" else list(suite.iter("testsuite"))
            if not suites:
                errors.append(f"JUNIT_NO_SUITES:{name}")
                continue
            for item in suites:
                for key in totals:
                    totals[key] += int(item.attrib.get(key, "0"))
        except (ET.ParseError, OSError, ValueError) as exc:
            errors.append(f"JUNIT_INVALID:{name}:{type(exc).__name__}")
    if totals["tests"] == 0:
        errors.append("JUNIT_ZERO_TESTS")
    if totals["failures"] or totals["errors"] or totals["skipped"]:
        errors.append("JUNIT_NOT_CLEAN")
    return totals, errors


def find_one(root: Path, name: str) -> Path:
    matches = [p for p in root.rglob(name) if p.is_file() and not p.is_symlink()]
    if len(matches) != 1:
        raise ValueError(f"expected exactly one {name}, found {len(matches)} under {root}")
    return matches[0]



def verify_wal_journals(root: Path) -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    matches = [p for p in root.rglob("aeda_release_journal") if p.is_dir() and not p.is_symlink()]
    if len(matches) != 1:
        return {"journal_count": 0, "manifest_sha256": None}, [f"WAL_DIRECTORY_COUNT:{len(matches)}"]
    directory = matches[0]
    manifest = directory / "SHA256SUMS"
    try:
        st = manifest.lstat()
        if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
            raise ValueError("manifest is not a regular file")
        manifest_bytes = manifest.read_bytes()
    except (OSError, ValueError) as exc:
        return {"journal_count": 0, "manifest_sha256": None}, [f"WAL_MANIFEST_INVALID:{type(exc).__name__}"]

    entries: dict[str, str] = {}
    for line_no, line in enumerate(manifest_bytes.decode("utf-8", errors="strict").splitlines(), 1):
        if not line.strip():
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            errors.append(f"WAL_MANIFEST_LINE_INVALID:{line_no}")
            continue
        digest, filename = parts
        filename = filename.lstrip("*").strip()
        if not SHA64.fullmatch(digest) or Path(filename).name != filename or filename in {"", ".", ".."}:
            errors.append(f"WAL_MANIFEST_ENTRY_UNSAFE:{line_no}")
            continue
        if filename in entries:
            errors.append(f"WAL_MANIFEST_DUPLICATE:{filename}")
            continue
        entries[filename] = digest

    actual = {p.name for p in directory.glob("*.service.json") if p.is_file() and not p.is_symlink()}
    if actual != set(entries):
        errors.append(f"WAL_MANIFEST_FILE_SET_MISMATCH:listed={len(entries)} actual={len(actual)}")

    categories = {
        "positive": [name for name in entries if name.startswith("frontier-aeda-positive-")],
        "control_before": [name for name in entries if name.startswith("frontier-aeda-worker-missing-control-before-")],
        "control_after": [name for name in entries if name.startswith("frontier-aeda-worker-missing-control-after-")],
    }
    expected_counts = {"positive": 5, "control_before": 5, "control_after": 5}
    for category, expected in expected_counts.items():
        if len(categories[category]) != expected:
            errors.append(f"WAL_CATEGORY_COUNT:{category}:{len(categories[category])}!={expected}")

    units: set[str] = set()
    for filename, expected_digest in entries.items():
        path = directory / filename
        try:
            if sha256(path) != expected_digest:
                errors.append(f"WAL_DIGEST_MISMATCH:{filename}")
                continue
            journal = read_json(path)
            if journal.get("schema") != "FRONTIER-AEDA-RELEASE-WAL-1":
                errors.append(f"WAL_SCHEMA_INVALID:{filename}")
            if journal.get("release_attempted") is not True:
                errors.append(f"WAL_RELEASE_ATTEMPT_NOT_DURABLE:{filename}")
            unit = journal.get("unit")
            cgroup = journal.get("unit_cgroup")
            identity = journal.get("cgroup_identity")
            if not isinstance(unit, str) or not unit.endswith(".service"):
                errors.append(f"WAL_UNIT_INVALID:{filename}")
            elif unit in units:
                errors.append(f"WAL_UNIT_DUPLICATE:{unit}")
            else:
                units.add(unit)
            if not isinstance(cgroup, str) or not cgroup.startswith("/system.slice/") or not cgroup.endswith(".service"):
                errors.append(f"WAL_CGROUP_PATH_INVALID:{filename}")
            if not isinstance(identity, dict) or type(identity.get("st_dev")) is not int or type(identity.get("st_ino")) is not int or identity.get("st_ino", 0) <= 0:
                errors.append(f"WAL_CGROUP_IDENTITY_INVALID:{filename}")
        except Exception as exc:
            errors.append(f"WAL_JOURNAL_INVALID:{filename}:{type(exc).__name__}")

    return {
        "journal_count": len(entries),
        "positive_count": len(categories["positive"]),
        "control_before_count": len(categories["control_before"]),
        "control_after_count": len(categories["control_after"]),
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "unique_units": len(units),
    }, errors

def verify_vm(root: Path, vm: int, expected_subject: str, expected_verifier: str) -> dict[str, Any]:
    errors: list[str] = []
    gate_path = find_one(root, "github_actions_aeda_gate_split.json")
    env_path = find_one(root, "github_actions_env_fingerprint.json")
    variants_path = find_one(root, "github_actions_aeda_gate_c_variants.json")
    gate = read_json(gate_path)
    env = read_json(env_path)
    variants = read_json(variants_path)
    tests, junit_errors = junit_totals(root)
    errors.extend(junit_errors)
    wal_summary, wal_errors = verify_wal_journals(root)
    errors.extend(wal_errors)

    if env.get("trial") != str(vm):
        errors.append(f"VM_INDEX_MISMATCH:{vm}:{env.get('trial')}")
    for key in ("boot_id", "runner_name", "arch", "kernel",
                "image_version", "apparmor_parser", "bwrap", "systemd",
                "subject_sha", "verifier_sha"):
        if not env.get(key):
            errors.append(f"ENV_MISSING:{key}:vm{vm}")
    if env.get("boot_id") and not UUID.fullmatch(str(env["boot_id"])):
        errors.append(f"ENV_BAD_UUID:boot_id:vm{vm}")
    if env.get("product_uuid") and not UUID.fullmatch(str(env["product_uuid"])):
        errors.append(f"ENV_BAD_UUID:product_uuid:vm{vm}")
    if env.get("subject_sha") != expected_subject or not SHA40.fullmatch(str(env.get("subject_sha", ""))):
        errors.append(f"SUBJECT_SHA_MISMATCH:vm{vm}")
    if env.get("verifier_sha") != expected_verifier or not SHA40.fullmatch(str(env.get("verifier_sha", ""))):
        errors.append(f"VERIFIER_SHA_MISMATCH:vm{vm}")
    if env.get("subject_sha") == env.get("verifier_sha"):
        errors.append(f"TRUST_DOMAIN_COLLAPSED:vm{vm}")

    sysctl = env.get("sysctl") if isinstance(env.get("sysctl"), dict) else {}
    for key in REQUIRED_SYSCTLS:
        if not isinstance(sysctl.get(key), str) or not sysctl[key]:
            errors.append(f"SYSCTL_MISSING:{key}:vm{vm}")

    if gate.get("run_id") != os.environ.get("GITHUB_RUN_ID"):
        errors.append(f"RUN_ID_MISMATCH:vm{vm}")
    if gate.get("commit") != expected_subject:
        errors.append(f"GATE_COMMIT_MISMATCH:vm{vm}")
    if gate.get("environment_guard") != "PASS" or gate.get("policy_guard") != "PASS":
        errors.append(f"ENVIRONMENT_OR_POLICY_GUARD_NOT_PASS:vm{vm}")
    if gate.get("environment_profile_status") != "QUALIFIED":
        errors.append(f"ENVIRONMENT_NOT_QUALIFIED:vm{vm}")
    if gate.get("gate_A_stack_transition") != "PASS":
        errors.append(f"GATE_A_NOT_PASS:vm{vm}")
    if gate.get("gate_B_host_cgroup_containment") != "PASS":
        errors.append(f"GATE_B_NOT_PASS:vm{vm}")
    if gate.get("gate_C_worker_missing_fail_closed") != "PASS":
        errors.append(f"GATE_C_WORKER_MISSING_NOT_PASS:vm{vm}")
    if gate.get("gate_C_classification") != "PASS_FULL":
        errors.append(f"GATE_C_NOT_FULL:{gate.get('gate_C_classification')}:vm{vm}")
    if gate.get("supervisor_mutation_control") != "PASS":
        errors.append(f"MUTATION_CONTROL_NOT_PASS:vm{vm}")
    if gate.get("trial_count_requested") != 5 or gate.get("trial_count_completed") != 5:
        errors.append(f"INTERNAL_TRIAL_COUNT_NOT_5:vm{vm}")
    if gate.get("policy_hash_match") is not True or gate.get("policy_contains_audit") is not False:
        errors.append(f"POLICY_HASH_OR_AUDIT_GUARD_FAILED:vm{vm}")

    rt = read_json(find_one(root, "github_actions_rt85_rt86_systemd_probe.json"))
    for key in ("rt82", "rt85", "rt85_negative_control", "rt86_kill_policy", "rt86_counter_capture"):
        if not isinstance(rt.get(key), dict) or rt[key].get("status") != "PASS":
            errors.append(f"SYSTEMD_CONTAINMENT_PROBE_NOT_PASS:{key}:vm{vm}")
    if rt.get("status") != "PASS":
        errors.append(f"SYSTEMD_CONTAINMENT_REPORT_NOT_PASS:vm{vm}")

    outer = read_json(find_one(root, "github_actions_outer_systemd_unit_active.json"))
    if outer.get("status") != "PASS":
        errors.append(f"OUTER_SYSTEMD_POLICY_NOT_PASS:vm{vm}")
    props = outer.get("properties") if isinstance(outer.get("properties"), dict) else {}
    expected_props = {
        "Type": "exec", "KillMode": "control-group", "Restart": "no",
        "OOMPolicy": "continue", "DelegateSubgroup": "init", "NRestarts": "0",
    }
    for key, expected in expected_props.items():
        if props.get(key) != expected:
            errors.append(f"OUTER_SYSTEMD_PROPERTY_MISMATCH:{key}:vm{vm}")

    delegated = read_json(find_one(root, "github_actions_delegated_cgroup.json"))
    enabled = set(delegated.get("enabled_controllers", []))
    if not {"cpu", "memory", "pids"}.issubset(enabled) or delegated.get("service_root_processes") != []:
        errors.append(f"CGROUP_DELEGATION_NOT_STRICT:vm{vm}")
    preflight = read_json(find_one(root, "github_actions_preflight.json"))
    if preflight.get("strict_ready") is not True:
        errors.append(f"SANDBOX_PREFLIGHT_NOT_STRICT_READY:vm{vm}")
    lifecycle_status = find_one(root, "github_actions_lifecycle_status.txt").read_text(encoding="utf-8")
    if "STRICT_LIFECYCLE_STATUS=PASS" not in lifecycle_status:
        errors.append(f"STRICT_LIFECYCLE_NOT_PASS:vm{vm}")

    fork = gate.get("fork_race_control") if isinstance(gate.get("fork_race_control"), dict) else {}
    kill = fork.get("kill_verification") if isinstance(fork.get("kill_verification"), dict) else {}
    cleanup = fork.get("unit_cleanup") if isinstance(fork.get("unit_cleanup"), dict) else {}
    direct = (
        kill.get("verified") is True
        and kill.get("populated_after") == "0"
        and kill.get("pids_current_after") == 0
        and kill.get("cgroup_procs_empty") is True
        and kill.get("pinned_fd_identity_matches") is True
        and cleanup.get("verified") is True
        and not cleanup.get("observed_host_pids_still_alive")
    )
    if not direct:
        errors.append(f"DIRECT_CGROUP_EMPTY_PROOF_MISSING:vm{vm}")

    variants_by_name = {v.get("variant"): v for v in variants.get("variants", []) if isinstance(v, dict)}
    for name in ("V2", "V3"):
        if (variants_by_name.get(name) or {}).get("status") != "OBSERVED_EXPECTED":
            errors.append(f"GATE_C_VARIANT_NOT_EXPECTED:{name}:vm{vm}")
    if variants.get("cleanup_verified") is not True or variants.get("production_policy_modified") is not False:
        errors.append(f"GATE_C_VARIANT_CLEANUP_OR_POLICY_GUARD_FAILED:vm{vm}")

    return {
        "vm": vm,
        "root": str(root),
        "boot_id": env.get("boot_id"),
        "product_uuid": env.get("product_uuid"),
        "runner_name": env.get("runner_name"),
        "environment_tuple": [env.get(k) for k in ("arch", "kernel", "image_version", "apparmor_parser", "bwrap", "systemd")],
        "subject_sha": env.get("subject_sha"),
        "verifier_sha": env.get("verifier_sha"),
        "policy_sha256": gate.get("policy_sha256"),
        "classifier_sha256": gate.get("classifier_sha256"),
        "junit": tests,
        "wal": wal_summary,
        "fork_race_direct_verified": direct,
        "gate_C_classification": gate.get("gate_C_classification"),
        "environment_profile_status": gate.get("environment_profile_status"),
        "gate_C_variants": {name: (variants_by_name.get(name) or {}).get("status") for name in ("V0", "V1", "V2", "V3")},
        "evidence_sha256": {
            "gate": sha256(gate_path),
            "env": sha256(env_path),
            "variants": sha256(variants_path),
        },
        "errors": errors,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--artifacts-root", required=True, type=Path)
    ap.add_argument("--subject-sha", required=True)
    ap.add_argument("--verifier-sha", required=True)
    ap.add_argument("--expected-attempts", required=True, type=int)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()
    if not SHA40.fullmatch(args.subject_sha) or not SHA40.fullmatch(args.verifier_sha):
        ap.error("subject and verifier SHA must be full 40-character commit IDs")
    if args.subject_sha == args.verifier_sha:
        ap.error("subject and verifier must be different commits")
    if args.expected_attempts < 5 or args.expected_attempts > 25:
        ap.error("expected-attempts must be between 5 and 25")

    errors: list[str] = []
    excluded: list[dict[str, Any]] = []
    eligible: list[dict[str, Any]] = []
    directories = [
        p for p in args.artifacts_root.iterdir()
        if p.is_dir() and not p.is_symlink()
        and p.name.startswith("frontier-linux-lifecycle-evidence-")
        and re.search(r"-vm-[0-9]+$", p.name)
    ]
    by_index: dict[int, Path] = {}
    for path in directories:
        match = re.search(r"-vm-([0-9]+)$", path.name)
        if match:
            index = int(match.group(1))
            if index in by_index:
                errors.append(f"DUPLICATE_VM_ARTIFACT_INDEX:{index}")
            by_index[index] = path
    expected_indices = set(range(1, args.expected_attempts + 1))
    if set(by_index) != expected_indices:
        errors.append(
            f"ARTIFACT_MATRIX_INDICES_MISMATCH:expected={sorted(expected_indices)} actual={sorted(by_index)}"
        )

    for vm in sorted(expected_indices & set(by_index)):
        root = by_index[vm]
        try:
            env = read_json(find_one(root, "github_actions_env_fingerprint.json"))
            gate = read_json(find_one(root, "github_actions_aeda_gate_split.json"))
            if env.get("trial") != str(vm):
                errors.append(f"VM_INDEX_MISMATCH:{vm}:{env.get('trial')}")
                continue
            if env.get("subject_sha") != args.subject_sha or env.get("verifier_sha") != args.verifier_sha:
                errors.append(f"TRUSTED_REF_OR_SUBJECT_SHA_MISMATCH:vm{vm}")
                continue
            if gate.get("commit") != args.subject_sha or gate.get("run_id") != os.environ.get("GITHUB_RUN_ID"):
                errors.append(f"GATE_REPORT_RUN_OR_COMMIT_MISMATCH:vm{vm}")
                continue
            boot = env.get("boot_id")
            product = env.get("product_uuid")
            qualified = (
                gate.get("environment_guard") == "PASS"
                and gate.get("environment_profile_status") == "QUALIFIED"
                and isinstance(boot, str) and UUID.fullmatch(boot)
                and bool(env.get("runner_name"))
            )
            if not qualified:
                excluded.append({
                    "vm": vm,
                    "runner_name": env.get("runner_name"),
                    "environment_profile_status": gate.get("environment_profile_status"),
                    "boot_id_present": bool(boot),
                    "product_uuid_present": bool(product),
                    "reason": "runner environment not qualified for homogeneous five-VM set",
                })
                continue
            eligible.append(verify_vm(root, vm, args.subject_sha, args.verifier_sha))
        except Exception as exc:
            errors.append(f"VM_EVIDENCE_INVALID:vm{vm}:{type(exc).__name__}:{exc}")

    # A qualified runner with a failed test/gate is a hard failure; do not hide
    # it by selecting a different runner from the same matrix.
    for item in eligible:
        if item["errors"]:
            errors.extend(item["errors"])

    groups: dict[str, list[dict[str, Any]]] = {}
    for item in eligible:
        key = json.dumps({
            "environment_tuple": item.get("environment_tuple"),
            "subject_sha": item.get("subject_sha"),
            "verifier_sha": item.get("verifier_sha"),
            "policy_sha256": item.get("policy_sha256"),
            "classifier_sha256": item.get("classifier_sha256"),
        }, sort_keys=True)
        groups.setdefault(key, []).append(item)
    selected_group = max(groups.values(), key=lambda group: len(group), default=[])
    selected = sorted(selected_group, key=lambda item: item["vm"])[:5]
    if len(selected) != 5:
        errors.append(f"QUALIFIED_HOMOGENEOUS_VM_COUNT:{len(selected)}<5")
    if selected:
        for key in ("boot_id", "runner_name"):
            values = [item.get(key) for item in selected]
            if len(set(values)) != 5 or any(not value for value in values):
                errors.append(f"SELECTED_VM_IDENTITY_NOT_UNIQUE:{key}")

    chain = "0" * 64
    digests = []
    for result in selected:
        for _, digest in sorted(result["evidence_sha256"].items()):
            digests.append(digest)
            chain = hashlib.sha256((chain + digest).encode("ascii")).hexdigest()

    verdict = "QUALIFIED_PASS" if not errors else "REJECT"
    output = {
        "schema": "FRONTIER-TRUSTED-AEDA-5VM-2",
        "verdict": verdict,
        "subject_sha": args.subject_sha,
        "verifier_sha": args.verifier_sha,
        "expected_attempts": args.expected_attempts,
        "observed_attempts": len(by_index),
        "eligible_qualified_attempts": len(eligible),
        "excluded_unqualified_attempts": excluded,
        "selected_vm_indices": [item["vm"] for item in selected],
        "vm_count": len(selected),
        "unique_boot_ids": len({item.get("boot_id") for item in selected}),
        "unique_product_uuids": len({item.get("product_uuid") for item in selected}),
        "unique_runner_names": len({item.get("runner_name") for item in selected}),
        "hash_chain": chain,
        "evidence_digests": digests,
        "vms": selected,
        "errors": errors,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "verdict": verdict,
        "observed_attempts": len(by_index),
        "eligible_qualified_attempts": len(eligible),
        "selected_vm_indices": output["selected_vm_indices"],
        "excluded_unqualified_attempts": excluded,
        "errors": errors,
    }, indent=2))
    return 0 if verdict == "QUALIFIED_PASS" else 2

if __name__ == "__main__":
    raise SystemExit(main())
