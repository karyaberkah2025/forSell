#!/usr/bin/env python3
"""Agregator acceptance AEDA lima-VM (implementasi referensi).

Prinsip:
  * Vonis dihitung ulang dari field mentah tiap trial. Kolom "verdict" di laporan
    TIDAK dipercaya.
  * Gagal tertutup: field hilang, jumlah salah, drift lingkungan, boot_id ganda,
    job skipped/cancelled, atau digest tidak cocok => REJECT.
  * QUALIFIED_PASS hanya jika semua gate PASS dan Gate C PASS_FULL di lingkungan
    yang ada di daftar tuple qualified. PASS_CONDITIONAL => CANDIDATE_ONLY.

Skema laporan per trial (report.json) -- sesuaikan pemetaan dengan gate Anda:
  env:   trial, boot_id, machine_id, product_uuid, runner_name, arch, kernel,
         image_version, apparmor_parser, bwrap, systemd, subject_sha, verifier_sha
  gates: A, B, C, mutation  (nilai: PASS / PASS_FULL / PASS_CONDITIONAL / lainnya)
  tests: failed, skipped
  kill:  direct_verified (bool)
  policy_sha256, classifier_sha256

Exit code: 0 = QUALIFIED_PASS, 3 = CANDIDATE_ONLY, 2 = REJECT.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

SHA40 = re.compile(r"^[0-9a-f]{40}$")
SHA64 = re.compile(r"^[0-9a-f]{64}$")
TUPLE_KEYS = ("arch", "kernel", "image_version", "apparmor_parser", "bwrap", "systemd")
REQUIRED_ENV = TUPLE_KEYS + ("trial", "boot_id", "product_uuid", "runner_name", "subject_sha", "verifier_sha")
REQUIRED_SYSCTL = (
    "kernel.unprivileged_bpf_disabled",
    "kernel.yama.ptrace_scope",
    "kernel.dmesg_restrict",
    "kernel.kptr_restrict",
    "kernel.apparmor_restrict_unprivileged_userns",
)
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def load_reports(root: Path) -> list[dict]:
    out = []
    for f in sorted(root.rglob("report.json")):
        raw = f.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        side = f.with_name(f.name + ".sha256")
        side_ok = None
        if side.exists():
            parts = side.read_text().split()
            side_ok = bool(parts) and parts[0] == digest
        try:
            data = json.loads(raw)
        except ValueError:
            data = None
        out.append({"path": str(f), "digest": digest, "sidecar_ok": side_ok, "data": data})
    return out


def _tuple(env: dict) -> tuple:
    return tuple(env.get(k) for k in TUPLE_KEYS)


def evaluate(reports: list[dict], expected: int, trial_result: str,
             qualified_tuples: list[tuple] | None = None,
             require_distinct_machine_id: bool = False) -> dict:
    errors: list[str] = []
    warnings: list[str] = []
    qualified_tuples = qualified_tuples or []

    if trial_result != "success":
        errors.append(f"TRIAL_JOB_RESULT:{trial_result}")
    if len(reports) != expected:
        errors.append(f"REPORT_COUNT:{len(reports)}!={expected}")

    envs, c_values = [], []
    for r in reports:
        tag = r["path"]
        d = r["data"]
        if r["sidecar_ok"] is None:
            errors.append(f"SIDECAR_MISSING:{tag}")
        elif r["sidecar_ok"] is False:
            errors.append(f"DIGEST_MISMATCH:{tag}")
        if not isinstance(d, dict):
            errors.append(f"REPORT_UNPARSEABLE:{tag}")
            continue
        env = d.get("env") if isinstance(d.get("env"), dict) else {}
        gates = d.get("gates") if isinstance(d.get("gates"), dict) else {}
        tests = d.get("tests") if isinstance(d.get("tests"), dict) else {}
        kill = d.get("kill") if isinstance(d.get("kill"), dict) else {}
        for k in REQUIRED_ENV:
            if not env.get(k):
                errors.append(f"ENV_FIELD_MISSING:{k}:{tag}")
        for k in ("subject_sha", "verifier_sha"):
            if env.get(k) and not SHA40.fullmatch(str(env[k])):
                errors.append(f"BAD_SHA:{k}:{tag}")
        for k in ("boot_id", "product_uuid"):
            if env.get(k) and not UUID_RE.fullmatch(str(env[k])):
                errors.append(f"BAD_UUID:{k}:{tag}")
        sysctl = env.get("sysctl") if isinstance(env.get("sysctl"), dict) else {}
        for k in REQUIRED_SYSCTL:
            if not isinstance(sysctl.get(k), str) or not sysctl.get(k):
                errors.append(f"SYSCTL_FIELD_MISSING:{k}:{tag}")
        for k in ("policy_sha256", "classifier_sha256"):
            if not SHA64.match(str(d.get(k, ""))):
                errors.append(f"BAD_HASH:{k}:{tag}")
        for g in ("A", "B", "mutation"):
            if gates.get(g) != "PASS":
                errors.append(f"GATE_NOT_PASS:{g}={gates.get(g)}:{tag}")
        c = gates.get("C")
        c_values.append(c)
        if c not in ("PASS_FULL", "PASS_CONDITIONAL"):
            errors.append(f"GATE_C_BAD:{c}:{tag}")
        if tests.get("failed") != 0 or tests.get("skipped") != 0:
            errors.append(f"TESTS_NOT_CLEAN:{tests.get('failed')}/{tests.get('skipped')}:{tag}")
        if kill.get("direct_verified") is not True:
            errors.append(f"KILL_NOT_VERIFIED:{tag}")
        envs.append((d, env))

    if envs:
        def uniq(name, vals, error=True, label=None):
            vals = [v for v in vals if v]
            if len(set(vals)) != len(vals):
                (errors if error else warnings).append(f"{label or name}_DUPLICATE")

        uniq("trial", [e.get("trial") for _, e in envs])
        uniq("boot_id", [e.get("boot_id") for _, e in envs])
        uniq("runner_name", [e.get("runner_name") for _, e in envs])
        uniq("product_uuid", [e.get("product_uuid") for _, e in envs])
        # machine-id bisa ikut tertanam di image: pembeda lemah, default hanya peringatan.
        machine_ids = [e.get("machine_id") for _, e in envs]
        if any(not value for value in machine_ids):
            warnings.append("MACHINE_ID_MISSING")
        uniq("machine_id", machine_ids,
             error=require_distinct_machine_id, label="MACHINE_ID")
        observed_trials = [str(e.get("trial")) for _, e in envs]
        expected_trials = {str(i) for i in range(1, expected + 1)}
        if len(observed_trials) != expected or set(observed_trials) != expected_trials:
            errors.append("TRIAL_SET_MISMATCH")
        sysctl_fingerprints = {
            json.dumps(e.get("sysctl"), sort_keys=True, separators=(",", ":"))
            for _, e in envs
        }
        if len(sysctl_fingerprints) != 1:
            errors.append("SYSCTL_DRIFT")
        for name in ("subject_sha", "verifier_sha"):
            if len({e.get(name) for _, e in envs}) != 1:
                errors.append(f"{name.upper()}_DRIFT")
        for name in ("policy_sha256", "classifier_sha256"):
            if len({d.get(name) for d, _ in envs}) != 1:
                errors.append(f"{name.upper()}_DRIFT")
        if len({_tuple(e) for _, e in envs}) != 1:
            errors.append("ENV_TUPLE_DRIFT")

    chain = "0" * 64
    for r in sorted(reports, key=lambda x: str((x["data"] or {}).get("env", {}).get("trial", x["path"]))):
        chain = hashlib.sha256((chain + r["digest"]).encode()).hexdigest()

    env_qualified = bool(envs) and _tuple(envs[0][1]) in [tuple(t) for t in qualified_tuples]
    if errors:
        verdict, reason = "REJECT", errors[0]
    elif not all(c == "PASS_FULL" for c in c_values):
        verdict, reason = "CANDIDATE_ONLY", "gate_C_not_kernel_full"
    elif not env_qualified:
        verdict, reason = "CANDIDATE_ONLY", "environment_not_qualified"
    else:
        verdict, reason = "QUALIFIED_PASS", "ok"
    return {"verdict": verdict, "reason": reason, "errors": errors, "warnings": warnings,
            "reports": len(reports), "hash_chain": chain,
            "digests": sorted(r["digest"] for r in reports)}


EXIT = {"QUALIFIED_PASS": 0, "CANDIDATE_ONLY": 3, "REJECT": 2}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", required=True, type=Path)
    ap.add_argument("--expected", type=int, default=5)
    ap.add_argument("--trial-result", required=True, help="needs.trial.result dari workflow")
    ap.add_argument("--qualified-tuples", type=Path,
                    help="JSON: daftar tuple [arch,kernel,image_version,apparmor_parser,bwrap,systemd]")
    ap.add_argument("--require-distinct-machine-id", action="store_true")
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args(argv)
    q = json.loads(a.qualified_tuples.read_text()) if a.qualified_tuples else []
    res = evaluate(load_reports(a.reports), a.expected, a.trial_result, q,
                   a.require_distinct_machine_id)
    a.out.write_text(json.dumps(res, indent=2, sort_keys=True))
    print(json.dumps({k: res[k] for k in ("verdict", "reason", "errors", "warnings")}, indent=2))
    return EXIT[res["verdict"]]


if __name__ == "__main__":
    sys.exit(main())