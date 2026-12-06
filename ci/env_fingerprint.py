#!/usr/bin/env python3
"""Cetak JSON sidik jari lingkungan satu trial. Dijalankan sebagai root di runner.

  env_fingerprint.py --trial 3 --subject-sha <sha40> --verifier-sha <sha40> > env.json

boot_id dibuat kernel tiap boot, jadi pembeda VM yang paling andal. machine-id bisa
ikut tertanam di image, jadi hanya pembeda pendukung. product_uuid (DMI) dicatat
jika terbaca.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import subprocess
from pathlib import Path


def rd(path: str):
    try:
        return Path(path).read_text().strip() or None
    except OSError:
        return None


def first_line(cmd: list[str]):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
        if out.returncode != 0:
            return None
        text = (out.stdout or out.stderr).strip().splitlines()
        return text[0] if text else None
    except (OSError, subprocess.SubprocessError):
        return None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trial", required=True)
    ap.add_argument("--subject-sha", required=True)
    ap.add_argument("--verifier-sha", required=True)
    a = ap.parse_args()
    for name in ("subject_sha", "verifier_sha"):
        if not re.fullmatch(r"[0-9a-f]{40}", getattr(a, name)):
            ap.error(f"--{name.replace('_', '-')} harus 40 karakter hex")
    env = {
        "trial": a.trial,
        "boot_id": rd("/proc/sys/kernel/random/boot_id"),
        "machine_id": rd("/etc/machine-id"),
        "product_uuid": rd("/sys/class/dmi/id/product_uuid"),
        "runner_name": os.environ.get("RUNNER_NAME"),
        "arch": platform.machine(),
        "kernel": platform.release(),
        "image_version": os.environ.get("ImageVersion"),
        "apparmor_parser": first_line(["apparmor_parser", "--version"]),
        "bwrap": first_line(["bwrap", "--version"]),
        "systemd": first_line(["systemctl", "--version"]),
        "subject_sha": a.subject_sha,
        "verifier_sha": a.verifier_sha,
        # sysctl yang memengaruhi permukaan serangan: dicatat, tidak diubah
        "sysctl": {k: rd(f"/proc/sys/{k.replace('.', '/')}") for k in (
            "kernel.unprivileged_bpf_disabled", "kernel.yama.ptrace_scope",
            "kernel.dmesg_restrict", "kernel.kptr_restrict",
            "kernel.apparmor_restrict_unprivileged_userns")},
    }
    required = (
        "trial", "boot_id", "runner_name", "arch", "kernel",
        "image_version", "apparmor_parser", "bwrap", "systemd",
        "subject_sha", "verifier_sha",
    )
    missing = [key for key in required if not env.get(key)]
    missing_sysctls = [key for key, value in env["sysctl"].items() if not value]
    env["missing_required"] = missing
    env["missing_sysctls"] = missing_sysctls
    print(json.dumps(env, indent=2, sort_keys=True))
    if missing or missing_sysctls:
        raise SystemExit(2)


if __name__ == "__main__":
    main()