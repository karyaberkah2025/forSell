#!/usr/bin/env python3
"""Isolated AppArmor Gate-C experiments; never edits the production policy."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PRODUCTION_PROFILES = ("frontier-ci-bwrap", "frontier-ci-bwrap-worker")
PROFILE_TABLE = Path("/sys/kernel/security/apparmor/profiles")
PYTHON = "/usr/bin/python3"


def _run(argv: list[str], timeout: float = 8.0) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)


def _profile_modes() -> dict[str, str]:
    modes: dict[str, str] = {}
    if not PROFILE_TABLE.is_file():
        return modes
    for line in PROFILE_TABLE.read_text(encoding="utf-8", errors="replace").splitlines():
        match = re.match(r"^(.*?) \((enforce|complain|kill|unconfined)\)$", line.strip())
        if match:
            modes[match.group(1)] = match.group(2)
    return modes


def _profile_text(
    name: str, exec_rule: str, target: str, *,
    stack_onexec: bool = False, launcher_path: str | None = None,
) -> str:
    if exec_rule not in {"pix", "Px", "ix"}:
        raise ValueError("unsupported AppArmor exec rule")
    if exec_rule == "pix":
        rule = f"    /usr/bin/cat pix -> &{target},\n"
    elif exec_rule == "Px":
        rule = f"    /usr/bin/cat Px -> {target},\n"
    else:
        rule = "    /usr/bin/cat ix,\n"
    change = f"    change_profile -> &{target},\n" if stack_onexec else ""
    launcher = f"    {launcher_path} ix,\n" if launcher_path else ""
    launcher_directory = (
        f"    {Path(launcher_path).parent}/ r,\n" if launcher_path else ""
    )
    return f"""abi <abi/4.0>,
include <tunables/global>

profile {name} flags=(attach_disconnected) {{
    /usr/bin/bash ix,
    /bin/bash ix,
    /usr/bin/cat r,
{rule}{change}{launcher_directory}{launcher}    /usr/lib/locale/locale-archive r,
    /usr/lib/locale/** r,
    /usr/share/locale/** r,
    /etc/locale.alias r,
    /proc/[0-9]*/attr/current r,
    /proc/thread-self/attr/current r,
    /usr/lib/python3.12/** r,
    /usr/lib/python3.12/** mr,
    /usr/lib/x86_64-linux-gnu/** mr,
    /lib/x86_64-linux-gnu/** mr,
    /lib64/** mr,
    /etc/ld.so.cache r,
    /proc/self/** r,
    /proc/thread-self/** r,
    /proc/self/attr/exec w,
    /dev/null rw,
    /dev/tty rw,
    /tmp/ rw,
    /tmp/** rw,
}}
"""


def _worker_text(name: str) -> str:
    return f"""abi <abi/4.0>,
include <tunables/global>

profile {name} flags=(attach_disconnected) {{
    deny mount,
    deny pivot_root,
    deny userns,
    deny ptrace,
    deny network,
    /usr/bin/cat rix,
    /usr/lib/locale/locale-archive r,
    /usr/lib/locale/** r,
    /usr/share/locale/** r,
    /etc/locale.alias r,
    /proc/[0-9]*/attr/current r,
    /proc/thread-self/attr/current r,
    /usr/lib/x86_64-linux-gnu/** mr,
    /lib/x86_64-linux-gnu/** mr,
    /lib64/** mr,
    /etc/ld.so.cache r,
    /proc/self/** r,
    /proc/thread-self/** r,
    /dev/null rw,
    /dev/tty rw,
}}
"""


def _label_probe() -> str:
    return "/usr/bin/cat /proc/self/attr/current"


def _stack_launcher() -> str:
    return r'''#include <errno.h>
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
typedef int (*stack_onexec_fn)(const char *);
int main(int argc, char **argv) {
    if (argc != 2) return 64;
    void *handle = dlopen("libapparmor.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        printf("STACK_ONEXEC_DLOPEN_ERRNO=%d\n", errno);
        return 111;
    }
    stack_onexec_fn fn = (stack_onexec_fn)dlsym(handle, "aa_stack_onexec");
    if (!fn) {
        puts("STACK_ONEXEC_SYMBOL_MISSING");
        return 112;
    }
    if (fn(argv[1]) < 0) {
        printf("STACK_ONEXEC_ERRNO=%d\n", errno);
        return 111;
    }
    execl("/usr/bin/cat", "cat", "/proc/self/attr/current", (char *)NULL);
    printf("STACK_ONEXEC_EXEC_ERRNO=%d\n", errno);
    return 113;
}
'''


def _compile_stack_launcher(directory: Path) -> Path:
    compiler = shutil.which("gcc")
    if not compiler:
        raise RuntimeError("gcc is unavailable for aa_stack_onexec probe")
    source = directory / "stack_launcher.c"
    binary = directory / "stack_launcher"
    source.write_text(_stack_launcher(), encoding="utf-8")
    result = _run([compiler, "-O2", "-o", str(binary), str(source), "-ldl"], timeout=20)
    if result.returncode != 0:
        raise RuntimeError(f"stack launcher compile failed: {result.stderr.strip()}")
    os.chmod(binary, 0o755)
    return binary


def _extract_label(output: str) -> str | None:
    for line in output.splitlines():
        value = line.strip()
        if value and ("(enforce)" in value or "(complain)" in value):
            return value
    return None


def _extract_errno(stdout: str, stderr: str, audit_line: str | None) -> int | None:
    match = re.search(r"STACK_ONEXEC_ERRNO=(\d+)", stdout + "\n" + stderr)
    if match:
        return int(match.group(1))
    if audit_line:
        match = re.search(r"\berror=(-\d+)", audit_line)
        if match:
            return -int(match.group(1))
    return None


def _audit_line(since_epoch: float, profile_names: list[str]) -> str | None:
    since = datetime.fromtimestamp(since_epoch, timezone.utc).isoformat()
    sources = []
    result = _run(["journalctl", "-k", "--since", since, "--no-pager", "-o", "cat"], timeout=5)
    sources.extend(result.stdout.splitlines())
    for log_path in (Path("/var/log/kern.log"), Path("/var/log/audit/audit.log"), Path("/var/log/syslog")):
        try:
            sources.extend(log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-500:])
        except OSError:
            pass
    for line in reversed(sources):
        if "apparmor=" in line and any(name in line for name in profile_names):
            return line.strip()
    return None


def _write_profile(directory: Path, name: str, content: str) -> Path:
    path = directory / f"{name}.profile"
    path.write_text(content, encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def _load(path: Path) -> None:
    result = _run(["apparmor_parser", "-a", str(path)], timeout=10)
    if result.returncode != 0:
        raise RuntimeError(f"apparmor_parser load failed: {result.stderr.strip()}")


def _unload(path: Path) -> None:
    result = _run(["apparmor_parser", "-R", str(path)], timeout=10)
    if result.returncode != 0:
        raise RuntimeError(f"apparmor_parser unload failed: {result.stderr.strip()}")


def _exec_case(
    setup_name: str, *, launcher: str, target: str,
    stack_launcher_path: Path | None = None,
) -> subprocess.CompletedProcess:
    if launcher == "stack_onexec":
        if stack_launcher_path is None:
            raise ValueError("stack_onexec launcher path is required")
        command = [str(stack_launcher_path), target]
    else:
        command = [
            "/usr/bin/bash", "--noprofile", "--norc", "-c",
            f"exec {_label_probe()}",
        ]
    return _run(["aa-exec", "-p", setup_name, "--", *command], timeout=8)


def _variant(
    directory: Path,
    token: str,
    key: str,
    exec_rule: str,
    *,
    launcher: str = "bash",
    typo_target: bool = False,
    stack_launcher_path: Path | None = None,
) -> dict[str, Any]:
    slug = key.lower()
    setup_name = f"frontier-aeda-{slug}-{token}-setup"
    worker_name = f"frontier-aeda-{slug}-{token}-worker"
    control_target_name = worker_name
    missing_target_name = worker_name + "-typo" if typo_target else worker_name
    setup_file = _write_profile(
        directory, setup_name,
        _profile_text(
            setup_name, exec_rule, control_target_name,
            stack_onexec=(launcher == "stack_onexec"),
            launcher_path=str(stack_launcher_path) if stack_launcher_path else None,
        ),
    )
    worker_file = _write_profile(directory, worker_name, _worker_text(worker_name))
    loaded: list[Path] = []
    result: dict[str, Any] = {
        "variant": key,
        "exec_rule": exec_rule,
        "target_profile": missing_target_name,
        "control_target_profile": control_target_name,
        "worker_profile_loaded_name": worker_name,
        "target_profile_loaded_before_present_launch": False,
        "target_profile_loaded_before_missing_launch": False,
        "control_worker_profile_loaded_before_present_launch": False,
        "control_worker_profile_loaded_before_missing_launch": False,
        "worker_present_label": None,
        "worker_missing_exit_code": None,
        "errno": None,
        "audit_line": None,
        "status": "NOT_RUN",
        "error": None,
    }
    try:
        _load(worker_file)
        loaded.append(worker_file)
        _load(setup_file)
        loaded.append(setup_file)

        present_table = _profile_modes()
        target_present = control_target_name in present_table
        result["target_profile_loaded_before_present_launch"] = target_present
        result["control_worker_profile_loaded_before_present_launch"] = worker_name in present_table
        if not target_present or worker_name not in present_table:
            raise RuntimeError("positive control precondition failed: real worker target must be loaded")

        present_started = time.time()
        present = _exec_case(
            setup_name, launcher=launcher, target=control_target_name,
            stack_launcher_path=stack_launcher_path,
        )
        present_audit = _audit_line(present_started, [setup_name, control_target_name, missing_target_name, worker_name])
        result["worker_present_exit_code"] = present.returncode
        result["worker_present_label"] = _extract_label(present.stdout)
        result["worker_present_stdout"] = present.stdout[-2000:]
        result["worker_present_stderr"] = present.stderr[-2000:]
        result["worker_present_audit_line"] = present_audit
        result["worker_present_errno"] = _extract_errno(present.stdout, present.stderr, present_audit)

        if typo_target:
            # Keep the real worker loaded for the negative control, but replace
            # the setup profile so it requests a distinct, deliberately absent
            # target. The positive control above therefore remains meaningful.
            _unload(setup_file)
            loaded.remove(setup_file)
            setup_file = _write_profile(
                directory, setup_name,
                _profile_text(
                    setup_name, exec_rule, missing_target_name,
                    stack_onexec=(launcher == "stack_onexec"),
                    launcher_path=str(stack_launcher_path) if stack_launcher_path else None,
                ),
            )
            _load(setup_file)
            loaded.append(setup_file)
        else:
            _unload(worker_file)
            loaded.remove(worker_file)

        missing_table = _profile_modes()
        target_missing_loaded = missing_target_name in missing_table
        result["target_profile_loaded_before_missing_launch"] = target_missing_loaded
        result["control_worker_profile_loaded_before_missing_launch"] = worker_name in missing_table
        if target_missing_loaded:
            raise RuntimeError("target profile remained loaded before missing-target launch")

        started = time.time()
        missing = _exec_case(
            setup_name, launcher=launcher, target=missing_target_name,
            stack_launcher_path=stack_launcher_path,
        )
        audit = _audit_line(started, [setup_name, missing_target_name, worker_name])
        result["worker_missing_exit_code"] = missing.returncode
        result["worker_missing_stdout"] = missing.stdout[-2000:]
        result["worker_missing_stderr"] = missing.stderr[-2000:]
        result["audit_line"] = audit
        result["worker_missing_audit_line"] = audit
        result["errno"] = _extract_errno(missing.stdout, missing.stderr, audit)

        label = result["worker_present_label"] or ""
        present_stacked = worker_name in label or control_target_name in label
        missing_label = _extract_label(missing.stdout) or ""
        if key == "V0":
            expected = (
                present.returncode == 0 and present_stacked
                and missing.returncode == 0 and setup_name in missing_label
                and worker_name not in missing_label
            )
        elif key == "V1":
            expected = (
                present.returncode == 0 and present_stacked and missing.returncode != 0
                and bool(audit) and 'operation="exec"' in audit and 'name="/usr/bin/cat"' in audit
            )
        elif key == "V2":
            expected = (
                present.returncode == 0 and present_stacked
                and result["control_worker_profile_loaded_before_missing_launch"] is True
                and missing.returncode == 111 and result["errno"] == 2
            )
        elif key == "V3":
            expected = present.returncode == 0 and present_stacked and missing.returncode == 111 and result["errno"] == 2
        else:
            expected = False
        result["status"] = "OBSERVED_EXPECTED" if expected else "OBSERVED_DIFFERENT"
        return result
    except Exception as exc:
        result["status"] = "HARNESS_ERROR"
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result
    finally:
        for path in reversed(loaded):
            try:
                _unload(path)
            except Exception as exc:
                result.setdefault("cleanup_errors", []).append(f"{path.name}:{exc}")


def run(aeda_report: Path, out: Path) -> dict[str, Any]:
    if os.geteuid() != 0:
        raise PermissionError("Gate-C variants require root for temporary AppArmor profiles")
    report = json.loads(aeda_report.read_text(encoding="utf-8"))
    trials = report.get("trials", [])
    if len(trials) != 5 or not all(
        (trial.get("worker_missing_case") or {}).get("restore_verified") is True
        for trial in trials
    ):
        raise RuntimeError("refusing Gate-C variants: production AppArmor restoration is not verified")

    before = _profile_modes()
    missing_production = [name for name in PRODUCTION_PROFILES if name not in before]
    if missing_production:
        raise RuntimeError(f"production profiles not loaded before Gate-C variants: {missing_production}")

    token = uuid.uuid4().hex[:8]
    directory = Path("/run/frontier") / f"aeda-gate-c-{token}"
    directory.mkdir(mode=0o700)
    results = []
    stack_launcher_path = _compile_stack_launcher(directory)
    try:
        results.append(_variant(directory, token, "V0", "pix"))
        results.append(_variant(directory, token, "V1", "Px"))
        results.append(_variant(
            directory, token, "V2", "ix", launcher="stack_onexec",
            typo_target=True, stack_launcher_path=stack_launcher_path,
        ))
        results.append(_variant(
            directory, token, "V3", "ix", launcher="stack_onexec",
            stack_launcher_path=stack_launcher_path,
        ))
    finally:
        after = _profile_modes()
        temporary_left = [
            name for name in after
            if name.startswith("frontier-aeda-") and token in name
        ]
        production_after = {name: after.get(name) for name in PRODUCTION_PROFILES}
        production_before = {name: before.get(name) for name in PRODUCTION_PROFILES}
        cleanup_verified = not temporary_left and production_after == production_before
        for path in directory.iterdir():
            path.unlink(missing_ok=True)
        directory.rmdir()

    result = {
        "schema": "FRONTIER-AEDA-GATE-C-VARIANTS-1",
        "production_policy_modified": False,
        "production_profiles_before": production_before,
        "production_profiles_after": production_after,
        "temporary_profiles_left_loaded": temporary_left,
        "cleanup_verified": cleanup_verified,
        "variants": results,
        "experiment_status": "COMPLETED" if cleanup_verified else "CLEANUP_FAILED",
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if not cleanup_verified:
        raise RuntimeError("Gate-C temporary profile cleanup or production profile integrity failed")
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--aeda-report", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    result = run(args.aeda_report, args.out)
    print(json.dumps({
        "experiment_status": result["experiment_status"],
        "cleanup_verified": result["cleanup_verified"],
        "variants": [
            {"variant": v["variant"], "status": v["status"], "errno": v["errno"],
             "worker_present_label": v["worker_present_label"],
             "worker_missing_exit_code": v["worker_missing_exit_code"],
             "worker_present_errno": v.get("worker_present_errno"),
             "worker_present_audit_line": v.get("worker_present_audit_line"),
             "audit_line": v["audit_line"]}
            for v in result["variants"]
        ],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
