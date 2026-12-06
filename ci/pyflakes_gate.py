"""Independent Pyflakes gate with negative controls for F821 and F823.

This is separate from check_undefined_globals.py. The gate is intentionally
fail-closed when the locked Pyflakes dependency is missing, cannot be imported,
or its canaries no longer detect their expected defects.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def _run_pyflakes(paths: list[str]) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    return subprocess.run(
        [sys.executable, "-I", "-B", "-m", "pyflakes", *paths],
        cwd=ROOT,
        env=env,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def _verify_negative_controls() -> None:
    canaries = {
        "f821_canary.py": (
            "def f():\n"
            "    return frontier_pyflakes_missing_global_canary\n",
            "frontier_pyflakes_missing_global_canary",
        ),
        "f823_canary.py": (
            "def f():\n"
            "    print(frontier_pyflakes_unbound_local_canary)\n"
            "    frontier_pyflakes_unbound_local_canary = 1\n",
            "frontier_pyflakes_unbound_local_canary",
        ),
    }
    with tempfile.TemporaryDirectory(prefix="frontier-pyflakes-canary-") as temp:
        paths: list[str] = []
        expected_names: set[str] = set()
        for filename, (source, expected_name) in canaries.items():
            path = Path(temp) / filename
            path.write_text(source, encoding="utf-8")
            paths.append(str(path))
            expected_names.add(expected_name)
        result = _run_pyflakes(paths)
        combined = result.stdout + result.stderr
        if result.returncode == 0:
            raise RuntimeError("Pyflakes negative-control canaries unexpectedly passed")
        missing = sorted(name for name in expected_names if name not in combined)
        if missing:
            raise RuntimeError(
                "Pyflakes failed its negative controls without naming expected defects: "
                + ", ".join(missing)
                + f"; output={combined!r}"
            )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="*", default=["ci", "sandbox", "tests"])
    args = parser.parse_args(argv)
    try:
        # Fail before scanning the repository if the independent analyzer is not installed.
        import pyflakes
        if not getattr(pyflakes, "__version__", None):
            raise RuntimeError("Pyflakes version metadata is unavailable")
        _verify_negative_controls()
    except Exception as exc:
        print(f"PYFLAKES_GATE_BLOCKED: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    targets: list[str] = []
    for raw in args.paths:
        path = (ROOT / raw).resolve()
        try:
            path.relative_to(ROOT)
        except ValueError:
            print(f"PYFLAKES_GATE_BLOCKED: path escapes repository: {raw}", file=sys.stderr)
            return 2
        if path.is_dir():
            targets.extend(str(item) for item in sorted(path.rglob("*.py")))
        elif path.is_file() and path.suffix == ".py":
            targets.append(str(path))
        else:
            print(f"PYFLAKES_GATE_BLOCKED: missing/non-Python path: {raw}", file=sys.stderr)
            return 2
    if not targets:
        print("PYFLAKES_GATE_BLOCKED: no Python files were selected", file=sys.stderr)
        return 2

    result = _run_pyflakes(targets)
    if result.stdout:
        sys.stdout.write(result.stdout)
    if result.stderr:
        sys.stderr.write(result.stderr)
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())