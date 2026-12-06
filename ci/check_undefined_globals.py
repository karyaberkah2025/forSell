"""Small stdlib-only guard for unbound global references in repository Python.

This catches simple F821-style failures (including an unbound ``unit_name`` in a
function) without third-party tooling. It intentionally does not claim to be a
full pyflakes replacement: dynamic exec/globals patterns need dedicated review.
"""
from __future__ import annotations

import argparse
import builtins
import symtable
from pathlib import Path

_SPECIAL_GLOBALS = {
    "__annotations__", "__builtins__", "__cached__", "__doc__", "__file__",
    "__loader__", "__name__", "__package__", "__path__", "__spec__",
}
_BUILTINS = set(dir(builtins)) | _SPECIAL_GLOBALS


def find_unbound_globals(source: str, filename: str = "<source>") -> list[tuple[str, str, int]]:
    """Return (scope_name, identifier, scope_line) for unresolved global reads."""
    module = symtable.symtable(source, filename, "exec")
    module_bound = {
        symbol.get_name()
        for symbol in module.get_symbols()
        if symbol.is_assigned() or symbol.is_imported()
    }
    findings: list[tuple[str, str, int]] = []

    def visit(table: symtable.SymbolTable) -> None:
        for symbol in table.get_symbols():
            if (
                symbol.is_global()
                and symbol.is_referenced()
                and not symbol.is_assigned()
                and symbol.get_name() not in module_bound
                and symbol.get_name() not in _BUILTINS
            ):
                findings.append((table.get_name(), symbol.get_name(), table.get_lineno()))
        for child in table.get_children():
            visit(child)

    visit(module)
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", type=Path)
    args = parser.parse_args(argv)
    failed = False
    paths: list[Path] = []
    for item in args.paths:
        if item.is_dir():
            paths.extend(sorted(item.rglob("*.py")))
        else:
            paths.append(item)
    for path in paths:
        try:
            findings = find_unbound_globals(path.read_text(encoding="utf-8"), str(path))
        except (OSError, SyntaxError, UnicodeError) as exc:
            print(f"ERROR {path}: {type(exc).__name__}: {exc}")
            failed = True
            continue
        for scope, name, line in findings:
            print(f"F821-like {path}:{line}: {scope}: undefined global name {name!r}")
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())