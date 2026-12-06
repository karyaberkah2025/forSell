#!/usr/bin/env python3
"""Gagalkan CI jika ada fungsi/kelas yang didefinisikan dua kali pada scope yang sama.

Python membiarkan definisi kedua menimpa yang pertama tanpa peringatan. Pada kode
keamanan, itu bisa membuat versi yang lebih ketat 'hilang' diam-diam, atau membuat
tes menguji definisi yang bukan dipakai saat runtime.

Pemakaian: check_dup_defs.py ci/aeda_supervisor_gate.py [file lain ...]
Exit 0 = bersih, 1 = ada duplikat.
"""
from __future__ import annotations

import ast
import sys

SKIP_DECORATORS = {"overload", "setter", "getter", "deleter"}


def _deco_names(node):
    names = set()
    for d in node.decorator_list:
        d = d.func if isinstance(d, ast.Call) else d
        names.add(getattr(d, "id", None) or getattr(d, "attr", None))
    return names


def find_dups(source: str) -> list[tuple[str, int, int]]:
    out: list[tuple[str, int, int]] = []

    def scan(body, scope):
        seen: dict[str, int] = {}
        for n in body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if n.name != "_" and not (_deco_names(n) & SKIP_DECORATORS):
                    if n.name in seen:
                        out.append((scope + n.name, seen[n.name], n.lineno))
                    seen[n.name] = n.lineno
                if isinstance(n, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    nested_scope = scope + n.name + ("." if isinstance(n, ast.ClassDef) else ".<locals>.")
                    scan(n.body, nested_scope)

    scan(ast.parse(source).body, "")
    return out


def main(paths: list[str]) -> int:
    bad = 0
    for p in paths:
        with open(p, encoding="utf-8") as stream:
            source = stream.read()
        for name, first, second in find_dups(source):
            print(f"{p}: '{name}' didefinisikan ulang (baris {first} dan {second})")
            bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))