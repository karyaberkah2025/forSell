"""Proof bridge for the exact-arithmetic subset of the PBE DSL.

Finite examples and held-out validation do not prove general correctness. This
module provides a separate, explicit route: compare a synthesized PBE program
with a user-supplied symbolic specification and ask Lean 4 + Mathlib to prove
the resulting polynomial identity over Q. Only integer constants, numeric
fields, and add/sub/mul/neg are admitted because those operations preserve the
exact polynomial semantics used by the Lean backend.
"""
from __future__ import annotations

from typing import Any

from engine.pbe import Expr


class PBEFormalProofError(ValueError):
    """The PBE program is outside the exact polynomial proof subset."""


def _to_polynomial_ast(
    expression: Expr,
    field_names: dict[tuple[str, ...], str],
    *,
    depth: int = 0,
    nodes: list[int] | None = None,
) -> dict[str, Any]:
    if nodes is None:
        nodes = [0]
    nodes[0] += 1
    if nodes[0] > 256 or depth > 64:
        raise PBEFormalProofError("PBE expression exceeds formal proof depth or node budget")
    if type(expression) is not Expr or type(expression.op) is not str:
        raise PBEFormalProofError("formal proof requires a valid PBE Expr tree")

    op = expression.op
    if op == "field":
        if (
            expression.args
            or type(expression.value) is not tuple
            or not expression.value
            or any(type(part) is not str or not part for part in expression.value)
        ):
            raise PBEFormalProofError("malformed PBE field expression")
        path = expression.value
        if path not in field_names:
            field_names[path] = f"forsell_field_{len(field_names)}"
        return {"op": "var", "name": field_names[path]}

    if op == "const":
        if expression.args or type(expression.value) is not int:
            raise PBEFormalProofError(
                "formal polynomial proof admits integer constants only"
            )
        return {"op": "const", "value": expression.value}

    arity = {"neg": 1, "add": 2, "sub": 2, "mul": 2}.get(op)
    if arity is None or len(expression.args) != arity:
        raise PBEFormalProofError(
            "formal polynomial proof supports only add, sub, mul, neg, field, and integer const"
        )
    return {
        "op": op,
        "args": [
            _to_polynomial_ast(child, field_names, depth=depth + 1, nodes=nodes)
            for child in expression.args
        ],
    }



def to_polynomial_ast(
    expression: Expr,
    field_names: dict[tuple[str, ...], str] | None = None,
) -> dict[str, Any]:
    """Convert one supported PBE expression to the shared exact polynomial AST.

    Pass the same field_names mapping for multiple expressions so matching
    input paths receive the same symbolic variable in both ASTs.
    """
    if field_names is None:
        field_names = {}
    if type(field_names) is not dict:
        raise TypeError("field_names must be an exact dict")
    return _to_polynomial_ast(expression, field_names)



def prove_pbe_equivalence(
    program: Expr,
    specification: Expr,
    *,
    backend: Any = None,
) -> dict[str, Any]:
    """Ask Lean's kernel to prove a PBE program equivalent to a symbolic specification.

    This proves equivalence for all rational assignments to the referenced
    fields, not merely the finite training/validation rows. It does not prove
    that the supplied specification models the real-world problem.
    """
    from engine.exact_math import Lean4MathlibBackend

    fields: dict[tuple[str, ...], str] = {}
    program_ast = _to_polynomial_ast(program, fields)
    specification_ast = _to_polynomial_ast(specification, fields)
    prover = backend if backend is not None else Lean4MathlibBackend()
    proof = prover.verify(program_ast, specification_ast)
    return {
        "schema": "FORESELL-PBE-FORMAL-EQUIVALENCE-1",
        "backend": proof.get("backend", "unknown"),
        "status": proof.get("status", "backend_error"),
        "proved": proof.get("proved") is True,
        "source_digest": proof.get("source_digest"),
        "field_bindings": {
            ".".join(path): name for path, name in sorted(fields.items())
        },
        "proof": proof,
        "verification_scope": (
            "Lean kernel proof of polynomial equivalence over Q; this implies equivalence for "
            "integer-valued inputs under exact integer semantics, but does not certify Python "
            "binary-float execution. The user-supplied specification remains a separate obligation."
        ),
    }
