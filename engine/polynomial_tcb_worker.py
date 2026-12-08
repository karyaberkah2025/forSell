"""Standalone exact polynomial normalizer for aSelf Lane P.

This file is both importable by the host verifier and executable as an immutable
Lane P worker source. It deliberately depends only on the Python standard library.
The worker accepts a bounded polynomial AST, never source code or shell commands.
"""
from __future__ import annotations

from fractions import Fraction
import hashlib
import json
import re
from typing import Any

MAX_EXPRESSION_DEPTH = 64
MAX_EXPRESSION_NODES = 512
MAX_RATIONAL_BITS = 13_000
MAX_POLYNOMIAL_TERMS = 4_096
MAX_POLYNOMIAL_DEGREE = 128
MAX_POLYNOMIAL_COEFFICIENT_BITS = 8_192
MAX_POLYNOMIAL_MULTIPLICATIONS = 1_000_000
_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}", re.ASCII)


class ExactPolynomialError(ValueError):
    """A bounded exact-polynomial input or normalization failure."""


_Monomial = tuple[tuple[str, int], ...]
_Polynomial = dict[_Monomial, Fraction]
_ONE_MONOMIAL: _Monomial = ()


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8", "strict")


def _parse_fraction(value: Any) -> Fraction:
    if type(value) is int:
        result = Fraction(value, 1)
    elif type(value) is str and value and len(value) <= 13_000:
        try:
            result = Fraction(value)
        except (ValueError, ZeroDivisionError, OverflowError) as exc:
            raise ExactPolynomialError("rational constants must be integer, decimal, or p/q strings") from exc
    else:
        raise ExactPolynomialError("rational constants must be integers or exact numeric strings")
    if (result.numerator.bit_length() > MAX_RATIONAL_BITS
            or result.denominator.bit_length() > MAX_RATIONAL_BITS):
        raise ExactPolynomialError("rational value exceeds the configured bit budget")
    return result


def _validate_node(node: Any, *, depth: int = 0, counter: list[int] | None = None):
    if counter is None:
        counter = [0]
    counter[0] += 1
    if depth > MAX_EXPRESSION_DEPTH or counter[0] > MAX_EXPRESSION_NODES:
        raise ExactPolynomialError("expression exceeds its depth or node budget")
    if type(node) is not dict or type(node.get("op")) is not str:
        raise ExactPolynomialError("expression nodes must be objects with a string op")
    operation = node["op"]
    if operation == "const":
        if set(node) != {"op", "value"}:
            raise ExactPolynomialError("const nodes require exactly op and value")
        return "const", _parse_fraction(node["value"]), ()
    if operation == "var":
        if set(node) != {"op", "name"}:
            raise ExactPolynomialError("var nodes require exactly op and name")
        name = node["name"]
        if type(name) is not str or _NAME_RE.fullmatch(name) is None:
            raise ExactPolynomialError("variable names are malformed")
        return "var", name, ()
    if operation not in {"add", "sub", "mul", "neg"}:
        raise ExactPolynomialError("unsupported operation in Lane P polynomial grammar")
    if set(node) != {"op", "args"} or type(node["args"]) is not list:
        raise ExactPolynomialError(operation + " nodes require an args array")
    args = tuple(
        _validate_node(item, depth=depth + 1, counter=counter)
        for item in node["args"]
    )
    required = 1 if operation == "neg" else 2
    if len(args) != required:
        raise ExactPolynomialError(operation + " requires exactly " + str(required) + " arguments")
    return operation, None, args


def _check_poly(poly: _Polynomial) -> _Polynomial:
    cleaned = {monomial: coefficient for monomial, coefficient in poly.items() if coefficient}
    if len(cleaned) > MAX_POLYNOMIAL_TERMS:
        raise ExactPolynomialError("polynomial exceeds the term budget")
    for monomial, coefficient in cleaned.items():
        if sum(exponent for _, exponent in monomial) > MAX_POLYNOMIAL_DEGREE:
            raise ExactPolynomialError("polynomial exceeds the total-degree budget")
        if (coefficient.numerator.bit_length() > MAX_RATIONAL_BITS
                or coefficient.denominator.bit_length() > MAX_RATIONAL_BITS):
            raise ExactPolynomialError("polynomial coefficient exceeds rational bit budget")
        if (coefficient.numerator.bit_length() > MAX_POLYNOMIAL_COEFFICIENT_BITS
                or coefficient.denominator.bit_length() > MAX_POLYNOMIAL_COEFFICIENT_BITS):
            raise ExactPolynomialError("polynomial coefficient exceeds coefficient bit budget")
    return cleaned


def _poly_add(left: _Polynomial, right: _Polynomial, sign: int = 1) -> _Polynomial:
    result = dict(left)
    for monomial, coefficient in right.items():
        result[monomial] = result.get(monomial, Fraction(0)) + sign * coefficient
    return _check_poly(result)


def _monomial_multiply(left: _Monomial, right: _Monomial) -> _Monomial:
    powers: dict[str, int] = {}
    for name, exponent in left + right:
        powers[name] = powers.get(name, 0) + exponent
    return tuple(sorted((name, exponent) for name, exponent in powers.items() if exponent))


def _poly_multiply(left: _Polynomial, right: _Polynomial, counter: list[int]) -> _Polynomial:
    if len(left) * len(right) + counter[0] > MAX_POLYNOMIAL_MULTIPLICATIONS:
        raise ExactPolynomialError("polynomial multiplication exceeds its operation budget")
    counter[0] += len(left) * len(right)
    result: _Polynomial = {}
    for left_monomial, left_coefficient in left.items():
        for right_monomial, right_coefficient in right.items():
            monomial = _monomial_multiply(left_monomial, right_monomial)
            result[monomial] = (
                result.get(monomial, Fraction(0)) + left_coefficient * right_coefficient
            )
    return _check_poly(result)


def _poly_from_node(node: tuple[str, Any, tuple[Any, ...]], counter: list[int]) -> _Polynomial:
    operation, value, args = node
    if operation == "const":
        return {_ONE_MONOMIAL: value} if value else {}
    if operation == "var":
        return {((value, 1),): Fraction(1)}
    if operation == "neg":
        return _check_poly({
            monomial: -coefficient
            for monomial, coefficient in _poly_from_node(args[0], counter).items()
        })
    left = _poly_from_node(args[0], counter)
    right = _poly_from_node(args[1], counter)
    if operation == "add":
        return _poly_add(left, right)
    if operation == "sub":
        return _poly_add(left, right, -1)
    if operation == "mul":
        return _poly_multiply(left, right, counter)
    raise ExactPolynomialError("unsupported polynomial operation")


def _poly_terms(poly: _Polynomial) -> list[dict[str, Any]]:
    return [
        {
            "monomial": [[name, exponent] for name, exponent in monomial],
            "numerator": str(poly[monomial].numerator),
            "denominator": str(poly[monomial].denominator),
        }
        for monomial in sorted(poly)
    ]


def normalize_pair(left: Any, right: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    left_node = _validate_node(left)
    right_node = _validate_node(right)
    counter = [0]
    return (
        _poly_terms(_poly_from_node(left_node, counter)),
        _poly_terms(_poly_from_node(right_node, counter)),
    )


def create_polynomial_identity_certificate(left: Any, right: Any) -> dict[str, Any]:
    left_terms, right_terms = normalize_pair(left, right)
    payload = {"left_terms": left_terms, "right_terms": right_terms}
    digest = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
    identity = left_terms == right_terms
    return {
        "schema": "FORESELL-POLYNOMIAL-IDENTITY-CERTIFICATE-1",
        "certificate_kind": "canonical_polynomial_normalization_over_Q",
        "coefficient_domain": "Q",
        "left_terms": left_terms,
        "right_terms": right_terms,
        "normalization_digest": digest,
        "identity": identity,
        "status": "proved_by_exact_normalization" if identity else "not_proved",
        "verification_scope": (
            "polynomial identity over the rational field Q; not a proof of empirical, "
            "physical, biomedical, or analytic claims"
        ),
    }


def verify_polynomial_identity_certificate(left: Any, right: Any, certificate: Any) -> bool:
    if type(certificate) is not dict:
        return False
    try:
        expected = create_polynomial_identity_certificate(left, right)
    except (ExactPolynomialError, TypeError, ValueError, RecursionError):
        return False
    return certificate == expected and expected["identity"] is True


def _lane_p_main(payload: Any) -> dict[str, Any]:
    if type(payload) is not dict or set(payload) != {"left", "right"}:
        raise ExactPolynomialError("Lane P input must contain exactly left and right ASTs")
    return create_polynomial_identity_certificate(payload["left"], payload["right"])


if __name__ == "__main__":
    try:
        if "FRONTIER_INPUT" not in globals():
            raise ExactPolynomialError("trusted Lane P bootstrap did not bind the sealed input")
        print(json.dumps(
            _lane_p_main(globals()["FRONTIER_INPUT"]),
            ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False,
        ))
    except Exception as exc:
        print(json.dumps({
            "worker_error": type(exc).__name__,
            "message": str(exc)[:1000],
        }, sort_keys=True, separators=(",", ":"), allow_nan=False))
        raise
