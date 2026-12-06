"""Independent reference interpreter for the bounded PBE DSL.

This module deliberately does not import or call engine.pbe.evaluate. It is a
separate execution path used to check synthesized expressions on held-out data.
"""
from __future__ import annotations

import json
from typing import Any, Iterable

from engine.pbe import Example, Expr


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False)


def _field(record: dict[str, Any], path: tuple[str, ...]) -> Any:
    if not path or any(type(part) is not str or not part for part in path):
        raise ValueError("field path must contain non-empty string components")
    current: Any = record
    for part in path:
        if type(current) is not dict or part not in current:
            raise KeyError(".".join(path))
        current = current[part]
    return current


def reference_evaluate(expression: Expr, record: dict[str, Any]) -> Any:
    """Evaluate a validated DSL AST using an implementation separate from search."""
    if type(expression) is not Expr or type(record) is not dict:
        raise TypeError("expected Expr and dict input")
    unary = {
        "abs", "neg", "not", "len", "sum", "min", "max", "sorted",
        "reverse", "unique", "lower", "upper", "strip",
    }
    binary = {
        "add", "sub", "mul", "floordiv", "mod", "eq", "lt", "gt",
        "and", "or", "concat", "contains", "starts_with",
    }
    if expression.op == "field":
        if expression.args or type(expression.value) is not tuple:
            raise ValueError("malformed field expression")
        return _field(record, expression.value)
    if expression.op == "const":
        if expression.args:
            raise ValueError("malformed constant expression")
        _canonical(expression.value)
        return expression.value
    if expression.op == "if":
        if len(expression.args) != 3:
            raise ValueError("if requires three arguments")
        condition = reference_evaluate(expression.args[0], record)
        if type(condition) is not bool:
            raise TypeError("if condition must be boolean")
        selected = expression.args[1] if condition else expression.args[2]
        return reference_evaluate(selected, record)
    if expression.op in unary:
        if len(expression.args) != 1:
            raise ValueError(f"{expression.op} requires one argument")
    elif expression.op in binary:
        if len(expression.args) != 2:
            raise ValueError(f"{expression.op} requires two arguments")
    else:
        raise ValueError("unsupported DSL operation: " + str(expression.op))

    values = [reference_evaluate(child, record) for child in expression.args]
    op = expression.op
    if op in ("add", "sub", "mul"):
        if any(type(value) not in (int, float) for value in values):
            raise TypeError(op + " requires numbers")
        if op == "add":
            return values[0] + values[1]
        if op == "sub":
            return values[0] - values[1]
        return values[0] * values[1]
    if op in ("floordiv", "mod"):
        if any(type(value) is not int for value in values) or values[1] == 0:
            raise TypeError(op + " requires integers and a nonzero divisor")
        return values[0] // values[1] if op == "floordiv" else values[0] % values[1]
    if op == "eq":
        return type(values[0]) is type(values[1]) and values[0] == values[1]
    if op in ("lt", "gt"):
        if (type(values[0]) is not type(values[1]) or
                type(values[0]) not in (int, float, str)):
            raise TypeError("ordered comparison requires matching number or string types")
        return values[0] < values[1] if op == "lt" else values[0] > values[1]
    if op in ("and", "or"):
        if any(type(value) is not bool for value in values):
            raise TypeError("boolean operator requires booleans")
        return values[0] and values[1] if op == "and" else values[0] or values[1]
    if op == "not":
        if type(values[0]) is not bool:
            raise TypeError("not requires a boolean")
        return not values[0]
    if op == "concat":
        if any(type(value) is not str for value in values):
            raise TypeError("concat requires strings")
        return values[0] + values[1]
    if op == "contains":
        if any(type(value) is not str for value in values):
            raise TypeError("contains requires strings")
        return values[1] in values[0]
    if op == "starts_with":
        if any(type(value) is not str for value in values):
            raise TypeError("starts_with requires strings")
        return values[0].startswith(values[1])
    value = values[0]
    if op == "len":
        if type(value) not in (str, list, dict):
            raise TypeError("len requires a string, list, or record")
        return len(value)
    if op == "sum":
        if type(value) is not list or any(type(item) not in (int, float) for item in value):
            raise TypeError("sum requires a numeric list")
        return sum(value)
    if op in ("min", "max"):
        if type(value) not in (list, str) or not value:
            raise TypeError(op + " requires a non-empty list or string")
        if type(value) is list and any(type(item) is not type(value[0]) for item in value):
            raise TypeError(op + " requires homogeneous list values")
        return min(value) if op == "min" else max(value)
    if op == "sorted":
        if type(value) is not list:
            raise TypeError("sorted requires a list")
        return sorted(value)
    if op == "reverse":
        if type(value) not in (list, str):
            raise TypeError("reverse requires a list or string")
        return value[::-1]
    if op == "unique":
        if type(value) is not list:
            raise TypeError("unique requires a list")
        result = []
        seen: set[str] = set()
        for item in value:
            key = _canonical(item)
            if key not in seen:
                seen.add(key)
                result.append(item)
        return result
    if op in ("lower", "upper", "strip"):
        if type(value) is not str:
            raise TypeError(op + " requires a string")
        return value.lower() if op == "lower" else value.upper() if op == "upper" else value.strip()
    if op == "abs":
        if type(value) not in (int, float):
            raise TypeError("abs requires a number")
        return abs(value)
    if op == "neg":
        if type(value) not in (int, float):
            raise TypeError("neg requires a number")
        return -value
    raise ValueError("unsupported DSL operation: " + op)


def verify_program(program: Expr, examples: Iterable[Example]) -> tuple[int, ...]:
    """Return indices of examples not satisfied by the reference interpreter."""
    failures = []
    for index, example in enumerate(tuple(examples)):
        try:
            if type(example) is not Example or type(example.input) is not dict:
                raise TypeError("invalid verification example")
            actual = _canonical(reference_evaluate(program, example.input))
            expected = _canonical(example.output)
        except (ArithmeticError, KeyError, TypeError, ValueError, RecursionError):
            failures.append(index)
            continue
        if actual != expected:
            failures.append(index)
    return tuple(failures)
