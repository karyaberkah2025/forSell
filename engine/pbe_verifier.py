"""Independent reference interpreter for the bounded PBE DSL.

This module deliberately does not import or call engine.pbe.evaluate. It is a
separate execution path used to check synthesized expressions on held-out data.
"""
from __future__ import annotations

import json
import math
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
        "reverse", "unique", "lower", "upper", "strip", "mean", "median", "variance", "stdev",
    }
    binary = {
        "add", "sub", "mul", "floordiv", "mod", "eq", "lt", "gt",
        "and", "or", "concat", "contains", "starts_with", "div", "quantile",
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
    if op in ("add", "sub", "mul", "div"):
        if any(type(value) not in (int, float) for value in values):
            raise TypeError(op + " requires numbers")
        if op == "div" and values[1] == 0:
            raise TypeError("div requires a nonzero divisor")
        if op == "add":
            result = values[0] + values[1]
        elif op == "sub":
            result = values[0] - values[1]
        elif op == "mul":
            result = values[0] * values[1]
        else:
            result = values[0] / values[1]
        if type(result) is float and not math.isfinite(result):
            raise ArithmeticError("numeric result is not finite")
        return result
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
    if op == "quantile":
        data, probability = values
        if (type(data) is not list or not data
                or any(type(item) not in (int, float) or not math.isfinite(float(item)) for item in data)
                or type(probability) not in (int, float)
                or not math.isfinite(float(probability)) or not 0 <= probability <= 1):
            raise TypeError("quantile requires a finite numeric list and probability in [0, 1]")
        ordered = sorted(float(item) for item in data)
        position = (len(ordered) - 1) * float(probability)
        lower, upper = math.floor(position), math.ceil(position)
        if lower == upper:
            return ordered[lower]
        fraction = position - lower
        left, right = ordered[lower], ordered[upper]
        if left < 0 < right:
            result = left * (1.0 - fraction) + right * fraction
        else:
            result = left + (right - left) * fraction
        if not math.isfinite(result):
            raise ArithmeticError("quantile interpolation produced a non-finite result")
        return result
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
        result = sum(value)
        if type(result) is float and not math.isfinite(result):
            raise ArithmeticError("numeric result is not finite")
        return result
    if op in ("mean", "median", "variance", "stdev"):
        if (type(value) is not list or not value
                or any(type(item) not in (int, float) or not math.isfinite(float(item)) for item in value)):
            raise TypeError(op + " requires a non-empty finite numeric list")
        numbers = [float(item) for item in value]
        scale = max(abs(item) for item in numbers)
        average = (
            0.0 if scale == 0.0
            else scale * (math.fsum(item / scale for item in numbers) / len(numbers))
        )
        if not math.isfinite(average):
            raise ArithmeticError("mean calculation produced a non-finite result")
        if op == "mean":
            return average
        if op == "median":
            ordered = sorted(numbers)
            middle = len(ordered) // 2
            if len(ordered) % 2:
                return ordered[middle]
            left, right = ordered[middle - 1], ordered[middle]
            median = left / 2.0 + right / 2.0 if left < 0 < right else left + (right - left) / 2.0
            if not math.isfinite(median):
                raise ArithmeticError("median calculation produced a non-finite result")
            return median
        if len(numbers) < 2:
            raise TypeError(op + " requires at least two values")
        try:
            variance = math.fsum((item - average) ** 2 for item in numbers) / (len(numbers) - 1)
        except OverflowError as exc:
            raise ArithmeticError("variance exceeds the finite numeric range") from exc
        if not math.isfinite(variance):
            raise ArithmeticError("variance calculation produced a non-finite result")
        deviation = math.sqrt(variance)
        if not math.isfinite(deviation):
            raise ArithmeticError("standard deviation produced a non-finite result")
        return variance if op == "variance" else deviation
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
    from itertools import islice
    from engine.pbe import (
        MAX_EXAMPLES_PER_SPLIT, MAX_EXAMPLE_BYTES, MAX_TOTAL_EXAMPLE_BYTES,
    )

    # Bound consumption before evaluation. A caller may supply a generator;
    # never tuple() an untrusted or infinite iterable.
    iterator = iter(examples)
    bounded = tuple(islice(iterator, MAX_EXAMPLES_PER_SPLIT + 1))
    if len(bounded) > MAX_EXAMPLES_PER_SPLIT:
        raise ValueError(
            f"verification set must contain at most {MAX_EXAMPLES_PER_SPLIT} examples"
        )
    aggregate_bytes = 0
    for index, example in enumerate(bounded):
        if type(example) is not Example or type(example.input) is not dict:
            continue
        try:
            encoded = _canonical({"input": example.input, "output": example.output}).encode("utf-8")
        except (TypeError, ValueError, RecursionError) as exc:
            raise ValueError(f"verification example {index} is not finite JSON data") from exc
        if len(encoded) > MAX_EXAMPLE_BYTES:
            raise ValueError(f"verification example {index} exceeds the 256 KiB size budget")
        aggregate_bytes += len(encoded)
        if aggregate_bytes > MAX_TOTAL_EXAMPLE_BYTES:
            raise ValueError("verification examples exceed the 8 MiB aggregate size budget")
    failures = []
    for index, example in enumerate(bounded):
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
