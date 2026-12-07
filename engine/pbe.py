"""Bounded, typed-by-execution program synthesis from input/output examples.

The synthesizer searches a side-effect-free expression DSL. It does not execute
Python source, memorize rows, or claim completeness outside its declared grammar
and cost bound. Validation examples are held out from grammar constant discovery
and candidate generation; they are used only to reject overfitting candidates.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import math
from typing import Any, Iterable
from itertools import islice


MAX_EXAMPLES_PER_SPLIT = 2_000
MAX_EXAMPLE_BYTES = 256 * 1024
MAX_TOTAL_EXAMPLE_BYTES = 8 * 1024 * 1024
MAX_SYNTHESIS_EXAMPLE_EVALUATIONS = 5_000_000


class SynthesisError(ValueError):
    """Invalid synthesis request or unsupported example value."""


@dataclass(frozen=True, slots=True)
class Example:
    input: dict[str, Any]
    output: Any


@dataclass(frozen=True, slots=True)
class Expr:
    op: str
    args: tuple["Expr", ...] = ()
    value: Any = None


@dataclass(frozen=True, slots=True)
class SynthesisResult:
    program: Expr | None
    cost: int | None
    explored_candidates: int
    training_examples: int
    validation_examples: int
    verified: bool
    counterexamples: tuple[int, ...]
    reason: str
    held_out_passed: bool = False


@dataclass(frozen=True, slots=True)
class SynthesisConfig:
    max_cost: int = 6
    max_candidates: int = 30000
    max_per_training_signature: int = 8

    def __post_init__(self) -> None:
        if type(self.max_cost) is not int or not 1 <= self.max_cost <= 12:
            raise ValueError("max_cost must be an integer in [1, 12]")
        if type(self.max_candidates) is not int or not 1 <= self.max_candidates <= 250000:
            raise ValueError("max_candidates must be an integer in [1, 250000]")
        if (type(self.max_per_training_signature) is not int or
                not 1 <= self.max_per_training_signature <= 64):
            raise ValueError("max_per_training_signature must be in [1, 64]")


def _canonical(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise SynthesisError("examples must contain JSON-compatible finite values") from exc


def _field_paths(value: Any, prefix: tuple[str, ...] = ()) -> Iterable[tuple[str, ...]]:
    if type(value) is dict:
        for key in sorted(value):
            if type(key) is not str:
                continue
            path = prefix + (key,)
            yield path
            yield from _field_paths(value[key], path)


def _scalar_leaves(value: Any) -> Iterable[Any]:
    if type(value) is dict:
        for key in sorted(value):
            yield from _scalar_leaves(value[key])
    elif type(value) is list:
        for item in value:
            yield from _scalar_leaves(item)
    elif value is None or type(value) in (bool, int, float, str):
        yield value


def _get_field(record: dict[str, Any], path: tuple[str, ...]) -> Any:
    current: Any = record
    for key in path:
        if type(current) is not dict or key not in current:
            raise KeyError(".".join(path))
        current = current[key]
    return current


def evaluate(expr: Expr, record: dict[str, Any]) -> Any:
    """Interpret one structurally valid DSL expression without eval() or side effects."""
    if type(expr) is not Expr or type(record) is not dict:
        raise TypeError("expected Expr and dict input")
    op = expr.op
    if type(op) is not str:
        raise SynthesisError("DSL operation must be a string")
    unary = {"abs", "neg", "not", "len", "sum", "min", "max",
             "sorted", "reverse", "unique", "lower", "upper", "strip", "mean", "median", "variance", "stdev"}
    binary = {"add", "sub", "mul", "floordiv", "mod", "eq", "lt", "gt",
              "and", "or", "concat", "contains", "starts_with", "div", "quantile"}
    if op == "field":
        if expr.args or type(expr.value) is not tuple or not expr.value or any(
                type(part) is not str or not part for part in expr.value):
            raise SynthesisError("malformed field expression")
        return _get_field(record, expr.value)
    if op == "const":
        if expr.args:
            raise SynthesisError("constant expression cannot have arguments")
        _canonical(expr.value)
        return expr.value
    if op == "if":
        if len(expr.args) != 3:
            raise SynthesisError("if requires exactly three arguments")
        condition = evaluate(expr.args[0], record)
        if type(condition) is not bool:
            raise TypeError("if condition must be boolean")
        return evaluate(expr.args[1] if condition else expr.args[2], record)
    if op in unary:
        if len(expr.args) != 1:
            raise SynthesisError(op + " requires exactly one argument")
    elif op in binary:
        if len(expr.args) != 2:
            raise SynthesisError(op + " requires exactly two arguments")
    else:
        raise SynthesisError("unknown DSL operation: " + op)
    values = [evaluate(arg, record) for arg in expr.args]

    if op == "add":
        if type(values[0]) not in (int, float) or type(values[1]) not in (int, float):
            raise TypeError("add requires numbers")
        result = values[0] + values[1]
        if type(result) is float and not math.isfinite(result):
            raise ArithmeticError("numeric result is not finite")
        return result
    if op == "sub":
        if type(values[0]) not in (int, float) or type(values[1]) not in (int, float):
            raise TypeError("sub requires numbers")
        result = values[0] - values[1]
        if type(result) is float and not math.isfinite(result):
            raise ArithmeticError("numeric result is not finite")
        return result
    if op == "mul":
        if type(values[0]) not in (int, float) or type(values[1]) not in (int, float):
            raise TypeError("mul requires numbers")
        result = values[0] * values[1]
        if type(result) is float and not math.isfinite(result):
            raise ArithmeticError("numeric result is not finite")
        return result
    if op == "div":
        if (type(values[0]) not in (int, float) or type(values[1]) not in (int, float)
                or values[1] == 0):
            raise TypeError("div requires numbers and a nonzero divisor")
        result = values[0] / values[1]
        if not math.isfinite(result):
            raise ArithmeticError("numeric result is not finite")
        return result
    if op == "floordiv":
        if type(values[0]) is not int or type(values[1]) is not int or values[1] == 0:
            raise TypeError("floordiv requires integers and nonzero divisor")
        return values[0] // values[1]
    if op == "mod":
        if type(values[0]) is not int or type(values[1]) is not int or values[1] == 0:
            raise TypeError("mod requires integers and nonzero divisor")
        return values[0] % values[1]
    if op == "eq":
        return type(values[0]) is type(values[1]) and values[0] == values[1]
    if op in ("lt", "gt"):
        if type(values[0]) is not type(values[1]) or type(values[0]) not in (int, float, str):
            raise TypeError("ordered comparison requires matching numeric or string types")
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
        if type(values[0]) is not bool or type(values[1]) is not bool:
            raise TypeError("boolean operator requires booleans")
        return values[0] and values[1] if op == "and" else values[0] or values[1]
    if op == "not":
        if type(values[0]) is not bool:
            raise TypeError("not requires a boolean")
        return not values[0]
    if op == "concat":
        if type(values[0]) is not str or type(values[1]) is not str:
            raise TypeError("concat requires strings")
        return values[0] + values[1]
    if op == "contains":
        if type(values[0]) is not str or type(values[1]) is not str:
            raise TypeError("contains requires strings")
        return values[1] in values[0]
    if op == "starts_with":
        if type(values[0]) is not str or type(values[1]) is not str:
            raise TypeError("starts_with requires strings")
        return values[0].startswith(values[1])
    if op == "len":
        if type(values[0]) not in (str, list, dict):
            raise TypeError("len requires a string, list, or record")
        return len(values[0])
    if op == "sum":
        if type(values[0]) is not list or any(type(x) not in (int, float) for x in values[0]):
            raise TypeError("sum requires a numeric list")
        result = sum(values[0])
        if type(result) is float and not math.isfinite(result):
            raise ArithmeticError("numeric result is not finite")
        return result
    if op in ("mean", "median", "variance", "stdev"):
        data = values[0]
        if (type(data) is not list or not data
                or any(type(item) not in (int, float) or not math.isfinite(float(item)) for item in data)):
            raise TypeError(op + " requires a non-empty finite numeric list")
        numbers = [float(item) for item in data]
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
        if type(values[0]) not in (list, str) or not values[0]:
            raise TypeError(op + " requires a non-empty list or string")
        if type(values[0]) is list and any(type(x) is not type(values[0][0]) for x in values[0]):
            raise TypeError(op + " requires homogeneous list values")
        return min(values[0]) if op == "min" else max(values[0])
    if op == "sorted":
        if type(values[0]) is not list:
            raise TypeError("sorted requires a list")
        return sorted(values[0])
    if op == "reverse":
        if type(values[0]) not in (list, str):
            raise TypeError("reverse requires a list or string")
        return values[0][::-1]
    if op == "unique":
        if type(values[0]) is not list:
            raise TypeError("unique requires a list")
        seen: set[str] = set()
        result = []
        for item in values[0]:
            key = _canonical(item)
            if key not in seen:
                seen.add(key)
                result.append(item)
        return result
    if op in ("lower", "upper", "strip"):
        if type(values[0]) is not str:
            raise TypeError(op + " requires a string")
        return values[0].lower() if op == "lower" else (
            values[0].upper() if op == "upper" else values[0].strip()
        )
    if op == "abs":
        if type(values[0]) not in (int, float):
            raise TypeError("abs requires a number")
        return abs(values[0])
    if op == "neg":
        if type(values[0]) not in (int, float):
            raise TypeError("neg requires a number")
        return -values[0]
    raise SynthesisError("unknown DSL operation: " + op)


def render(expr: Expr) -> str:
    """Render only structurally valid DSL expressions."""
    if type(expr) is not Expr or type(expr.op) is not str:
        raise SynthesisError("expected a valid DSL expression")
    unary = {"abs", "neg", "not", "len", "sum", "min", "max",
             "sorted", "reverse", "unique", "lower", "upper", "strip", "mean", "median", "variance", "stdev"}
    binary = {"add", "sub", "mul", "floordiv", "mod", "eq", "lt", "gt",
              "and", "or", "concat", "contains", "starts_with", "div", "quantile"}
    if expr.op == "field":
        if expr.args or type(expr.value) is not tuple or not expr.value or any(
                type(part) is not str or not part for part in expr.value):
            raise SynthesisError("malformed field expression")
        return ".".join(expr.value)
    if expr.op == "const":
        if expr.args:
            raise SynthesisError("constant expression cannot have arguments")
        _canonical(expr.value)
        return repr(expr.value)
    if expr.op == "if":
        if len(expr.args) != 3:
            raise SynthesisError("if requires exactly three arguments")
        return f"if({render(expr.args[0])}, {render(expr.args[1])}, {render(expr.args[2])})"
    if expr.op in unary:
        if len(expr.args) != 1:
            raise SynthesisError(expr.op + " requires exactly one argument")
    elif expr.op in binary:
        if len(expr.args) != 2:
            raise SynthesisError(expr.op + " requires exactly two arguments")
    else:
        raise SynthesisError("unknown DSL operation: " + expr.op)
    return f"{expr.op}(" + ", ".join(render(arg) for arg in expr.args) + ")"


def _apply_examples(expr: Expr, examples: tuple[Example, ...]) -> tuple[str, ...] | None:
    outputs = []
    try:
        for example in examples:
            value = evaluate(expr, example.input)
            outputs.append(_canonical(value))
    except (ArithmeticError, KeyError, TypeError, ValueError, SynthesisError):
        return None
    return tuple(outputs)


def _candidate_expressions(cost: int, by_cost: dict[int, list[Expr]]) -> Iterable[Expr]:
    unary = ("abs", "neg", "not", "len", "sum", "min", "max",
             "sorted", "reverse", "unique", "lower", "upper", "strip", "mean", "median", "variance", "stdev")
    binary = ("add", "sub", "mul", "floordiv", "mod", "eq", "lt", "gt",
              "and", "or", "concat", "contains", "starts_with", "div", "quantile")
    for child_cost in range(1, cost):
        if child_cost + 1 == cost:
            for child in by_cost.get(child_cost, ()):
                for op in unary:
                    yield Expr(op, (child,))
    for left_cost in range(1, cost - 1):
        right_cost = cost - left_cost - 1
        if right_cost < 1:
            continue
        for left in by_cost.get(left_cost, ()):
            for right in by_cost.get(right_cost, ()):
                for op in binary:
                    yield Expr(op, (left, right))
    # Conditional expressions are deliberately more expensive than arithmetic
    # and comparisons, making the search prefer simpler general explanations.
    for cond_cost in range(1, cost - 2):
        for then_cost in range(1, cost - cond_cost - 1):
            else_cost = cost - cond_cost - then_cost - 1
            if else_cost < 1:
                continue
            for cond in by_cost.get(cond_cost, ()):
                for then_expr in by_cost.get(then_cost, ()):
                    for else_expr in by_cost.get(else_cost, ()):
                        yield Expr("if", (cond, then_expr, else_expr))


def synthesize(
    training_examples: Iterable[Example],
    validation_examples: Iterable[Example],
    config: SynthesisConfig | None = None,
) -> SynthesisResult:
    """Find the lowest-cost DSL expression matching train and held-out examples.

    Validation inputs are never used to discover fields or constants. If no
    held-out examples are supplied, a candidate may be found but is not marked
    verified. The search is bounded and makes no completeness claim.
    """
    cfg = config or SynthesisConfig()
    # Consume at most one item over each split limit; do not materialize unbounded iterables.
    try:
        train = tuple(islice(iter(training_examples), MAX_EXAMPLES_PER_SPLIT + 1))
        validation = tuple(islice(iter(validation_examples), MAX_EXAMPLES_PER_SPLIT + 1))
    except TypeError as exc:
        raise SynthesisError("training and validation examples must be iterable") from exc
    if len(train) > MAX_EXAMPLES_PER_SPLIT or len(validation) > MAX_EXAMPLES_PER_SPLIT:
        raise SynthesisError(
            f"training and validation sets must each contain at most {MAX_EXAMPLES_PER_SPLIT} examples"
        )
    if not train:
        raise SynthesisError("at least one training example is required")
    if (len(train) + len(validation)) * cfg.max_candidates > MAX_SYNTHESIS_EXAMPLE_EVALUATIONS:
        raise SynthesisError(
            "synthesis exceeds the configured candidate-example evaluation budget"
        )
    if any(type(item) is not Example or type(item.input) is not dict for item in train + validation):
        raise SynthesisError("examples must be Example instances with dict inputs")
    aggregate_bytes = 0
    for index, item in enumerate(train + validation):
        example_size = len(_canonical({"input": item.input, "output": item.output}).encode("utf-8"))
        if example_size > MAX_EXAMPLE_BYTES:
            raise SynthesisError(f"example {index} exceeds the 256 KiB size budget")
        aggregate_bytes += example_size
        if aggregate_bytes > MAX_TOTAL_EXAMPLE_BYTES:
            raise SynthesisError("training and validation examples exceed the 8 MiB aggregate size budget")
    train_inputs = {_canonical(item.input) for item in train}
    if any(_canonical(item.input) in train_inputs for item in validation):
        raise SynthesisError("validation inputs must be disjoint from training inputs")
    for item in train + validation:
        _canonical(item.output)
        _canonical(item.input)

    target = tuple(_canonical(item.output) for item in train)
    paths = sorted({path for item in train for path in _field_paths(item.input)})
    constants: dict[str, Any] = {}
    numeric_atoms: set[int | float] = set()
    for item in train:
        for value in (*_scalar_leaves(item.input), *_scalar_leaves(item.output)):
            constants.setdefault(_canonical(value), value)
            if type(value) in (int, float):
                numeric_atoms.add(value)
    if len(paths) > 256:
        raise SynthesisError("training examples expose more than 256 distinct field paths")
    if len(numeric_atoms) > 64:
        raise SynthesisError("training examples expose more than 64 distinct numeric atoms")
    ordered_numbers = sorted(numeric_atoms)
    # Derive small constants from training I/O relations (differences, exact
    # quotients, and GCD). Held-out outputs are deliberately excluded.
    derived: set[int | float] = set()
    for left_index, left in enumerate(ordered_numbers):
        for right in ordered_numbers[left_index + 1:]:
            derived.add(left - right)
            derived.add(right - left)
            if type(left) is int and type(right) is int:
                derived.add(math.gcd(abs(left), abs(right)))
                if right and left % right == 0:
                    derived.add(left // right)
                if left and right % left == 0:
                    derived.add(right // left)
            else:
                if right and (left / right).is_integer():
                    derived.add(int(left / right))
                if left and (right / left).is_integer():
                    derived.add(int(right / left))
    for value in derived:
        constants.setdefault(_canonical(value), value)
    for value in (None, False, True, -1, 0, 1, ""):
        constants.setdefault(_canonical(value), value)
    if len(constants) > 512:
        raise SynthesisError("training examples produce more than 512 candidate constants")

    by_cost: dict[int, list[Expr]] = {1: []}
    for path in paths:
        by_cost[1].append(Expr("field", value=path))
    for key in sorted(constants):
        by_cost[1].append(Expr("const", value=constants[key]))

    explored = 0
    observed_counterexamples: set[int] = set()
    for cost in range(1, cfg.max_cost + 1):
        if cost > 1:
            by_cost[cost] = []
            seen_signatures: dict[tuple[str, ...], int] = {}
            for candidate in _candidate_expressions(cost, by_cost):
                if explored >= cfg.max_candidates:
                    return SynthesisResult(None, None, explored, len(train), len(validation),
                                           False, tuple(sorted(observed_counterexamples)), "candidate budget exhausted")
                explored += 1
                signature = _apply_examples(candidate, train)
                if signature is None:
                    continue
                count = seen_signatures.get(signature, 0)
                if count >= cfg.max_per_training_signature:
                    continue
                seen_signatures[signature] = count + 1
                by_cost[cost].append(candidate)

        for candidate in by_cost.get(cost, ()):
            if cost == 1:
                if explored >= cfg.max_candidates:
                    return SynthesisResult(None, None, explored, len(train), len(validation),
                                           False, tuple(sorted(observed_counterexamples)),
                                           "candidate budget exhausted")
                explored += 1
            signature = _apply_examples(candidate, train)
            if signature != target:
                continue
            if not validation:
                return SynthesisResult(candidate, cost, explored, len(train), 0,
                                       False, (), "candidate fits training data; held-out validation required")
            failures = tuple(
                index for index, example in enumerate(validation)
                if _safe_eval(candidate, example.input) != _canonical(example.output)
            )
            if not failures:
                return SynthesisResult(candidate, cost, explored, len(train), len(validation),
                                       False, (), "training and held-out validation passed", True)
            observed_counterexamples.update(failures)
    return SynthesisResult(None, None, explored, len(train), len(validation), False,
                           tuple(sorted(observed_counterexamples)),
                           "no candidate within the configured DSL and cost bound")


def _safe_eval(expr: Expr, record: dict[str, Any]) -> str | None:
    try:
        return _canonical(evaluate(expr, record))
    except (ArithmeticError, KeyError, TypeError, ValueError, SynthesisError):
        return None


def verify_program(program: Expr, examples: Iterable[Example]) -> tuple[int, ...]:
    """Check examples with the independent reference interpreter."""
    from engine.pbe_verifier import verify_program as reference_verify

    return reference_verify(program, examples)
