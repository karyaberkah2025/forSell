"""Deterministic computational experiment execution for Research Core.

Only explicitly registered, trusted methods are executable. Experiment specifications
are data, never Python source, shell commands, import paths, or arbitrary callbacks.
The default registry contains bounded statistical, numerical-linear-algebra, and PBE
methods. This is a computational execution engine; it does not operate lab hardware
or validate biological/clinical claims.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from fractions import Fraction
import hashlib
import math
import os
import platform
import random
import re
import time
from typing import Any, Callable

from engine.artifact_store import (
    ContentAddressedArtifactStore,
    canonicalize_to_bytes,
    validate_artifact_id,
    validate_artifact_kind,
)
from engine.domain import Experiment
from engine.scientific_extensions import registered_extended_methods
from engine.scientific_methods import registered_scientific_methods

_DIGEST_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
_METHOD_RE = re.compile(r"[a-z][a-z0-9_.-]{0,127}", re.ASCII)
MAX_INPUTS = 16
MAX_NUMERIC_ROWS = 100_000
MAX_MATRIX_DIMENSION = 256
MAX_MATRIX_MULTIPLICATIONS = 2_000_000
MAX_EXPERIMENT_PROTOCOL_BYTES = 16_384
MAX_EXPERIMENT_COMPUTATION_UNITS = 2_000_000
MAX_PBE_SYNTHESIS_EXAMPLE_EVALUATIONS = 5_000_000
_TCB_REQUIRED_PROOF_METHODS = frozenset({
    "math.proof.polynomial_identity.v1",
    "math.proof.verify_certificate.v1",
    "math.proof.lean4_mathlib.v1",
})


class ExperimentRequestError(ValueError):
    """An experiment specification violates the execution contract."""


def _tcb_math_required() -> bool:
    raw = os.environ.get("FORESELL_REQUIRE_TCB_MATH", "0")
    if raw not in {"0", "1"}:
        raise ExperimentRequestError(
            "FORESELL_REQUIRE_TCB_MATH must be exactly 0 or 1"
        )
    return raw == "1"


_EXPERIMENT_RESULT_SCHEMA = "FORESELL-EXPERIMENT-RESULT-1"


def _decode_decimal_inputs(value: Any, *, depth: int = 0) -> Any:
    """Decode explicit decimal-string atoms without weakening the canonical artifact format.

    Fractional input values use {"$decimal": "12.345"} in JSON. They are converted to
    IEEE-754 binary64 for the current numerical methods; the original exact decimal
    string remains preserved in the immutable input artifact.
    """
    if depth > 64:
        raise ExperimentRequestError("experiment input exceeds the decimal decoding depth limit")
    if type(value) is dict:
        if set(value) == {"$decimal"}:
            raw = value["$decimal"]
            if type(raw) is not str or not raw or len(raw) > 128:
                raise ExperimentRequestError("$decimal must contain a decimal string of at most 128 characters")
            try:
                decimal_value = Decimal(raw)
                numeric_value = float(decimal_value)
            except (InvalidOperation, ValueError, OverflowError) as exc:
                raise ExperimentRequestError("$decimal is not a valid finite decimal number") from exc
            if not decimal_value.is_finite() or not math.isfinite(numeric_value):
                raise ExperimentRequestError("$decimal must be finite and representable as binary64")
            return numeric_value
        return {key: _decode_decimal_inputs(item, depth=depth + 1)
                for key, item in value.items()}
    if type(value) is list:
        return [_decode_decimal_inputs(item, depth=depth + 1) for item in value]
    return value


def _encode_result_value(value: Any) -> Any:
    """Encode outputs into FRONTIER-CANON-1-compatible tagged values."""
    if value is None:
        return {"kind": "null"}
    if type(value) is bool:
        return {"kind": "boolean", "value": value}
    if type(value) is int:
        return {"kind": "integer", "value": value}
    if type(value) is Fraction:
        return {
            "kind": "rational",
            "numerator": str(value.numerator),
            "denominator": str(value.denominator),
        }
    if type(value) is Decimal:
        if not value.is_finite():
            raise ValueError("experiment results cannot contain non-finite Decimal values")
        return {"kind": "decimal", "value": str(value)}
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("experiment results cannot contain NaN or infinity")
        return {"kind": "float64", "decimal": repr(value)}
    if type(value) is str:
        return {"kind": "string", "value": value}
    if type(value) is list:
        return {"kind": "array", "items": [_encode_result_value(item) for item in value]}
    if type(value) is dict:
        if any(type(key) is not str for key in value):
            raise TypeError("experiment result object keys must be strings")
        return {
            "kind": "object",
            "items": [[key, _encode_result_value(item)] for key, item in sorted(value.items())],
        }
    raise TypeError(f"unsupported experiment result value: {type(value).__name__}")


def encode_experiment_result(value: Any) -> dict[str, Any]:
    """Return a deterministic typed envelope suitable for the strict artifact store."""
    return {"schema": _EXPERIMENT_RESULT_SCHEMA, "value": _encode_result_value(value)}


def _decode_result_value(value: Any) -> Any:
    if type(value) is not dict or type(value.get("kind")) is not str:
        raise ValueError("malformed typed experiment result")
    kind = value["kind"]
    if kind == "null" and set(value) == {"kind"}:
        return None
    if kind == "boolean" and set(value) == {"kind", "value"} and type(value["value"]) is bool:
        return value["value"]
    if kind == "integer" and set(value) == {"kind", "value"} and type(value["value"]) is int:
        return value["value"]
    if kind == "string" and set(value) == {"kind", "value"} and type(value["value"]) is str:
        return value["value"]
    if kind == "rational" and set(value) == {"kind", "numerator", "denominator"}:
        numerator = value["numerator"]
        denominator = value["denominator"]
        if (type(numerator) is not str or type(denominator) is not str
                or re.fullmatch(r"-?(0|[1-9][0-9]*)", numerator) is None
                or re.fullmatch(r"[1-9][0-9]*", denominator) is None):
            raise ValueError("stored rational artifact is not canonical")
        result = Fraction(int(numerator), int(denominator))
        if str(result.numerator) != numerator or str(result.denominator) != denominator:
            raise ValueError("stored rational artifact is not reduced")
        return result
    if kind == "decimal" and set(value) == {"kind", "value"} and type(value["value"]) is str:
        try:
            result = Decimal(value["value"])
        except InvalidOperation as exc:
            raise ValueError("invalid stored Decimal result") from exc
        if not result.is_finite() or str(result) != value["value"]:
            raise ValueError("stored Decimal result is non-canonical or non-finite")
        return result
    if kind == "float64" and set(value) == {"kind", "decimal"} and type(value["decimal"]) is str:
        try:
            result = float(Decimal(value["decimal"]))
        except (InvalidOperation, ValueError, OverflowError) as exc:
            raise ValueError("invalid stored float64 result") from exc
        if not math.isfinite(result) or repr(result) != value["decimal"]:
            raise ValueError("stored float64 result is non-canonical or non-finite")
        return result
    if kind == "array" and set(value) == {"kind", "items"} and type(value["items"]) is list:
        return [_decode_result_value(item) for item in value["items"]]
    if kind == "object" and set(value) == {"kind", "items"} and type(value["items"]) is list:
        result = {}
        for item in value["items"]:
            if (type(item) is not list or len(item) != 2 or type(item[0]) is not str
                    or item[0] in result):
                raise ValueError("malformed stored experiment result object")
            result[item[0]] = _decode_result_value(item[1])
        return result
    raise ValueError(f"unknown or malformed experiment result kind: {kind}")


def experiment_result_to_json(value: Any) -> Any:
    """Render exact numeric types as explicit JSON atoms."""
    if type(value) is Decimal:
        if not value.is_finite():
            raise ValueError("non-finite Decimal results cannot be rendered as JSON")
        return {"$decimal": str(value)}
    if type(value) is Fraction:
        return {"$rational": {
            "numerator": str(value.numerator),
            "denominator": str(value.denominator),
        }}
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("non-finite floating-point results cannot be rendered as JSON")
        return value
    if type(value) is list:
        return [experiment_result_to_json(item) for item in value]
    if type(value) is dict:
        if any(type(key) is not str for key in value):
            raise TypeError("result object keys must be strings")
        return {key: experiment_result_to_json(item) for key, item in value.items()}
    if value is None or type(value) in (bool, int, str):
        return value
    raise TypeError("unsupported result type for JSON rendering: " + type(value).__name__)

def decode_experiment_result(payload: Any) -> Any:
    """Decode a result artifact produced by encode_experiment_result()."""
    if type(payload) is not dict or set(payload) != {"schema", "value"}:
        raise ValueError("invalid experiment result envelope")
    if payload["schema"] != _EXPERIMENT_RESULT_SCHEMA:
        raise ValueError("unsupported experiment result schema")
    return _decode_result_value(payload["value"])


@dataclass(frozen=True, slots=True)
class ArtifactReference:
    artifact_kind: str
    artifact_id: str

    def __post_init__(self) -> None:
        validate_artifact_kind(self.artifact_kind)
        validate_artifact_id(self.artifact_id)


@dataclass(frozen=True, slots=True)
class ExperimentRequest:
    name: str
    method: str
    inputs: tuple[ArtifactReference, ...]
    parameters: dict[str, Any]
    seed: int | None = None
    claim_ids: tuple[str, ...] = ()
    replication_of: str | None = None

    def __post_init__(self) -> None:
        if type(self.name) is not str or not self.name.strip() or len(self.name) > 512:
            raise ExperimentRequestError("name must be a non-empty string of at most 512 characters")
        if type(self.method) is not str or _METHOD_RE.fullmatch(self.method) is None:
            raise ExperimentRequestError("method must be a lowercase registered method identifier")
        if type(self.inputs) is not tuple or not 1 <= len(self.inputs) <= MAX_INPUTS:
            raise ExperimentRequestError(f"inputs must contain 1 to {MAX_INPUTS} artifact references")
        if any(type(item) is not ArtifactReference for item in self.inputs):
            raise ExperimentRequestError("inputs must contain ArtifactReference instances")
        if type(self.parameters) is not dict:
            raise ExperimentRequestError("parameters must be an object")
        try:
            parameters_size = len(canonicalize_to_bytes(self.parameters))
        except (TypeError, ValueError, RecursionError) as exc:
            raise ExperimentRequestError("parameters must be finite JSON-compatible data") from exc
        if parameters_size > 32_768:
            raise ExperimentRequestError("parameters exceed 32768 canonical bytes")
        if self.seed is not None and (type(self.seed) is not int or not 0 <= self.seed < 2**63):
            raise ExperimentRequestError("seed must be an integer in [0, 2^63) or None")
        if type(self.claim_ids) is not tuple or any(
            type(item) is not str or _DIGEST_RE.fullmatch(item) is None for item in self.claim_ids
        ):
            raise ExperimentRequestError("claim_ids must be a tuple of SHA-256 identifiers")
        if self.replication_of is not None and (
            type(self.replication_of) is not str or _DIGEST_RE.fullmatch(self.replication_of) is None
        ):
            raise ExperimentRequestError("replication_of must be a SHA-256 experiment identifier")

    def protocol(self) -> dict[str, Any]:
        # A replication repeats the same method/parameters on independent input
        # artifacts. Data digests, per-run random seeds, labels and replication links
        # therefore belong to the execution record, not the shared protocol identity.
        return {
            "schema": "FORESELL-COMPUTATIONAL-EXPERIMENT-PROTOCOL-1",
            "method": self.method,
            "parameters": self.parameters,
            "input_kinds": [item.artifact_kind for item in self.inputs],
        }


@dataclass(frozen=True, slots=True)
class ExperimentExecution:
    status: str
    execution_id: str
    protocol_digest: str
    execution_artifact_id: str
    result_artifact_id: str | None
    result: Any
    error: dict[str, str] | None
    started_at: str
    completed_at: str
    graph_persisted: bool = False
    graph_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "FORESELL-COMPUTATIONAL-EXPERIMENT-EXECUTION-1",
            "status": self.status,
            "execution_id": self.execution_id,
            "protocol_digest": self.protocol_digest,
            "execution_artifact_id": self.execution_artifact_id,
            "result_artifact_id": self.result_artifact_id,
            "error": self.error,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "graph_persisted": self.graph_persisted,
            "graph_error": self.graph_error,
        }


ExperimentMethod = Callable[[tuple[Any, ...], dict[str, Any], int | None], Any]


def _single_input(inputs: tuple[Any, ...]) -> Any:
    if len(inputs) != 1:
        raise ExperimentRequestError("this registered method requires exactly one input artifact")
    return inputs[0]


def _numbers(value: Any, label: str, *, minimum: int = 1,
             maximum: int = MAX_NUMERIC_ROWS) -> list[float]:
    if type(value) is not list or not minimum <= len(value) <= maximum:
        raise ExperimentRequestError(
            f"{label} must be a numeric list with {minimum} to {maximum} values"
        )
    result: list[float] = []
    for index, item in enumerate(value):
        if type(item) not in (int, float):
            raise ExperimentRequestError(f"{label}[{index}] must be a number (booleans are not accepted)")
        number = float(item)
        if not math.isfinite(number):
            raise ExperimentRequestError(f"{label}[{index}] must be finite")
        result.append(number)
    return result


def _scaled_mean(values: list[float]) -> float:
    """Compute a float64 mean without overflowing the unscaled intermediate sum."""
    scale = max(abs(item) for item in values)
    if scale == 0.0:
        return 0.0
    result = scale * (math.fsum(item / scale for item in values) / len(values))
    if not math.isfinite(result):
        raise ExperimentRequestError("mean exceeds finite float64 range")
    return result


def _quantile(values: list[float], probability: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * probability
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    fraction = position - lower
    left, right = ordered[lower], ordered[upper]
    result = (
        left * (1.0 - fraction) + right * fraction
        if left < 0 < right
        else left + (right - left) * fraction
    )
    if not math.isfinite(result):
        raise ExperimentRequestError("quantile interpolation exceeds finite float64 range")
    return result


def _describe(inputs: tuple[Any, ...], parameters: dict[str, Any], seed: int | None) -> Any:
    del parameters, seed
    payload = _single_input(inputs)
    values = payload.get("values") if type(payload) is dict else payload
    data = _numbers(values, "values")
    mean = _scaled_mean(data)
    try:
        squared = math.fsum((item - mean) ** 2 for item in data)
    except OverflowError as exc:
        raise ExperimentRequestError(
            "descriptive variance exceeds finite float64 range"
        ) from exc
    population_variance = squared / len(data)
    sample_variance = squared / (len(data) - 1) if len(data) > 1 else None
    if (not math.isfinite(mean) or not math.isfinite(population_variance)
            or (sample_variance is not None and not math.isfinite(sample_variance))):
        raise ExperimentRequestError("descriptive statistics exceed finite float64 range")
    return {
        "method": "statistics.descriptive.v1",
        "n": len(data),
        "mean": mean,
        "median": _quantile(data, 0.5),
        "minimum": min(data),
        "maximum": max(data),
        "q1": _quantile(data, 0.25),
        "q3": _quantile(data, 0.75),
        "variance_population": population_variance,
        "standard_deviation_population": math.sqrt(population_variance),
        "variance_sample": sample_variance,
        "standard_deviation_sample": math.sqrt(sample_variance) if sample_variance is not None else None,
        "analysis_scope": "descriptive statistics only; no population or causal inference",
    }


def _linear_regression(inputs: tuple[Any, ...], parameters: dict[str, Any],
                       seed: int | None) -> Any:
    del parameters, seed
    payload = _single_input(inputs)
    if type(payload) is not dict:
        raise ExperimentRequestError("linear regression input must be an object with x and y arrays")
    x = _numbers(payload.get("x"), "x", minimum=2)
    y = _numbers(payload.get("y"), "y", minimum=2)
    if len(x) != len(y):
        raise ExperimentRequestError("x and y must have equal lengths")
    n = len(x)
    x_scale = max(abs(item) for item in x)
    y_scale = max(abs(item) for item in y)
    if x_scale == 0.0:
        raise ExperimentRequestError("linear regression requires non-constant x values")
    x_normalized = [item / x_scale for item in x]
    y_normalized = [item / y_scale for item in y] if y_scale else [0.0] * n
    x_mean_normalized = math.fsum(x_normalized) / n
    y_mean_normalized = math.fsum(y_normalized) / n
    centered_x = [item - x_mean_normalized for item in x_normalized]
    centered_y = [item - y_mean_normalized for item in y_normalized]
    sxx_normalized = math.fsum(item * item for item in centered_x)
    syy_normalized = math.fsum(item * item for item in centered_y)
    sxy_normalized = math.fsum(
        left * right for left, right in zip(centered_x, centered_y)
    )
    if sxx_normalized <= 0.0:
        raise ExperimentRequestError("linear regression requires non-constant x values")
    normalized_slope = sxy_normalized / sxx_normalized
    slope = (
        0.0 if y_scale == 0.0
        else normalized_slope * (y_scale / x_scale)
    )
    intercept = y_scale * (
        y_mean_normalized - normalized_slope * x_mean_normalized
    )
    normalized_residuals = [
        observed - (
            y_mean_normalized
            + normalized_slope * (predictor - x_mean_normalized)
        )
        for predictor, observed in zip(x_normalized, y_normalized)
    ]
    normalized_sse = math.fsum(item * item for item in normalized_residuals)
    sse = 0.0 if normalized_sse == 0.0 or y_scale == 0.0 else (
        y_scale * y_scale * normalized_sse
    )
    r_squared = 1.0 - normalized_sse / syy_normalized if syy_normalized > 0 else None
    degrees_of_freedom = n - 2
    residual_se = (
        y_scale * math.sqrt(normalized_sse / degrees_of_freedom)
        if degrees_of_freedom > 0 else None
    )
    slope_se = (
        math.sqrt((normalized_sse / degrees_of_freedom) / sxx_normalized)
        * (y_scale / x_scale)
        if degrees_of_freedom > 0 and y_scale > 0 else
        0.0 if degrees_of_freedom > 0 else None
    )
    correlation = (
        sxy_normalized / math.sqrt(sxx_normalized * syy_normalized)
        if syy_normalized > 0 else None
    )
    finite_outputs = [slope, intercept, sse]
    finite_outputs.extend(
        value for value in (r_squared, residual_se, slope_se, correlation)
        if value is not None
    )
    if any(not math.isfinite(value) for value in finite_outputs):
        raise ExperimentRequestError(
            "linear regression result exceeds finite float64 range"
        )
    return {
        "method": "statistics.linear_regression_ols.v1",
        "n": n,
        "intercept": intercept,
        "slope": slope,
        "r_squared": r_squared,
        "pearson_correlation": correlation,
        "residual_sum_squares": sse,
        "degrees_of_freedom": degrees_of_freedom,
        "residual_standard_error": residual_se,
        "slope_standard_error": slope_se,
        "analysis_scope": (
            "ordinary least squares computation; standard errors are descriptive outputs, "
            "not evidence of causality or model validity"
        ),
    }


def _permutation_test(inputs: tuple[Any, ...], parameters: dict[str, Any],
                      seed: int | None) -> Any:
    payload = _single_input(inputs)
    if type(payload) is not dict:
        raise ExperimentRequestError("permutation test input must contain group_a and group_b arrays")
    group_a = _numbers(payload.get("group_a"), "group_a", minimum=2, maximum=2_000)
    group_b = _numbers(payload.get("group_b"), "group_b", minimum=2, maximum=2_000)
    if len(group_a) + len(group_b) > 2_000:
        raise ExperimentRequestError("combined permutation sample size exceeds 2000")
    if seed is None:
        raise ExperimentRequestError("permutation testing requires an explicit reproducibility seed")
    iterations = parameters.get("iterations", 9_999)
    if type(iterations) is not int or not 99 <= iterations <= 25_000:
        raise ExperimentRequestError("iterations must be an integer in [99, 25000]")
    pooled = group_a + group_b
    if iterations * len(pooled) > MAX_EXPERIMENT_COMPUTATION_UNITS:
        raise ExperimentRequestError(
            "permutation test exceeds the deterministic computation budget "
            f"of {MAX_EXPERIMENT_COMPUTATION_UNITS} shuffled values"
        )
    difference = _scaled_mean(group_a) - _scaled_mean(group_b)
    if not math.isfinite(difference):
        raise ExperimentRequestError("observed mean difference exceeds finite float64 range")
    rng = random.Random(seed)
    extreme = 0
    for _ in range(iterations):
        shuffled = pooled.copy()
        rng.shuffle(shuffled)
        permuted = (
            _scaled_mean(shuffled[:len(group_a)])
            - _scaled_mean(shuffled[len(group_a):])
        )
        if not math.isfinite(permuted):
            raise ExperimentRequestError(
                "permutation mean difference exceeds finite float64 range"
            )
        if abs(permuted) >= abs(difference):
            extreme += 1
    p_value = (extreme + 1) / (iterations + 1)
    return {
        "method": "statistics.permutation_mean_difference.v1",
        "observed_mean_difference": difference,
        "two_sided_p_value_monte_carlo": p_value,
        "extreme_permutations": extreme,
        "iterations": iterations,
        "seed": seed,
        "monte_carlo_standard_error": math.sqrt(p_value * (1.0 - p_value) / (iterations + 1)),
        "analysis_scope": (
            "randomization test under exchangeability; Monte Carlo estimate, "
            "not a causal conclusion or a substitute for study-design review"
        ),
    }


def _matrix(payload: Any, key: str) -> list[list[float]]:
    raw = payload.get(key) if type(payload) is dict else None
    if type(raw) is not list or not raw or len(raw) > MAX_MATRIX_DIMENSION:
        raise ExperimentRequestError(f"{key} must be a non-empty matrix of at most {MAX_MATRIX_DIMENSION} rows")
    width: int | None = None
    result: list[list[float]] = []
    for row_index, row in enumerate(raw):
        if type(row) is not list or not row or len(row) > MAX_MATRIX_DIMENSION:
            raise ExperimentRequestError(f"{key}[{row_index}] must be a non-empty numeric row")
        if width is None:
            width = len(row)
        if len(row) != width:
            raise ExperimentRequestError(f"{key} must be rectangular")
        result.append(_numbers(row, f"{key}[{row_index}]", maximum=MAX_MATRIX_DIMENSION))
    return result


def _matrix_multiply(inputs: tuple[Any, ...], parameters: dict[str, Any],
                     seed: int | None) -> Any:
    del parameters, seed
    payload = _single_input(inputs)
    left = _matrix(payload, "left")
    right = _matrix(payload, "right")
    shared = len(left[0])
    if len(right) != shared:
        raise ExperimentRequestError("matrix dimensions are not conformable")
    columns = len(right[0])
    operations = len(left) * shared * columns
    if operations > MAX_MATRIX_MULTIPLICATIONS:
        raise ExperimentRequestError("matrix multiplication exceeds the operation budget")
    transposed = list(zip(*right))
    product = [
        [math.fsum(a * b for a, b in zip(row, column)) for column in transposed]
        for row in left
    ]
    return {
        "method": "math.matrix_multiply.v1",
        "rows": len(product),
        "columns": columns,
        "matrix": product,
        "scalar_multiplications": operations,
    }


def _solve_linear_system(inputs: tuple[Any, ...], parameters: dict[str, Any],
                         seed: int | None) -> Any:
    del seed
    payload = _single_input(inputs)
    matrix = _matrix(payload, "matrix")
    vector_raw = payload.get("vector") if type(payload) is dict else None
    vector = _numbers(vector_raw, "vector", maximum=MAX_MATRIX_DIMENSION)
    n = len(matrix)
    if n > MAX_MATRIX_DIMENSION or any(len(row) != n for row in matrix) or len(vector) != n:
        raise ExperimentRequestError("linear system requires a square matrix and matching vector")
    tolerance = parameters.get("singularity_tolerance", 1e-12)
    if type(tolerance) not in (int, float) or not math.isfinite(float(tolerance)) or not 0 < tolerance < 1:
        raise ExperimentRequestError("singularity_tolerance must be finite and in (0, 1)")
    a = [row[:] for row in matrix]
    b = vector[:]
    scales = [max(abs(value) for value in row) for row in a]
    if any(scale == 0 for scale in scales):
        raise ExperimentRequestError("linear system is singular")
    for column in range(n):
        pivot = max(range(column, n),
                    key=lambda row_index: abs(a[row_index][column]) / scales[row_index])
        pivot_ratio = abs(a[pivot][column]) / scales[pivot]
        if pivot_ratio <= float(tolerance):
            raise ExperimentRequestError("linear system is singular within the configured tolerance")
        if pivot != column:
            a[column], a[pivot] = a[pivot], a[column]
            b[column], b[pivot] = b[pivot], b[column]
            scales[column], scales[pivot] = scales[pivot], scales[column]
        pivot_value = a[column][column]
        for row_index in range(column + 1, n):
            factor = a[row_index][column] / pivot_value
            a[row_index][column] = 0.0
            for j in range(column + 1, n):
                a[row_index][j] -= factor * a[column][j]
            b[row_index] -= factor * b[column]
    solution = [0.0] * n
    for row_index in range(n - 1, -1, -1):
        remainder = b[row_index] - math.fsum(
            a[row_index][j] * solution[j] for j in range(row_index + 1, n)
        )
        solution[row_index] = remainder / a[row_index][row_index]
        if not math.isfinite(solution[row_index]):
            raise ExperimentRequestError("linear system produced a non-finite solution")
    residuals = [
        math.fsum(matrix[i][j] * solution[j] for j in range(n)) - vector[i]
        for i in range(n)
    ]
    residual_norm = math.sqrt(math.fsum(value * value for value in residuals))
    return {
        "method": "math.solve_linear_system.v1",
        "solution": solution,
        "residual_l2_norm": residual_norm,
        "singularity_tolerance": float(tolerance),
        "solver": "Gaussian elimination with scaled partial pivoting",
    }


def _parse_expression(raw: Any, *, depth: int = 0, counter: list[int] | None = None):
    from engine.pbe import Expr

    if counter is None:
        counter = [0]
    counter[0] += 1
    if depth > 64 or counter[0] > 512:
        raise ExperimentRequestError("PBE expression exceeds the depth or node budget")
    if type(raw) is not dict or set(raw) - {"op", "value", "args"}:
        raise ExperimentRequestError("PBE expression nodes must be objects with op, value, and args")
    op = raw.get("op")
    args = raw.get("args", [])
    if type(op) is not str or type(args) is not list:
        raise ExperimentRequestError("PBE expression requires a string op and list args")
    parsed_args = tuple(_parse_expression(item, depth=depth + 1, counter=counter) for item in args)
    value = raw.get("value")
    if op == "field":
        if type(value) is not list or not value or any(type(item) is not str or not item for item in value):
            raise ExperimentRequestError("PBE field value must be a non-empty list of field names")
        value = tuple(value)
    return Expr(op=op, args=parsed_args, value=value)


def _expression_node_count(expression: Any) -> int:
    return 1 + sum(_expression_node_count(child) for child in expression.args)


def _pbe_apply(inputs: tuple[Any, ...], parameters: dict[str, Any],
               seed: int | None) -> Any:
    del seed
    from engine.pbe import evaluate, render

    if "program" not in parameters:
        raise ExperimentRequestError("pbe.apply.v1 requires parameters.program")
    expression = _parse_expression(parameters["program"])
    payload = _single_input(inputs)
    records = payload.get("records") if type(payload) is dict else payload
    if type(records) is not list or len(records) > MAX_NUMERIC_ROWS:
        raise ExperimentRequestError("PBE input must be a list of at most 100000 record objects")
    if any(type(item) is not dict for item in records):
        raise ExperimentRequestError("every PBE input record must be an object")
    expression_nodes = _expression_node_count(expression)
    evaluation_units = len(records) * expression_nodes
    if evaluation_units > MAX_EXPERIMENT_COMPUTATION_UNITS:
        raise ExperimentRequestError(
            "PBE apply exceeds the deterministic expression evaluation budget"
        )
    outputs = [evaluate(expression, item) for item in records]
    return {
        "method": "pbe.apply.v1",
        "rendered_program": render(expression),
        "record_count": len(records),
        "outputs": outputs,
        "correctness_note": (
            "The expression was executed by the bounded DSL interpreter. "
            "Execution alone does not establish semantic correctness."
        ),
    }


def _pbe_synthesize(inputs: tuple[Any, ...], parameters: dict[str, Any],
                    seed: int | None) -> Any:
    del seed
    from engine.pbe import Example, SynthesisConfig, render, synthesize, verify_program

    payload = _single_input(inputs)
    if type(payload) is not dict:
        raise ExperimentRequestError("pbe.synthesize.v1 input must contain training and validation arrays")
    def examples(key: str) -> tuple[Example, ...]:
        raw = payload.get(key)
        if type(raw) is not list or len(raw) > 2_000:
            raise ExperimentRequestError(f"{key} must be a list of at most 2000 examples")
        result = []
        for index, item in enumerate(raw):
            if type(item) is not dict or type(item.get("input")) is not dict or "output" not in item:
                raise ExperimentRequestError(f"{key}[{index}] must contain object input and output")
            result.append(Example(item["input"], item["output"]))
        return tuple(result)
    training = examples("training")
    validation = examples("validation")
    config_data = parameters.get("config", {})
    if type(config_data) is not dict:
        raise ExperimentRequestError("parameters.config must be an object")
    config = SynthesisConfig(**config_data)
    example_count = len(training) + len(validation)
    if example_count * config.max_candidates > MAX_PBE_SYNTHESIS_EXAMPLE_EVALUATIONS:
        raise ExperimentRequestError(
            "PBE synthesis exceeds the deterministic candidate-example evaluation budget"
        )
    result = synthesize(training, validation, config)
    failures = verify_program(result.program, training + validation) if result.program is not None else ()
    verified = bool(result.program is not None and result.held_out_passed and not failures)
    return {
        "method": "pbe.synthesize.v1",
        "verified": verified,
        "held_out_passed": result.held_out_passed,
        "independent_reference_failures": list(failures),
        "program": (
            {"op": result.program.op,
             "value": list(result.program.value) if result.program.op == "field" else result.program.value,
             "args": _expression_to_dict_args(result.program.args)}
            if result.program is not None else None
        ),
        "rendered_program": render(result.program) if result.program is not None else None,
        "cost": result.cost,
        "explored_candidates": result.explored_candidates,
        "training_examples": result.training_examples,
        "validation_examples": result.validation_examples,
        "counterexamples": list(result.counterexamples),
        "reason": result.reason,
        "verification_scope": (
            "independent reference interpreter over the supplied training and held-out examples; "
            "not a proof of correctness outside those examples or the bounded DSL"
        ),
    }


def _expression_to_dict_args(args: tuple[Any, ...]) -> list[dict[str, Any]]:
    result = []
    for expression in args:
        value = list(expression.value) if expression.op == "field" else expression.value
        result.append({
            "op": expression.op,
            "value": value,
            "args": _expression_to_dict_args(expression.args),
        })
    return result


EXACT_INPUT_METHODS = frozenset({
    "math.exact_rational.v1",
    "math.decimal.high_precision.v1",
    "math.proof.polynomial_identity.v1",
    "math.proof.verify_certificate.v1",
    "math.proof.lean4_mathlib.v1",
    "math.rational_inverse.v1",
    "math.rational_rank.v1",
    "math.polynomial.derivative.v1",
    "math.polynomial.antiderivative.v1",
    "math.decimal_matrix_multiply.v1",
    "math.decimal_solve_linear_system.v1",
    "quran.arabic_text_statistics.v1",
    "hadith.isnad_structure_audit.v1",
})


def _default_method_registry() -> dict[str, ExperimentMethod]:
    """Construct the fixed application-owned registry used by parent and worker."""
    from engine.dimensional_analysis import registered_dimensional_methods
    from engine.chemistry_methods import registered_chemistry_methods
    from engine.bioinformatics_methods import registered_bioinformatics_methods
    from engine.decimal_linear_algebra import registered_decimal_linear_algebra_methods
    from engine.clinical_pharmacy_methods import registered_clinical_pharmacy_methods
    from engine.islamic_text_methods import registered_islamic_text_methods

    return {
        **registered_dimensional_methods(),
        **registered_chemistry_methods(),
        **registered_bioinformatics_methods(),
        **registered_decimal_linear_algebra_methods(),
        **registered_clinical_pharmacy_methods(),
        **registered_islamic_text_methods(),
        "statistics.descriptive.v1": _describe,
        "statistics.linear_regression_ols.v1": _linear_regression,
        "statistics.permutation_mean_difference.v1": _permutation_test,
        "math.matrix_multiply.v1": _matrix_multiply,
        "math.solve_linear_system.v1": _solve_linear_system,
        "pbe.apply.v1": _pbe_apply,
        "pbe.synthesize.v1": _pbe_synthesize,
        "math.exact_rational.v1": _exact_rational,
        "math.decimal.high_precision.v1": _high_precision_decimal,
        "math.proof.polynomial_identity.v1": _polynomial_identity,
        "math.proof.verify_certificate.v1": _verify_polynomial_certificate,
        "math.proof.lean4_mathlib.v1": _lean4_mathlib_proof,
        **registered_scientific_methods(),
        **registered_extended_methods(),
    }


def execute_isolated_builtin(
    method_name: str,
    raw_inputs: list[Any],
    raw_parameters: dict[str, Any],
    seed: int | None,
) -> dict[str, Any]:
    """Worker entry: execute one built-in method and return its typed result envelope."""
    method = _default_method_registry().get(method_name)
    if method is None:
        raise ExperimentRequestError("worker method is not in the fixed application registry")
    decoder = (lambda payload: payload) if method_name in EXACT_INPUT_METHODS else _decode_decimal_inputs
    inputs = tuple(decoder(item) for item in raw_inputs)
    parameters = _decode_decimal_inputs(raw_parameters)
    return encode_experiment_result(method(inputs, parameters, seed))


def _exact_single_payload(inputs: tuple[Any, ...]) -> Any:
    return _single_input(inputs)

def _exact_rational(inputs: tuple[Any, ...], parameters: dict[str, Any],
                    seed: int | None) -> Any:
    del parameters, seed
    from engine.exact_math import exact_rational_result
    payload = _exact_single_payload(inputs)
    if type(payload) is not dict or set(payload) - {"expression", "variables"}:
        raise ExperimentRequestError("exact rational input requires expression and optional variables")
    if "expression" not in payload:
        raise ExperimentRequestError("exact rational input is missing expression")
    return exact_rational_result(payload["expression"], payload.get("variables"))

def _high_precision_decimal(inputs: tuple[Any, ...], parameters: dict[str, Any],
                            seed: int | None) -> Any:
    del seed
    from engine.exact_math import decimal_result
    payload = _exact_single_payload(inputs)
    if type(payload) is not dict or set(payload) != {"values"}:
        raise ExperimentRequestError("high-precision decimal input must contain exactly a values array")
    operation = parameters.get("operation")
    precision = parameters.get("precision", 80)
    rounding = parameters.get("rounding", "ROUND_HALF_EVEN")
    if type(operation) is not str:
        raise ExperimentRequestError("high-precision decimal operation is required")
    raw_values = payload["values"]
    if type(raw_values) is not list:
        raise ExperimentRequestError("high-precision decimal values must be an array")
    return decimal_result(operation, raw_values, precision=precision, rounding=rounding)

def _polynomial_identity(inputs: tuple[Any, ...], parameters: dict[str, Any],
                         seed: int | None) -> Any:
    del parameters, seed
    from engine.exact_math import create_polynomial_identity_certificate
    payload = _exact_single_payload(inputs)
    if type(payload) is not dict or set(payload) != {"left", "right"}:
        raise ExperimentRequestError("polynomial proof input requires exactly left and right expressions")
    return create_polynomial_identity_certificate(payload["left"], payload["right"])

def _verify_polynomial_certificate(inputs: tuple[Any, ...], parameters: dict[str, Any],
                                   seed: int | None) -> Any:
    del parameters, seed
    from engine.exact_math import verify_polynomial_identity_certificate
    payload = _exact_single_payload(inputs)
    if type(payload) is not dict or set(payload) != {"left", "right", "certificate"}:
        raise ExperimentRequestError("proof verification requires left, right, and certificate")
    verified = verify_polynomial_identity_certificate(
        payload["left"], payload["right"], payload["certificate"]
    )
    return {
        "verified": verified,
        "status": "certificate_verified" if verified else "certificate_rejected",
        "verification_scope": "independent exact polynomial normalization over Q",
    }

def _lean4_mathlib_proof(inputs: tuple[Any, ...], parameters: dict[str, Any],
                         seed: int | None) -> Any:
    del parameters, seed
    from engine.exact_math import Lean4MathlibBackend
    payload = _exact_single_payload(inputs)
    if type(payload) is not dict or set(payload) != {"left", "right"}:
        raise ExperimentRequestError("Lean proof input requires exactly left and right expressions")
    return Lean4MathlibBackend().verify(payload["left"], payload["right"])

class ExperimentRunner:
    """Run bounded computations over immutable content-addressed input artifacts."""

    def __init__(self, artifact_store: ContentAddressedArtifactStore, graph_memory: Any = None):
        if not isinstance(artifact_store, ContentAddressedArtifactStore):
            raise TypeError("artifact_store must be a ContentAddressedArtifactStore")
        self._store = artifact_store
        self._memory = graph_memory
        self._builtin_methods = _default_method_registry()
        self._methods: dict[str, ExperimentMethod] = dict(self._builtin_methods)

    def methods(self) -> tuple[str, ...]:
        methods = set(self._methods)
        if _tcb_math_required():
            # Host-side proof adapters must not be offered as executable research
            # methods when production theorem acceptance requires aSelf Lane P.
            methods.difference_update(_TCB_REQUIRED_PROOF_METHODS)
        return tuple(sorted(methods))

    def register_method(self, name: str, method: ExperimentMethod) -> None:
        """Register trusted application code; never expose this as a user-spec import hook."""
        if type(name) is not str or _METHOD_RE.fullmatch(name) is None:
            raise ValueError("method name must be a valid lowercase identifier")
        if name in self._methods:
            raise ValueError("method is already registered")
        if not callable(method):
            raise TypeError("method must be callable trusted application code")
        self._methods[name] = method

    def run(self, request: ExperimentRequest) -> ExperimentExecution:
        if type(request) is not ExperimentRequest:
            raise TypeError("request must be an ExperimentRequest")
        protocol = request.protocol()
        protocol_bytes = canonicalize_to_bytes(protocol)
        # Execute the exact immutable snapshot whose digest is recorded in the receipt.
        from engine.artifact_store import parse_json_strict
        protocol_snapshot = parse_json_strict(protocol_bytes)
        if len(protocol_bytes) > MAX_EXPERIMENT_PROTOCOL_BYTES:
            raise ExperimentRequestError("canonical experiment protocol exceeds 16 KiB")
        protocol_digest = hashlib.sha256(protocol_bytes).hexdigest()
        started_at = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        clock_started = time.monotonic()
        execution_nonce = f"{time.time_ns()}:{id(request)}"
        execution_id = hashlib.sha256(
            b"FORESELL-EXPERIMENT-EXECUTION-1\0"
            + protocol_digest.encode("ascii") + b"\0" + execution_nonce.encode("ascii")
        ).hexdigest()
        result_artifact_id: str | None = None
        result: Any = None
        error: dict[str, str] | None = None
        execution_isolation: dict[str, Any] = {"profile": "not_started", "isolated": False}
        status = "succeeded"
        try:
            if (
                _tcb_math_required()
                and request.method in _TCB_REQUIRED_PROOF_METHODS
            ):
                raise ExperimentRequestError(
                    "host-side proof methods are disabled when FORESELL_REQUIRE_TCB_MATH=1; "
                    "use the aSelf Lane P-backed polynomial research workflow"
                )
            method = self._methods.get(request.method)
            if method is None:
                raise ExperimentRequestError("method is not registered; arbitrary imports and source execution are disabled")
            if self._memory is not None:
                self._validate_graph_references(request)
            if request.method in self._builtin_methods and request.method != "math.proof.lean4_mathlib.v1":
                # The parent reads immutable artifacts; only the data snapshot and a
                # built-in method ID cross the worker boundary. No callbacks or code.
                raw_inputs = [
                    self._store.get(reference.artifact_kind, reference.artifact_id)
                    for reference in request.inputs
                ]
                from engine.isolated_worker import run_isolated_method
                result, execution_isolation = run_isolated_method(
                    request.method, raw_inputs, protocol_snapshot["parameters"], request.seed,
                )
            elif request.method == "math.proof.lean4_mathlib.v1":
                # Lean/Lake must launch a managed child executable. The standard
                # numerical worker intentionally denies execve/clone, so a proof
                # request uses this narrow, AST-generated, no-shell tool boundary.
                # The Lean adapter accepts only validated AST data and applies a
                # strict wall-time budget; arbitrary theorem source is never passed.
                raw_inputs = tuple(
                    self._store.get(reference.artifact_kind, reference.artifact_id)
                    for reference in request.inputs
                )
                execution_isolation = {
                    "profile": "managed_external_proof_process",
                    "isolated": False,
                    "tool": "Lean 4 + Mathlib",
                    "shell": False,
                    "source_policy": "generated_from_validated_polynomial_ast_only",
                    "timeout_seconds": 20,
                }
                result = method(raw_inputs, protocol_snapshot["parameters"], request.seed)
            else:
                # Programmatic extensions are trusted application code, not JSON plugins.
                input_decoder = (
                    (lambda payload: payload)
                    if request.method in EXACT_INPUT_METHODS
                    else _decode_decimal_inputs
                )
                inputs = tuple(
                    input_decoder(self._store.get(reference.artifact_kind, reference.artifact_id))
                    for reference in request.inputs
                )
                method_parameters = _decode_decimal_inputs(protocol_snapshot["parameters"])
                result = method(inputs, method_parameters, request.seed)
                execution_isolation = {
                    "profile": "trusted_application_extension_in_process",
                    "isolated": False,
                }
            # FRONTIER-CANON-1 intentionally rejects binary floats. Store an explicit
            # typed numeric envelope so every binary64 output is round-trip recoverable.
            result_artifact_id = self._store.put(
                "experiment.result",
                canonicalize_to_bytes(encode_experiment_result(result)),
            )
        except Exception as exc:
            status = "failed"
            error = {
                "type": type(exc).__name__,
                "message": str(exc)[:2_000],
            }
            result = None
        completed_at = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        environment = (
            f"{platform.python_implementation()} {platform.python_version()}; "
            f"{platform.system()} {platform.release()}; {platform.machine()}"
        )
        elapsed_ms = max(0.0, (time.monotonic() - clock_started) * 1000.0)
        protocol_text = protocol_bytes.decode("utf-8")
        numeric_outcome = self._primary_outcome(request.method, result) if status == "succeeded" else None
        experiment = Experiment.create(
            name=request.name,
            protocol=protocol_text,
            inputs=tuple(item.artifact_id for item in request.inputs),
            environment=environment,
            started_at=started_at,
            completed_at=completed_at if status == "succeeded" else None,
            claim_ids=request.claim_ids,
            replication_of=request.replication_of,
            outcome=numeric_outcome,
        )
        record = {
            "schema": "FORESELL-COMPUTATIONAL-EXPERIMENT-EXECUTION-1",
            "execution_id": execution_id,
            "experiment_id": experiment.experiment_id,
            "status": status,
            "name": request.name,
            "method": request.method,
            "method_version": request.method.rsplit(".", 1)[-1],
            "protocol": protocol,
            "protocol_digest": protocol_digest,
            "seed": request.seed,
            "claim_ids": list(request.claim_ids),
            "replication_of": request.replication_of,
            "input_artifacts": [
                {"artifact_kind": item.artifact_kind, "artifact_id": item.artifact_id}
                for item in request.inputs
            ],
            "result_artifact_id": result_artifact_id,
            "error": error,
            "started_at": started_at,
            "completed_at": completed_at,
            "elapsed_ms": repr(elapsed_ms),
            "environment": environment,
            "execution_policy": (
                "registered_builtin_methods_linux_subprocess_landlock_seccomp"
                if execution_isolation.get("isolated") is True
                else "managed_external_lean_proof_process_generated_ast_no_shell_timeout"
                if execution_isolation.get("profile") == "managed_external_proof_process"
                else "registered_methods_trusted_application_extension_or_execution_failed"
            ),
            "worker_isolation": execution_isolation,
            "scientific_status": (
                "computational_result_requires_domain_review"
                if status == "succeeded" else "execution_failed"
            ),
        }
        execution_artifact_id = self._store.put("experiment.execution", canonicalize_to_bytes(record))
        graph_persisted = False
        graph_error = None
        if self._memory is not None:
            try:
                self._persist_graph(experiment, record, execution_artifact_id, result_artifact_id)
                graph_persisted = True
            except Exception as exc:
                graph_error = f"{type(exc).__name__}: {str(exc)[:1000]}"
        return ExperimentExecution(
            status=status,
            execution_id=execution_id,
            protocol_digest=protocol_digest,
            execution_artifact_id=execution_artifact_id,
            result_artifact_id=result_artifact_id,
            result=result,
            error=error,
            started_at=started_at,
            completed_at=completed_at,
            graph_persisted=graph_persisted,
            graph_error=graph_error,
        )

    @staticmethod
    def _primary_outcome(method: str, result: Any) -> dict[str, Any] | None:
        if type(result) is not dict:
            return None
        if method == "statistics.descriptive.v1" and type(result.get("mean")) in (int, float):
            return {"metric": "mean", "value": str(result["mean"]), "unit": "unspecified"}
        if method == "statistics.linear_regression_ols.v1" and type(result.get("slope")) in (int, float):
            return {"metric": "slope", "value": str(result["slope"]), "unit": "response_per_predictor"}
        if method == "statistics.permutation_mean_difference.v1":
            return {
                "metric": "mean_difference",
                "value": str(result["observed_mean_difference"]),
                "unit": "unspecified",
            }
        return None

    def _validate_graph_references(self, request: ExperimentRequest) -> None:
        if request.replication_of is not None:
            original = self._memory.get_node(request.replication_of)
            if original.node_type != "experiment":
                raise ExperimentRequestError("replication_of must reference an existing experiment node")
        for claim_id in request.claim_ids:
            claim = self._memory.get_node(claim_id)
            if claim.node_type != "claim":
                raise ExperimentRequestError("claim_ids must reference existing claim nodes")

    def _persist_graph(self, experiment: Experiment, record: dict[str, Any],
                       execution_artifact_id: str, result_artifact_id: str | None) -> None:
        memory = self._memory
        with memory.transaction():
            memory.append_node(experiment.experiment_id, "experiment", {
                **experiment.to_dict(),
                "execution_status": record["status"],
                "execution_id": record["execution_id"],
                "execution_receipt_artifact_id": execution_artifact_id,
                "runner_method": record["method"],
                "runner_environment": record["environment"],
            })
            execution_node_id = "experiment-execution:" + record["execution_id"]
            memory.append_node(execution_node_id, "experiment_execution", {
                **record,
                "execution_receipt_artifact_id": execution_artifact_id,
            })
            edge_payloads = [
                (execution_node_id, experiment.experiment_id, "EXECUTES_EXPERIMENT", {}),
            ]
            if experiment.replication_of is not None:
                edge_payloads.append((
                    experiment.experiment_id, experiment.replication_of, "REPLICATES", {}
                ))
            for claim_id in experiment.claim_ids:
                edge_payloads.append((
                    experiment.experiment_id, claim_id, "TESTS_CLAIM", {}
                ))
            for reference in record["input_artifacts"]:
                artifact_node_id = (
                    "experiment-artifact:" + reference["artifact_kind"] + ":" + reference["artifact_id"]
                )
                memory.append_node(artifact_node_id, "experiment_artifact", {
                    "artifact_kind": reference["artifact_kind"],
                    "artifact_id": reference["artifact_id"],
                })
                edge_payloads.append((experiment.experiment_id, artifact_node_id, "USES_INPUT", {}))
            if result_artifact_id is not None:
                output_node_id = "experiment-artifact:experiment.result:" + result_artifact_id
                memory.append_node(output_node_id, "experiment_artifact", {
                    "artifact_kind": "experiment.result",
                    "artifact_id": result_artifact_id,
                })
                edge_payloads.append((experiment.experiment_id, output_node_id, "PRODUCES_OUTPUT", {}))
            for source_id, target_id, relation, properties in edge_payloads:
                edge_id = hashlib.sha256(
                    b"FORESELL-EXPERIMENT-GRAPH-EDGE-1\0"
                    + canonicalize_to_bytes([source_id, target_id, relation, properties])
                ).hexdigest()
                memory.append_edge(edge_id, source_id, target_id, relation, properties)
