"""Additional exact mathematics, numerical physics, biology, clinical statistics and CS.

Methods use narrow, versioned JSON contracts and explicit budgets. They return
computational outputs with verification scope; none of these methods substitutes
for empirical measurement or specialist interpretation.
"""
from __future__ import annotations

from decimal import Context, Decimal, InvalidOperation, localcontext
from fractions import Fraction
import math
import re
from typing import Any

from engine.scientific_methods import ScientificMethodError
from engine.exact_math import (
    ExactMathError,
    _poly_from_node,
    _poly_terms,
    _validate_node,
)

_MAX_MATRIX_DIMENSION = 64
_MAX_RATIONAL_BITS = 13_000
_MAX_GRAPH_NODES = 2_000
_MAX_GRAPH_EDGES = 20_000
_MAX_ODE_STEPS = 25_000
_MAX_ODE_AST_NODES = 256
_MAX_ODE_AST_DEPTH = 32
_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}", re.ASCII)


def _one(inputs: tuple[Any, ...]) -> Any:
    if type(inputs) is not tuple or len(inputs) != 1:
        raise ScientificMethodError("scientific extension requires exactly one input artifact")
    return inputs[0]


def _object(payload: Any, required: set[str], optional: set[str] = frozenset()) -> dict[str, Any]:
    if (type(payload) is not dict or not required <= set(payload)
            or set(payload) - required - set(optional)):
        raise ScientificMethodError(
            "input must contain required fields " + repr(sorted(required))
            + " and no unsupported fields"
        )
    return payload


def _bounded_fraction(value: Fraction, label: str) -> Fraction:
    if (value.numerator.bit_length() > _MAX_RATIONAL_BITS
            or value.denominator.bit_length() > _MAX_RATIONAL_BITS):
        raise ScientificMethodError(label + " exceeds the 13000-bit numerator/denominator budget")
    return value


def _fraction(value: Any, label: str) -> Fraction:
    if type(value) is bool or type(value) not in (str, int):
        raise ScientificMethodError(label + " must be an integer or exact rational string")
    try:
        result = Fraction(value)
    except (ValueError, ZeroDivisionError, OverflowError) as exc:
        raise ScientificMethodError(label + " must be a valid rational") from exc
    return _bounded_fraction(result, label)


def _fraction_matrix(raw: Any) -> list[list[Fraction]]:
    if type(raw) is not list or not 1 <= len(raw) <= _MAX_MATRIX_DIMENSION:
        raise ScientificMethodError("matrix must have 1 to 64 rows")
    width = None
    matrix = []
    for row_index, row in enumerate(raw):
        if type(row) is not list or not row or len(row) > _MAX_MATRIX_DIMENSION:
            raise ScientificMethodError(f"matrix[{row_index}] must be a non-empty row")
        if width is None:
            width = len(row)
        if len(row) != width:
            raise ScientificMethodError("matrix must be rectangular")
        matrix.append([
            _fraction(value, f"matrix[{row_index}][{column}]")
            for column, value in enumerate(row)
        ])
    return matrix


def rational_inverse(payload: Any) -> dict[str, Any]:
    data = _object(payload, {"matrix"})
    matrix = _fraction_matrix(data["matrix"])
    n = len(matrix)
    if any(len(row) != n for row in matrix):
        raise ScientificMethodError("inverse requires a square matrix")
    augmented = [
        row[:] + [Fraction(int(i == j)) for j in range(n)]
        for i, row in enumerate(matrix)
    ]
    for column in range(n):
        pivot = next((row for row in range(column, n) if augmented[row][column]), None)
        if pivot is None:
            raise ScientificMethodError("matrix is singular over Q and has no inverse")
        if pivot != column:
            augmented[column], augmented[pivot] = augmented[pivot], augmented[column]
        pivot_value = augmented[column][column]
        augmented[column] = [
            _bounded_fraction(value / pivot_value, "inverse pivot normalization")
            for value in augmented[column]
        ]
        for row in range(n):
            if row == column:
                continue
            factor = _bounded_fraction(
                augmented[row][column], "inverse elimination factor",
            )
            if factor:
                updated = []
                for left, right in zip(augmented[row], augmented[column]):
                    product = _bounded_fraction(
                        factor * right, "inverse elimination product",
                    )
                    updated.append(_bounded_fraction(
                        left - product, "inverse elimination",
                    ))
                augmented[row] = updated
        for row in augmented:
            for value in row:
                if (value.numerator.bit_length() > _MAX_RATIONAL_BITS
                        or value.denominator.bit_length() > _MAX_RATIONAL_BITS):
                    raise ScientificMethodError("matrix inverse exceeds the rational growth budget")
    inverse = [row[n:] for row in augmented]
    for i in range(n):
        for j in range(n):
            product = Fraction(0)
            for k in range(n):
                term = _bounded_fraction(
                    matrix[i][k] * inverse[k][j], "inverse residual product",
                )
                product = _bounded_fraction(
                    product + term, "inverse residual accumulation",
                )
            if product != Fraction(int(i == j)):
                raise ScientificMethodError("independent exact inverse residual check failed")
    return {
        "method": "math.rational_inverse.v1",
        "inverse": inverse,
        "domain": "Q",
        "exact": True,
        "verified_left_and_right_identity": True,
        "dimension": n,
    }


def rational_rank(payload: Any) -> dict[str, Any]:
    data = _object(payload, {"matrix"})
    matrix = _fraction_matrix(data["matrix"])
    rows, columns = len(matrix), len(matrix[0])
    work = [row[:] for row in matrix]
    pivot_row = 0
    pivot_columns: list[int] = []
    for column in range(columns):
        pivot = next((row for row in range(pivot_row, rows) if work[row][column]), None)
        if pivot is None:
            continue
        if pivot != pivot_row:
            work[pivot_row], work[pivot] = work[pivot], work[pivot_row]
        divisor = work[pivot_row][column]
        work[pivot_row] = [
            _bounded_fraction(value / divisor, "rank pivot normalization")
            for value in work[pivot_row]
        ]
        for row in range(rows):
            if row == pivot_row:
                continue
            factor = _bounded_fraction(work[row][column], "rank elimination factor")
            if factor:
                updated = []
                for left, right in zip(work[row], work[pivot_row]):
                    product = _bounded_fraction(
                        factor * right, "rank elimination product",
                    )
                    updated.append(_bounded_fraction(
                        left - product, "rank elimination",
                    ))
                work[row] = updated
        pivot_columns.append(column)
        pivot_row += 1
        if any(
            value.numerator.bit_length() > _MAX_RATIONAL_BITS
            or value.denominator.bit_length() > _MAX_RATIONAL_BITS
            for row in work for value in row
        ):
            raise ScientificMethodError("row reduction exceeds the rational growth budget")
        if pivot_row == rows:
            break
    if any(
        value.numerator.bit_length() > _MAX_RATIONAL_BITS
        or value.denominator.bit_length() > _MAX_RATIONAL_BITS
        for row in work for value in row
    ):
        raise ScientificMethodError("row reduction exceeds the rational growth budget")
    return {
        "method": "math.rational_rank.v1",
        "rank": len(pivot_columns),
        "pivot_columns_zero_based": pivot_columns,
        "row_reduced_echelon_form": work,
        "domain": "Q",
        "exact": True,
    }


def polynomial_calculus(payload: Any, *, integrate: bool) -> dict[str, Any]:
    data = _object(payload, {"expression", "variable"})
    variable = data["variable"]
    if type(variable) is not str or _NAME_RE.fullmatch(variable) is None:
        raise ScientificMethodError("variable must be a valid identifier")
    try:
        node = _validate_node(data["expression"])
        polynomial = _poly_from_node(node, [0])
    except ExactMathError as exc:
        raise ScientificMethodError(str(exc)) from exc

    transformed: dict[tuple[tuple[str, int], ...], Fraction] = {}
    for monomial, coefficient in polynomial.items():
        powers = dict(monomial)
        exponent = powers.get(variable, 0)
        if integrate:
            divisor = exponent + 1
            powers[variable] = divisor
            new_coefficient = coefficient / divisor
        else:
            if exponent == 0:
                continue
            new_coefficient = coefficient * exponent
            if exponent == 1:
                powers.pop(variable)
            else:
                powers[variable] = exponent - 1
        new_monomial = tuple(sorted((name, power) for name, power in powers.items() if power))
        if (new_coefficient.numerator.bit_length() > _MAX_RATIONAL_BITS
                or new_coefficient.denominator.bit_length() > _MAX_RATIONAL_BITS):
            raise ScientificMethodError("polynomial calculus exceeds the rational coefficient budget")
        transformed[new_monomial] = _bounded_fraction(
            transformed.get(new_monomial, Fraction(0)) + new_coefficient,
            "polynomial calculus coefficient accumulation",
        )
    result_terms = _poly_terms(transformed)
    return {
        "method": (
            "math.polynomial.antiderivative.v1" if integrate
            else "math.polynomial.derivative.v1"
        ),
        "variable": variable,
        "terms": result_terms,
        "coefficient_domain": "Q",
        "exact": True,
        "integration_constant": "zero" if integrate else None,
        "verification_scope": "formal polynomial differentiation/integration over Q",
    }


def _decimal(value: Any, label: str) -> Decimal:
    if type(value) is bool or type(value) not in (str, int):
        raise ScientificMethodError(label + " must be an integer or decimal string")
    try:
        result = Decimal(value)
    except (InvalidOperation, ValueError) as exc:
        raise ScientificMethodError(label + " must be a valid decimal") from exc
    if not result.is_finite() or abs(result.adjusted()) > 100_000:
        raise ScientificMethodError(label + " must be finite and within the exponent budget")
    return result


def logistic_growth(payload: Any) -> dict[str, Any]:
    data = _object(payload, {"initial_population", "carrying_capacity", "rate_per_time", "time"})
    initial = _decimal(data["initial_population"], "initial_population")
    capacity = _decimal(data["carrying_capacity"], "carrying_capacity")
    rate = _decimal(data["rate_per_time"], "rate_per_time")
    elapsed = _decimal(data["time"], "time")
    if initial <= 0 or capacity <= 0 or initial > capacity or rate < 0 or elapsed < 0:
        raise ScientificMethodError(
            "require 0 < initial_population <= carrying_capacity, non-negative rate and time"
        )
    with localcontext(Context(prec=80, Emin=-100_000, Emax=100_000)):
        exponent = -(rate * elapsed)
        if abs(exponent) > Decimal("10000"):
            raise ScientificMethodError("logistic exponent exceeds the numeric stability budget")
        ratio = (capacity - initial) / initial
        population = capacity / (Decimal(1) + ratio * exponent.exp())
    return {
        "method": "biology.logistic_growth.v1",
        "predicted_population": +population,
        "initial_population": initial,
        "carrying_capacity": capacity,
        "rate_per_time": rate,
        "time": elapsed,
        "model": "N(t)=K/(1+((K-N0)/N0)*exp(-r*t))",
        "assumptions": [
            "closed population", "constant carrying capacity",
            "constant per-capita intrinsic growth rate",
            "no age structure, migration, stochasticity or spatial effects",
        ],
    }


def fisher_exact_2x2(payload: Any) -> dict[str, Any]:
    data = _object(payload, {
        "treatment_events", "treatment_non_events", "control_events", "control_non_events",
    })
    keys = ("treatment_events", "treatment_non_events", "control_events", "control_non_events")
    counts = {}
    for key in keys:
        value = data[key]
        if type(value) is not int or value < 0:
            raise ScientificMethodError(key + " must be a non-negative integer")
        counts[key] = value
    a, b, c, d = (counts[key] for key in keys)
    total = a + b + c + d
    if total == 0 or total > 5_000:
        raise ScientificMethodError("Fisher exact test requires a total sample size in [1, 5000]")

    row_one = a + b
    successes = a + c
    observed = Fraction(
        math.comb(successes, a) * math.comb(total - successes, row_one - a),
        math.comb(total, row_one),
    )
    minimum = max(0, row_one - (total - successes))
    maximum = min(row_one, successes)
    two_sided = Fraction(0)
    support_size = maximum - minimum + 1
    if support_size > 5_001:
        raise ScientificMethodError("Fisher exact support exceeds its configured bound")
    for value in range(minimum, maximum + 1):
        probability = Fraction(
            math.comb(successes, value)
            * math.comb(total - successes, row_one - value),
            math.comb(total, row_one),
        )
        if probability <= observed:
            two_sided += probability
    return {
        "method": "clinical.fisher_exact_2x2.v1",
        "two_sided_p_value_exact": two_sided,
        "observed_table_probability": observed,
        "table": [[a, b], [c, d]],
        "sample_size": total,
        "analysis_scope": (
            "two-sided Fisher exact conditional test; association under fixed margins, "
            "not causality, treatment efficacy, safety, or clinical advice"
        ),
    }


def random_effects_meta_analysis(payload: Any) -> dict[str, Any]:
    """Fixed-effect and DerSimonian-Laird random-effects synthesis of independent estimates."""
    data = _object(payload, {"studies"})
    studies = data["studies"]
    if type(studies) is not list or not 2 <= len(studies) <= 200:
        raise ScientificMethodError("meta-analysis requires 2 to 200 independent studies")
    identifiers: set[str] = set()
    effects: list[float] = []
    variances: list[float] = []
    for index, study in enumerate(studies):
        if type(study) is not dict or set(study) != {"study_id", "effect", "standard_error"}:
            raise ScientificMethodError(
                f"studies[{index}] must contain study_id, effect and standard_error"
            )
        identifier = study["study_id"]
        if (type(identifier) is not str or not identifier or len(identifier) > 128
                or identifier in identifiers):
            raise ScientificMethodError("study_id values must be unique non-empty strings")
        identifiers.add(identifier)
        effect = _decimal(study["effect"], f"studies[{index}].effect")
        standard_error = _decimal(
            study["standard_error"], f"studies[{index}].standard_error",
        )
        if abs(effect) > Decimal("1000000") or not Decimal(0) < standard_error <= Decimal("1000000"):
            raise ScientificMethodError("effects must be bounded and standard errors strictly positive")
        effect_value = float(effect)
        standard_error_value = float(standard_error)
        variance = standard_error_value * standard_error_value
        if (not math.isfinite(effect_value) or not math.isfinite(variance)
                or variance <= 0.0 or standard_error_value < 1e-75):
            raise ScientificMethodError(
                "effect and standard error must remain representable in the bounded binary64 model"
            )
        effects.append(effect_value)
        variances.append(variance)

    fixed_weights = [1.0 / variance for variance in variances]
    fixed_weight_sum = math.fsum(fixed_weights)
    if not math.isfinite(fixed_weight_sum) or fixed_weight_sum <= 0.0:
        raise ScientificMethodError("fixed-effect weight accumulation exceeds the binary64 budget")
    fixed_mean = math.fsum(
        weight * effect for weight, effect in zip(fixed_weights, effects)
    ) / fixed_weight_sum
    q_statistic = math.fsum(
        weight * (effect - fixed_mean) ** 2
        for weight, effect in zip(fixed_weights, effects)
    )
    if not math.isfinite(fixed_mean) or not math.isfinite(q_statistic):
        raise ScientificMethodError("fixed-effect estimate or heterogeneity statistic is non-finite")
    degrees_freedom = len(studies) - 1
    c_value = fixed_weight_sum - math.fsum(
        weight * weight for weight in fixed_weights
    ) / fixed_weight_sum
    tau_squared = (
        max(0.0, (q_statistic - degrees_freedom) / c_value)
        if c_value > 0.0 else 0.0
    )
    random_weights = [1.0 / (variance + tau_squared) for variance in variances]
    random_weight_sum = math.fsum(random_weights)
    if not math.isfinite(tau_squared) or not math.isfinite(random_weight_sum) or random_weight_sum <= 0.0:
        raise ScientificMethodError("random-effects variance or weight accumulation is non-finite")
    random_mean = math.fsum(
        weight * effect for weight, effect in zip(random_weights, effects)
    ) / random_weight_sum
    fixed_se = math.sqrt(1.0 / fixed_weight_sum)
    random_se = math.sqrt(1.0 / random_weight_sum)
    z_critical = 1.959963984540054
    fixed_z = fixed_mean / fixed_se
    random_z = random_mean / random_se
    if not all(math.isfinite(value) for value in (
        fixed_se, random_mean, random_se, fixed_z, random_z,
    )):
        raise ScientificMethodError("pooled estimate or uncertainty exceeds the binary64 budget")
    i_squared = (
        max(0.0, (q_statistic - degrees_freedom) / q_statistic) * 100.0
        if q_statistic > 0.0 else 0.0
    )
    warnings = []
    if tau_squared == 0.0:
        warnings.append("estimated_between_study_variance_is_zero")
    if i_squared >= 75.0:
        warnings.append("substantial_statistical_heterogeneity")
    if i_squared >= 50.0:
        warnings.append("moderate_or_greater_statistical_heterogeneity")
    return {
        "method": "statistics.random_effects_meta_analysis_dl.v1",
        "study_count": len(studies),
        "study_ids": [study["study_id"] for study in studies],
        "fixed_effect": {
            "estimate": fixed_mean,
            "standard_error": fixed_se,
            "confidence_interval_95": [
                fixed_mean - z_critical * fixed_se,
                fixed_mean + z_critical * fixed_se,
            ],
            "z_statistic": fixed_z,
            "two_sided_p_value_normal_approximation": math.erfc(abs(fixed_z) / math.sqrt(2.0)),
        },
        "random_effects_der_simonian_laird": {
            "estimate": random_mean,
            "standard_error": random_se,
            "confidence_interval_95": [
                random_mean - z_critical * random_se,
                random_mean + z_critical * random_se,
            ],
            "z_statistic": random_z,
            "two_sided_p_value_normal_approximation": math.erfc(abs(random_z) / math.sqrt(2.0)),
            "between_study_variance_tau_squared": tau_squared,
        },
        "heterogeneity": {
            "cochran_q": q_statistic,
            "degrees_of_freedom": degrees_freedom,
            "i_squared_percent": i_squared,
            "interpretation": (
                "I-squared describes the proportion of observed dispersion attributed "
                "to between-study heterogeneity under this model; it is not a measure "
                "of the magnitude or clinical importance of heterogeneity"
            ),
        },
        "warnings": warnings,
        "assumptions": [
            "each study contributes one independent approximately normal effect estimate",
            "standard errors are known or treated as fixed and are strictly positive",
            "DerSimonian-Laird method-of-moments estimator for between-study variance",
            "Wald normal confidence intervals and p-values; no small-sample correction",
            "no adjustment for publication bias, dependent effects, or study-level confounding",
        ],
        "verification_scope": (
            "numerical synthesis of supplied effect estimates and standard errors; "
            "does not validate source studies, causal identification, clinical relevance, "
            "or the suitability of the effect scale"
        ),
    }


def _ode_eval(raw: Any, variables: dict[str, float], *, depth: int = 0,
              counter: list[int] | None = None) -> float:
    if counter is None:
        counter = [0]
    counter[0] += 1
    if depth > _MAX_ODE_AST_DEPTH or counter[0] > _MAX_ODE_AST_NODES:
        raise ScientificMethodError("ODE derivative expression exceeds its structural budget")
    if type(raw) is not dict or type(raw.get("op")) is not str:
        raise ScientificMethodError("ODE derivative nodes must be typed objects")
    operation = raw["op"]
    if operation == "const":
        if set(raw) != {"op", "value"} or type(raw["value"]) not in (str, int, float):
            raise ScientificMethodError("ODE constants must be numeric strings or numbers")
        if type(raw["value"]) is float and not math.isfinite(raw["value"]):
            raise ScientificMethodError("ODE constants must be finite")
        try:
            value = float(raw["value"])
        except (ValueError, OverflowError) as exc:
            raise ScientificMethodError("invalid ODE constant") from exc
        if not math.isfinite(value):
            raise ScientificMethodError("ODE constants must be finite binary64 values")
        return value
    if operation == "var":
        if (set(raw) != {"op", "name"} or type(raw["name"]) is not str
                or raw["name"] not in {"x", "t"}):
            raise ScientificMethodError("ODE variables are limited to x (state) and t (time)")
        return variables[raw["name"]]
    if operation not in {"add", "sub", "mul", "div", "pow", "neg", "sin", "cos", "exp"}:
        raise ScientificMethodError("unsupported ODE derivative operation")
    if set(raw) != {"op", "args"} or type(raw["args"]) is not list:
        raise ScientificMethodError("ODE operation requires an args list")
    args = raw["args"]
    expected = 1 if operation in {"neg", "sin", "cos", "exp"} else 2
    if len(args) != expected:
        raise ScientificMethodError(operation + " has the wrong number of arguments")
    values = [
        _ode_eval(item, variables, depth=depth + 1, counter=counter)
        for item in args
    ]
    try:
        if operation == "add":
            result = values[0] + values[1]
        elif operation == "sub":
            result = values[0] - values[1]
        elif operation == "mul":
            result = values[0] * values[1]
        elif operation == "div":
            if values[1] == 0:
                raise ScientificMethodError("ODE derivative division by zero")
            result = values[0] / values[1]
        elif operation == "pow":
            if abs(values[1]) > 16:
                raise ScientificMethodError("ODE power exponent magnitude is limited to 16")
            result = values[0] ** values[1]
        elif operation == "neg":
            result = -values[0]
        elif operation == "sin":
            result = math.sin(values[0])
        elif operation == "cos":
            result = math.cos(values[0])
        else:
            if values[0] > 700:
                raise ScientificMethodError("ODE exponential argument exceeds the binary64 budget")
            result = math.exp(values[0])
    except (OverflowError, ValueError, ZeroDivisionError) as exc:
        raise ScientificMethodError("ODE derivative left the supported finite domain") from exc
    if not math.isfinite(result):
        raise ScientificMethodError("ODE derivative produced a non-finite value")
    return result


def _rk4(expression: Any, t_start: float, t_end: float, initial: float, steps: int) -> float:
    h = (t_end - t_start) / steps
    value = initial
    time_value = t_start

    def derivative(t: float, x: float) -> float:
        return _ode_eval(expression, {"t": t, "x": x})

    for _ in range(steps):
        k1 = derivative(time_value, value)
        k2 = derivative(time_value + h / 2, value + h * k1 / 2)
        k3 = derivative(time_value + h / 2, value + h * k2 / 2)
        k4 = derivative(time_value + h, value + h * k3)
        value += (h / 6) * (k1 + 2 * k2 + 2 * k3 + k4)
        time_value += h
        if not math.isfinite(value):
            raise ScientificMethodError("RK4 integration produced a non-finite state")
    return value


def scalar_ode_rk4(payload: Any) -> dict[str, Any]:
    data = _object(payload, {"derivative", "initial_value", "time_start", "time_end", "steps"})
    try:
        initial = float(_decimal(data["initial_value"], "initial_value"))
        start = float(_decimal(data["time_start"], "time_start"))
        end = float(_decimal(data["time_end"], "time_end"))
    except (OverflowError, ValueError) as exc:
        raise ScientificMethodError("ODE initial state and time values must fit finite binary64") from exc
    steps = data["steps"]
    if (not all(math.isfinite(value) for value in (initial, start, end))
            or end <= start or type(steps) is not int or not 1 <= steps <= _MAX_ODE_STEPS):
        raise ScientificMethodError("RK4 requires finite state, increasing time and 1..25000 steps")
    # Validate shape before running both grids; the interpreter rechecks every evaluation.
    _ode_eval(data["derivative"], {"t": start, "x": initial})
    coarse = _rk4(data["derivative"], start, end, initial, steps)
    refined = _rk4(data["derivative"], start, end, initial, steps * 2)
    estimated_error = abs(refined - coarse) / 15.0
    return {
        "method": "physics.scalar_ode.rk4.v1",
        "initial_value": initial,
        "time_start": start,
        "time_end": end,
        "steps_coarse": steps,
        "steps_refined": steps * 2,
        "coarse_endpoint": coarse,
        "endpoint": refined,
        "estimated_global_error_abs": estimated_error,
        "integrator": "classical fourth-order Runge-Kutta with step-doubling estimate",
        "verification_scope": (
            "deterministic scalar ODE numerical integration; step-doubling is an error estimate, "
            "not a rigorous interval bound or proof of model validity"
        ),
    }


def _directed_graph(
    payload: Any,
) -> tuple[list[str], dict[str, list[str]], dict[str, list[str]]]:
    data = _object(payload, {"nodes", "edges"})
    nodes, edges = data["nodes"], data["edges"]
    if type(nodes) is not list or not 1 <= len(nodes) <= _MAX_GRAPH_NODES:
        raise ScientificMethodError("nodes must contain 1 to 2000 graph identifiers")
    if (any(type(node) is not str or not node or len(node) > 256 for node in nodes)
            or len(set(nodes)) != len(nodes)):
        raise ScientificMethodError("graph node identifiers must be unique non-empty strings")
    if type(edges) is not list or len(edges) > _MAX_GRAPH_EDGES:
        raise ScientificMethodError("edges must contain at most 20000 items")
    known = set(nodes)
    adjacency = {node: [] for node in nodes}
    reverse = {node: [] for node in nodes}
    for index, edge in enumerate(edges):
        if type(edge) is not dict or set(edge) != {"source", "target"}:
            raise ScientificMethodError(f"edges[{index}] must contain source and target")
        source, target = edge["source"], edge["target"]
        if source not in known or target not in known:
            raise ScientificMethodError(f"edges[{index}] references an unknown node")
        adjacency[source].append(target)
        reverse[target].append(source)
    for graph in (adjacency, reverse):
        for neighbors in graph.values():
            neighbors.sort()
    return sorted(nodes), adjacency, reverse


def strongly_connected_components(payload: Any) -> dict[str, Any]:
    nodes, adjacency, reverse = _directed_graph(payload)
    visited: set[str] = set()
    finish_order: list[str] = []
    for root in nodes:
        if root in visited:
            continue
        stack: list[tuple[str, bool]] = [(root, False)]
        while stack:
            node, exiting = stack.pop()
            if exiting:
                finish_order.append(node)
                continue
            if node in visited:
                continue
            visited.add(node)
            stack.append((node, True))
            for neighbor in reversed(adjacency[node]):
                if neighbor not in visited:
                    stack.append((neighbor, False))

    assigned: set[str] = set()
    components: list[list[str]] = []
    for root in reversed(finish_order):
        if root in assigned:
            continue
        component = []
        stack = [root]
        assigned.add(root)
        while stack:
            node = stack.pop()
            component.append(node)
            for neighbor in reversed(reverse[node]):
                if neighbor not in assigned:
                    assigned.add(neighbor)
                    stack.append(neighbor)
        components.append(sorted(component))
    components.sort(key=lambda component: component[0])
    return {
        "method": "cs.strongly_connected_components.v1",
        "components": components,
        "component_count": len(components),
        "algorithm": "iterative Kosaraju; deterministic lexical traversal",
    }


def _dispatch(method: str, inputs: tuple[Any, ...], parameters: dict[str, Any],
              seed: int | None) -> Any:
    del parameters, seed
    payload = _one(inputs)
    if method == "math.rational_inverse.v1":
        return rational_inverse(payload)
    if method == "math.rational_rank.v1":
        return rational_rank(payload)
    if method == "math.polynomial.derivative.v1":
        return polynomial_calculus(payload, integrate=False)
    if method == "math.polynomial.antiderivative.v1":
        return polynomial_calculus(payload, integrate=True)
    if method == "physics.scalar_ode.rk4.v1":
        return scalar_ode_rk4(payload)
    if method == "biology.logistic_growth.v1":
        return logistic_growth(payload)
    if method == "clinical.fisher_exact_2x2.v1":
        return fisher_exact_2x2(payload)
    if method == "statistics.random_effects_meta_analysis_dl.v1":
        return random_effects_meta_analysis(payload)
    if method == "cs.strongly_connected_components.v1":
        return strongly_connected_components(payload)
    raise ScientificMethodError("unknown scientific extension method")


def registered_extended_methods():
    """Return the fixed, versioned extension registry."""
    identifiers = (
        "math.rational_inverse.v1",
        "math.rational_rank.v1",
        "math.polynomial.derivative.v1",
        "math.polynomial.antiderivative.v1",
        "physics.scalar_ode.rk4.v1",
        "biology.logistic_growth.v1",
        "clinical.fisher_exact_2x2.v1",
        "statistics.random_effects_meta_analysis_dl.v1",
        "cs.strongly_connected_components.v1",
    )
    return {
        identifier: (
            lambda inputs, parameters, seed, identifier=identifier:
            _dispatch(identifier, inputs, parameters, seed)
        )
        for identifier in identifiers
    }
