"""High-precision Decimal matrix arithmetic with bounded work and residual checks."""
from __future__ import annotations

from decimal import Context, Decimal, localcontext
from typing import Any

from engine.exact_math import (
    MAX_DECIMAL_PRECISION,
    MAX_DECIMAL_EXPONENT,
    _ROUNDING_MODES,
    _decimal_input,
)


_MAX_MATRIX_DIMENSION = 64
_MAX_MATRIX_MULTIPLICATIONS = 200_000


class DecimalLinearAlgebraError(ValueError):
    """Invalid Decimal matrix or exhausted numerical resource budget."""


def _precision_value(precision: Any, rounding: Any) -> tuple[int, str]:
    if type(precision) is not int or not 2 <= precision <= MAX_DECIMAL_PRECISION:
        raise DecimalLinearAlgebraError(
            f"precision must be an integer in [2, {MAX_DECIMAL_PRECISION}]"
        )
    if type(rounding) is not str or rounding not in _ROUNDING_MODES:
        raise DecimalLinearAlgebraError("rounding must be a supported Decimal rounding mode")
    return precision, rounding


def _precision(parameters: dict[str, Any]) -> tuple[int, str]:
    return _precision_value(
        parameters.get("precision", 80),
        parameters.get("rounding", "ROUND_HALF_EVEN"),
    )


def _matrix(raw: Any, label: str) -> list[list[Decimal]]:
    if type(raw) is not list or not 1 <= len(raw) <= _MAX_MATRIX_DIMENSION:
        raise DecimalLinearAlgebraError(
            f"{label} must have 1 to {_MAX_MATRIX_DIMENSION} rows"
        )
    width = None
    result = []
    for row_index, row in enumerate(raw):
        if type(row) is not list or not 1 <= len(row) <= _MAX_MATRIX_DIMENSION:
            raise DecimalLinearAlgebraError(
                f"{label}[{row_index}] must have 1 to {_MAX_MATRIX_DIMENSION} columns"
            )
        if width is None:
            width = len(row)
        if len(row) != width:
            raise DecimalLinearAlgebraError(label + " must be rectangular")
        try:
            result.append([_decimal_input(value) for value in row])
        except (ValueError, ArithmeticError) as exc:
            raise DecimalLinearAlgebraError(
                label + " contains an invalid Decimal value"
            ) from exc
    return result


def _vector(raw: Any, size: int, label: str) -> list[Decimal]:
    if type(raw) is not list or len(raw) != size:
        raise DecimalLinearAlgebraError(label + " must match the matrix row count")
    try:
        return [_decimal_input(value) for value in raw]
    except (ValueError, ArithmeticError) as exc:
        raise DecimalLinearAlgebraError(label + " contains an invalid Decimal value") from exc


def _context(precision: int, rounding: str) -> Context:
    return Context(
        prec=precision,
        rounding=_ROUNDING_MODES[rounding],
        Emin=-MAX_DECIMAL_EXPONENT,
        Emax=MAX_DECIMAL_EXPONENT,
    )


def _finite(value: Decimal, label: str) -> Decimal:
    if not value.is_finite():
        raise DecimalLinearAlgebraError(label + " produced a non-finite Decimal result")
    if value != 0 and abs(value.adjusted()) > MAX_DECIMAL_EXPONENT:
        raise DecimalLinearAlgebraError(label + " exceeded the Decimal exponent budget")
    return value


def decimal_matrix_multiply(payload: Any, *, precision: int = 80,
                            rounding: str = "ROUND_HALF_EVEN") -> dict[str, Any]:
    if type(payload) is not dict or set(payload) != {"left", "right"}:
        raise DecimalLinearAlgebraError("matrix multiply input requires exactly left and right")
    precision, rounding = _precision_value(precision, rounding)
    left = _matrix(payload["left"], "left")
    right = _matrix(payload["right"], "right")
    if len(left[0]) != len(right):
        raise DecimalLinearAlgebraError("matrix dimensions are not conformable")
    products = len(left) * len(right) * len(right[0])
    if products > _MAX_MATRIX_MULTIPLICATIONS:
        raise DecimalLinearAlgebraError("Decimal matrix product exceeds its multiplication budget")
    transposed = list(zip(*right))
    with localcontext(_context(precision, rounding)):
        result = []
        for row in left:
            output_row = []
            for column in transposed:
                total = Decimal(0)
                for a, b in zip(row, column):
                    product = _finite(a * b, "matrix scalar product")
                    total = _finite(total + product, "matrix accumulation")
                output_row.append(total)
            result.append(output_row)
    return {
        "method": "math.decimal_matrix_multiply.v1",
        "matrix": result,
        "precision": precision,
        "rounding": rounding,
        "scalar_products": products,
        "numeric_domain": "arbitrary_precision_base_10",
        "exactness": (
            "Decimal operations rounded according to the declared context; "
            "not exact rational arithmetic"
        ),
    }


def decimal_solve_linear_system(payload: Any, *, precision: int = 80,
                                rounding: str = "ROUND_HALF_EVEN") -> dict[str, Any]:
    if type(payload) is not dict or set(payload) != {"matrix", "vector"}:
        raise DecimalLinearAlgebraError(
            "linear solve input requires exactly matrix and vector"
        )
    precision, rounding = _precision_value(precision, rounding)
    matrix = _matrix(payload["matrix"], "matrix")
    n = len(matrix)
    if any(len(row) != n for row in matrix):
        raise DecimalLinearAlgebraError("linear solve requires a square matrix")
    vector = _vector(payload["vector"], n, "vector")
    operations = n * n * n
    if operations > _MAX_MATRIX_MULTIPLICATIONS:
        raise DecimalLinearAlgebraError("Decimal linear solve exceeds its operation budget")
    original_matrix = [row[:] for row in matrix]
    original_vector = vector[:]

    # Guard digits reduce elimination-roundoff; results are rounded back to the
    # caller's declared precision only after the solve is complete.
    with localcontext(_context(min(MAX_DECIMAL_PRECISION, precision + 16), rounding)):
        a = [row[:] for row in matrix]
        b = vector[:]
        for column in range(n):
            pivot_row = max(
                range(column, n),
                key=lambda row_index: abs(a[row_index][column]),
            )
            pivot_value = a[pivot_row][column]
            if pivot_value == 0:
                raise DecimalLinearAlgebraError("linear system is singular in the Decimal domain")
            if pivot_row != column:
                a[column], a[pivot_row] = a[pivot_row], a[column]
                b[column], b[pivot_row] = b[pivot_row], b[column]
            pivot_value = a[column][column]
            for row_index in range(column + 1, n):
                if a[row_index][column] == 0:
                    continue
                factor = _finite(
                    a[row_index][column] / pivot_value,
                    "linear elimination factor",
                )
                a[row_index][column] = Decimal(0)
                for j in range(column + 1, n):
                    product = _finite(
                        factor * a[column][j], "linear elimination product",
                    )
                    a[row_index][j] = _finite(
                        a[row_index][j] - product, "linear elimination",
                    )
                product = _finite(
                    factor * b[column], "right-hand-side elimination product",
                )
                b[row_index] = _finite(
                    b[row_index] - product, "right-hand-side elimination",
                )

        solution = [Decimal(0)] * n
        for row_index in range(n - 1, -1, -1):
            remainder = b[row_index]
            for j in range(row_index + 1, n):
                product = _finite(
                    a[row_index][j] * solution[j], "back-substitution product",
                )
                remainder = _finite(
                    remainder - product, "back-substitution accumulation",
                )
            solution[row_index] = _finite(
                remainder / a[row_index][row_index], "linear solution",
            )

        with localcontext(_context(precision, rounding)):
            solution = [+value for value in solution]

        residual = []
        for i in range(n):
            predicted = Decimal(0)
            for j in range(n):
                product = _finite(
                    original_matrix[i][j] * solution[j], "residual product",
                )
                predicted = _finite(
                    predicted + product, "residual accumulation",
                )
            residual.append(_finite(
                predicted - original_vector[i], "linear residual",
            ))
        residual_linf = max((abs(value) for value in residual), default=Decimal(0))

    return {
        "method": "math.decimal_solve_linear_system.v1",
        "solution": solution,
        "residual": residual,
        "residual_linf": residual_linf,
        "precision": precision,
        "rounding": rounding,
        "solver": "Decimal Gaussian elimination with partial pivoting",
        "numeric_domain": "arbitrary_precision_base_10",
        "residual_checked": True,
        "verification_scope": (
            "residual evaluated under the declared Decimal context; small residual does not "
            "prove good conditioning or bound forward error"
        ),
    }


def _multiply_method(inputs: tuple[Any, ...], parameters: dict[str, Any],
                     seed: int | None) -> dict[str, Any]:
    del seed
    if type(inputs) is not tuple or len(inputs) != 1:
        raise DecimalLinearAlgebraError("Decimal matrix multiply requires one input artifact")
    precision, rounding = _precision(parameters)
    return decimal_matrix_multiply(
        inputs[0], precision=precision, rounding=rounding,
    )


def _solve_method(inputs: tuple[Any, ...], parameters: dict[str, Any],
                  seed: int | None) -> dict[str, Any]:
    del seed
    if type(inputs) is not tuple or len(inputs) != 1:
        raise DecimalLinearAlgebraError("Decimal linear solve requires one input artifact")
    precision, rounding = _precision(parameters)
    return decimal_solve_linear_system(
        inputs[0], precision=precision, rounding=rounding,
    )


def registered_decimal_linear_algebra_methods():
    """Return fixed high-precision Decimal matrix methods."""
    return {
        "math.decimal_matrix_multiply.v1": _multiply_method,
        "math.decimal_solve_linear_system.v1": _solve_method,
    }
