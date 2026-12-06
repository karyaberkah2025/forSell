"""Exact unit-aware scalar expression evaluation for scientific computation.

Values are represented as rational numbers in SI base units.  This avoids
silently mixing incompatible units or introducing binary floating-point error
in dimensional checks.  The supported unit catalogue is explicit and bounded.
"""
from __future__ import annotations

from fractions import Fraction
import re
from typing import Any


class DimensionalAnalysisError(ValueError):
    """Invalid quantity, incompatible dimensions, or exhausted resource budget."""


_MAX_AST_NODES = 256
_MAX_AST_DEPTH = 32
_MAX_RATIONAL_BITS = 13_000
_MAX_ABS_EXPONENT = 32
_VALUE_RE = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:/[+-]?[0-9]+)?(?:[eE][+-]?[0-9]+)?\Z", re.ASCII)

# Dimension order: length, mass, time, electric current, temperature,
# amount of substance, luminous intensity.  Each scale converts to SI.
_D0 = (0, 0, 0, 0, 0, 0, 0)
_UNITS: dict[str, tuple[Fraction, tuple[int, ...]]] = {
    "1": (Fraction(1), _D0),
    "m": (Fraction(1), (1, 0, 0, 0, 0, 0, 0)),
    "km": (Fraction(1000), (1, 0, 0, 0, 0, 0, 0)),
    "cm": (Fraction(1, 100), (1, 0, 0, 0, 0, 0, 0)),
    "mm": (Fraction(1, 1000), (1, 0, 0, 0, 0, 0, 0)),
    "um": (Fraction(1, 1_000_000), (1, 0, 0, 0, 0, 0, 0)),
    "kg": (Fraction(1), (0, 1, 0, 0, 0, 0, 0)),
    "g": (Fraction(1, 1000), (0, 1, 0, 0, 0, 0, 0)),
    "mg": (Fraction(1, 1_000_000), (0, 1, 0, 0, 0, 0, 0)),
    "s": (Fraction(1), (0, 0, 1, 0, 0, 0, 0)),
    "min": (Fraction(60), (0, 0, 1, 0, 0, 0, 0)),
    "h": (Fraction(3600), (0, 0, 1, 0, 0, 0, 0)),
    "A": (Fraction(1), (0, 0, 0, 1, 0, 0, 0)),
    "K": (Fraction(1), (0, 0, 0, 0, 1, 0, 0)),
    "mol": (Fraction(1), (0, 0, 0, 0, 0, 1, 0)),
    "cd": (Fraction(1), (0, 0, 0, 0, 0, 0, 1)),
    "Hz": (Fraction(1), (0, 0, -1, 0, 0, 0, 0)),
    "N": (Fraction(1), (1, 1, -2, 0, 0, 0, 0)),
    "J": (Fraction(1), (2, 1, -2, 0, 0, 0, 0)),
    "W": (Fraction(1), (2, 1, -3, 0, 0, 0, 0)),
    "Pa": (Fraction(1), (-1, 1, -2, 0, 0, 0, 0)),
    "C": (Fraction(1), (0, 0, 1, 1, 0, 0, 0)),
    "V": (Fraction(1), (2, 1, -3, -1, 0, 0, 0)),
    "ohm": (Fraction(1), (2, 1, -3, -2, 0, 0, 0)),
    "L": (Fraction(1, 1000), (3, 0, 0, 0, 0, 0, 0)),
    "mL": (Fraction(1, 1_000_000), (3, 0, 0, 0, 0, 0, 0)),
    "mol_per_m3": (Fraction(1), (-3, 0, 0, 0, 0, 1, 0)),
    "mol_per_L": (Fraction(1000), (-3, 0, 0, 0, 0, 1, 0)),
    "g_per_L": (Fraction(1), (-3, 1, 0, 0, 0, 0, 0)),
}


def _bounded(value: Fraction, label: str) -> Fraction:
    if (value.numerator.bit_length() > _MAX_RATIONAL_BITS
            or value.denominator.bit_length() > _MAX_RATIONAL_BITS):
        raise DimensionalAnalysisError(label + " exceeds the 13000-bit rational budget")
    return value


def _number(value: Any) -> Fraction:
    if type(value) is int:
        parsed = Fraction(value)
    elif type(value) is str and len(value) <= _MAX_RATIONAL_BITS * 2:
        if not _VALUE_RE.fullmatch(value):
            raise DimensionalAnalysisError("quantity values must be decimal or rational strings")
        try:
            parsed = Fraction(value)
        except (ValueError, ZeroDivisionError, OverflowError) as exc:
            raise DimensionalAnalysisError("quantity value is not a valid finite rational") from exc
    else:
        raise DimensionalAnalysisError("quantity value must be an integer or decimal/rational string")
    return _bounded(parsed, "quantity value")


def _validate_dimensions(dimensions: tuple[int, ...]) -> tuple[int, ...]:
    if len(dimensions) != 7 or any(type(value) is not int or abs(value) > 128 for value in dimensions):
        raise DimensionalAnalysisError("dimension vector exceeds supported exponent bounds")
    return dimensions


def _combine_dimensions(left: tuple[int, ...], right: tuple[int, ...], sign: int) -> tuple[int, ...]:
    return _validate_dimensions(tuple(a + sign * b for a, b in zip(left, right)))


def _evaluate(raw: Any, *, depth: int, counter: list[int]) -> tuple[Fraction, tuple[int, ...]]:
    counter[0] += 1
    if counter[0] > _MAX_AST_NODES or depth > _MAX_AST_DEPTH:
        raise DimensionalAnalysisError("quantity expression exceeds the AST depth or node budget")
    if type(raw) is not dict or type(raw.get("op")) is not str:
        raise DimensionalAnalysisError("quantity expression nodes must be typed objects")
    operation = raw["op"]

    if operation == "quantity":
        if set(raw) != {"op", "value", "unit"} or type(raw["unit"]) is not str:
            raise DimensionalAnalysisError("quantity nodes require exactly value and unit")
        unit = _UNITS.get(raw["unit"])
        if unit is None:
            raise DimensionalAnalysisError("unit is not in the versioned SI catalogue")
        magnitude = _number(raw["value"])
        scale, dimensions = unit
        return _bounded(magnitude * scale, "scaled quantity"), dimensions

    if operation == "pow":
        if set(raw) != {"op", "base", "exponent"}:
            raise DimensionalAnalysisError("power nodes require base and integer exponent")
        exponent = raw["exponent"]
        if type(exponent) is not int or not -_MAX_ABS_EXPONENT <= exponent <= _MAX_ABS_EXPONENT:
            raise DimensionalAnalysisError("quantity exponent must be an integer in [-32, 32]")
        base_value, base_dimensions = _evaluate(
            raw["base"], depth=depth + 1, counter=counter,
        )
        if base_value == 0 and exponent < 0:
            raise DimensionalAnalysisError("zero quantity cannot have a negative power")
        try:
            value = base_value ** exponent
        except (OverflowError, ZeroDivisionError) as exc:
            raise DimensionalAnalysisError("quantity power is outside the supported domain") from exc
        dimensions = _validate_dimensions(tuple(item * exponent for item in base_dimensions))
        return _bounded(value, "powered quantity"), dimensions

    if operation not in {"add", "sub", "mul", "div"} or set(raw) != {"op", "args"}:
        raise DimensionalAnalysisError("unsupported quantity expression operation")
    args = raw["args"]
    if type(args) is not list or len(args) != 2:
        raise DimensionalAnalysisError(operation + " requires exactly two arguments")
    left_value, left_dimensions = _evaluate(args[0], depth=depth + 1, counter=counter)
    right_value, right_dimensions = _evaluate(args[1], depth=depth + 1, counter=counter)

    if operation in {"add", "sub"}:
        if left_dimensions != right_dimensions:
            raise DimensionalAnalysisError("addition and subtraction require identical physical dimensions")
        value = left_value + right_value if operation == "add" else left_value - right_value
        dimensions = left_dimensions
    elif operation == "mul":
        value = left_value * right_value
        dimensions = _combine_dimensions(left_dimensions, right_dimensions, 1)
    else:
        if right_value == 0:
            raise DimensionalAnalysisError("quantity division by zero")
        value = left_value / right_value
        dimensions = _combine_dimensions(left_dimensions, right_dimensions, -1)
    return _bounded(value, "quantity result"), dimensions


def _si_unit(dimensions: tuple[int, ...]) -> str:
    names = ("m", "kg", "s", "A", "K", "mol", "cd")
    numerator = []
    denominator = []
    for name, exponent in zip(names, dimensions):
        if exponent > 0:
            numerator.append(name if exponent == 1 else f"{name}^{exponent}")
        elif exponent < 0:
            power = -exponent
            denominator.append(name if power == 1 else f"{name}^{power}")
    top = "*".join(numerator) if numerator else "1"
    return top if not denominator else top + "/" + "*".join(denominator)


def evaluate_quantity_expression(expression: Any) -> dict[str, Any]:
    """Evaluate a unit-aware expression exactly in SI base units."""
    value, dimensions = _evaluate(expression, depth=0, counter=[0])
    labels = ("length", "mass", "time", "electric_current",
              "thermodynamic_temperature", "amount_of_substance", "luminous_intensity")
    return {
        "method": "science.quantity.evaluate.v1",
        "value_si": value,
        "si_unit": _si_unit(dimensions),
        "dimension_vector": dict(zip(labels, dimensions)),
        "exact": True,
        "numeric_domain": "rational_exact",
        "verification_scope": (
            "exact unit conversion and algebraic dimensional consistency over SI base dimensions; "
            "does not validate the physical model or measured inputs"
        ),
    }


def _quantity_method(inputs: tuple[Any, ...], parameters: dict[str, Any], seed: int | None) -> dict[str, Any]:
    del parameters, seed
    if len(inputs) != 1 or type(inputs[0]) is not dict or set(inputs[0]) != {"expression"}:
        raise DimensionalAnalysisError("quantity experiment input requires exactly expression")
    return evaluate_quantity_expression(inputs[0]["expression"])


def registered_dimensional_methods():
    """Return the fixed, versioned dimension-analysis method registry."""
    return {"science.quantity.evaluate.v1": _quantity_method}
