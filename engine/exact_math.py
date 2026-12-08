"""Exact arithmetic and proof-producing algebra for Research Core.

This module deliberately uses only the Python standard library. Rational arithmetic
is exact. Decimal arithmetic is arbitrary precision subject to explicit context and
resource limits. Polynomial identity certificates are produced by normalization
over Q and independently rechecked by a small deterministic verifier.

The optional Lean 4 / Mathlib adapter generates a constrained theorem only from the
typed polynomial AST below. It never accepts user-supplied Lean source or commands.
A Lean result is reported as proved only when the Lean kernel accepts the generated
theorem. No external proof assistant is bundled with this package.
"""
from __future__ import annotations

from decimal import (
    Context,
    Decimal,
    InvalidOperation,
    ROUND_05UP,
    ROUND_CEILING,
    ROUND_DOWN,
    ROUND_FLOOR,
    ROUND_HALF_DOWN,
    ROUND_HALF_EVEN,
    ROUND_HALF_UP,
    ROUND_UP,
    localcontext,
)
from fractions import Fraction
import hashlib
import os
from pathlib import Path
import re
import shutil
import tempfile
from typing import Any, Iterable

from engine.artifact_store import canonicalize_to_bytes

MAX_EXPRESSION_DEPTH = 64
MAX_EXPRESSION_NODES = 512
MAX_RATIONAL_BITS = 13_000
MAX_POLYNOMIAL_TERMS = 4_096
MAX_POLYNOMIAL_DEGREE = 128
MAX_POLYNOMIAL_COEFFICIENT_BITS = 8_192
MAX_POLYNOMIAL_MULTIPLICATIONS = 1_000_000
MAX_DECIMAL_PRECISION = 13_000
MAX_DECIMAL_INPUT_CHARS = 13_000
MAX_DECIMAL_VALUES = 2_000
MAX_DECIMAL_EXPONENT = 100_000
MAX_LEAN_TIMEOUT_SECONDS = 30

_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}", re.ASCII)
_ROUNDING_MODES = {
    "ROUND_05UP": ROUND_05UP,
    "ROUND_CEILING": ROUND_CEILING,
    "ROUND_DOWN": ROUND_DOWN,
    "ROUND_FLOOR": ROUND_FLOOR,
    "ROUND_HALF_DOWN": ROUND_HALF_DOWN,
    "ROUND_HALF_EVEN": ROUND_HALF_EVEN,
    "ROUND_HALF_UP": ROUND_HALF_UP,
    "ROUND_UP": ROUND_UP,
}


class ExactMathError(ValueError):
    """An exact-arithmetic expression or proof certificate is invalid."""


def _parse_fraction(value: Any) -> Fraction:
    if type(value) is int:
        result = Fraction(value, 1)
    elif type(value) is str and value and len(value) <= MAX_DECIMAL_INPUT_CHARS:
        try:
            result = Fraction(value)
        except (ValueError, ZeroDivisionError, OverflowError) as exc:
            raise ExactMathError("rational constants must be integer, decimal, or p/q strings") from exc
    else:
        raise ExactMathError("rational constants must be integers or exact numeric strings")
    _check_fraction(result)
    return result


def _check_fraction(value: Fraction) -> Fraction:
    if (value.numerator.bit_length() > MAX_RATIONAL_BITS
            or value.denominator.bit_length() > MAX_RATIONAL_BITS):
        raise ExactMathError("rational value exceeds the configured numerator/denominator bit budget")
    return value


def _validate_name(value: Any) -> str:
    if type(value) is not str or _NAME_RE.fullmatch(value) is None:
        raise ExactMathError("variable names must match [A-Za-z][A-Za-z0-9_]{0,63}")
    return value


def _validate_node(
    node: Any,
    *,
    depth: int = 0,
    counter: list[int] | None = None,
) -> tuple[str, Any, tuple[Any, ...]]:
    if counter is None:
        counter = [0]
    counter[0] += 1
    if depth > MAX_EXPRESSION_DEPTH or counter[0] > MAX_EXPRESSION_NODES:
        raise ExactMathError("expression exceeds its depth or node budget")
    if type(node) is not dict:
        raise ExactMathError("expression nodes must be JSON objects")
    operation = node.get("op")
    if type(operation) is not str:
        raise ExactMathError("expression operation must be a string")
    if operation == "const":
        if set(node) != {"op", "value"}:
            raise ExactMathError("const nodes require exactly op and value")
        return "const", _parse_fraction(node["value"]), ()
    if operation == "var":
        if set(node) != {"op", "name"}:
            raise ExactMathError("var nodes require exactly op and name")
        return "var", _validate_name(node["name"]), ()
    if operation not in {"add", "sub", "mul", "div", "pow", "neg"}:
        raise ExactMathError("unsupported exact expression operation")
    if set(node) != {"op", "args"} or type(node["args"]) is not list:
        raise ExactMathError(operation + " nodes require an args array")
    args = tuple(
        _validate_node(item, depth=depth + 1, counter=counter)
        for item in node["args"]
    )
    required = 1 if operation == "neg" else 2
    if len(args) != required:
        raise ExactMathError(operation + " requires exactly " + str(required) + " arguments")
    return operation, None, args


def _eval_fraction_node(
    node: tuple[str, Any, tuple[Any, ...]],
    variables: dict[str, Fraction],
) -> Fraction:
    operation, value, args = node
    if operation == "const":
        return value
    if operation == "var":
        if value not in variables:
            raise ExactMathError("unbound rational variable: " + value)
        return variables[value]
    evaluated = tuple(_eval_fraction_node(item, variables) for item in args)
    if operation == "add":
        return _check_fraction(evaluated[0] + evaluated[1])
    if operation == "sub":
        return _check_fraction(evaluated[0] - evaluated[1])
    if operation == "mul":
        return _check_fraction(evaluated[0] * evaluated[1])
    if operation == "div":
        if evaluated[1] == 0:
            raise ExactMathError("division by zero")
        return _check_fraction(evaluated[0] / evaluated[1])
    if operation == "neg":
        return _check_fraction(-evaluated[0])
    if operation == "pow":
        exponent = evaluated[1]
        if exponent.denominator != 1 or abs(exponent.numerator) > 4096:
            raise ExactMathError("rational exponent must be an integer with absolute value at most 4096")
        if evaluated[0] == 0 and exponent.numerator < 0:
            raise ExactMathError("zero cannot be raised to a negative exponent")
        return _check_fraction(evaluated[0] ** exponent.numerator)
    raise ExactMathError("unsupported exact operation")


def evaluate_rational(expression: Any, variables: Any = None) -> Fraction:
    """Evaluate a bounded rational AST exactly, without binary floating-point."""
    parsed = _validate_node(expression)
    if variables is None:
        variables = {}
    if type(variables) is not dict:
        raise ExactMathError("variables must be an object mapping names to exact values")
    bindings = {
        _validate_name(name): _parse_fraction(value)
        for name, value in variables.items()
    }
    return _eval_fraction_node(parsed, bindings)


def _decimal_input(value: Any) -> Decimal:
    if type(value) is int:
        result = Decimal(value)
    elif type(value) is str and value and len(value) <= MAX_DECIMAL_INPUT_CHARS:
        try:
            result = Decimal(value)
        except InvalidOperation as exc:
            raise ExactMathError("decimal inputs must be valid base-10 numeric strings") from exc
    elif type(value) is dict and set(value) == {"$decimal"}:
        raw = value["$decimal"]
        if type(raw) is not str or not raw or len(raw) > MAX_DECIMAL_INPUT_CHARS:
            raise ExactMathError("$decimal must contain a bounded decimal string")
        try:
            result = Decimal(raw)
        except InvalidOperation as exc:
            raise ExactMathError("$decimal must contain a valid base-10 number") from exc
    else:
        raise ExactMathError(
            "high-precision inputs must be integers, decimal strings, or {$decimal: string}"
        )
    if not result.is_finite():
        raise ExactMathError("NaN and infinity are not valid scientific decimal inputs")
    if abs(result.adjusted()) > MAX_DECIMAL_EXPONENT:
        raise ExactMathError("decimal exponent exceeds the configured bound")
    return result


def _compute_pi(precision: int, rounding: str) -> Decimal:
    """Compute pi with the Chudnovsky series using guard digits."""
    with localcontext(Context(prec=precision + 12, rounding=_ROUNDING_MODES[rounding])):
        terms = precision // 14 + 2
        multiplier = 1
        linear = 13_591_409
        power = 1
        k = 6
        total = Decimal(linear)
        for index in range(1, terms):
            multiplier = multiplier * (k * k * k - 16 * k) // (index * index * index)
            linear += 545_140_134
            power *= -262_537_412_640_768_000
            total += Decimal(multiplier * linear) / Decimal(power)
            k += 12
        result = Decimal(426_880) * Decimal(10_005).sqrt() / total
    with localcontext(Context(prec=precision, rounding=_ROUNDING_MODES[rounding])):
        return +result


def calculate_decimal(
    operation: str,
    values: Iterable[Any] = (),
    *,
    precision: int = 80,
    rounding: str = "ROUND_HALF_EVEN",
) -> Decimal:
    """Run a bounded arbitrary-precision base-10 computation."""
    if type(precision) is not int or not 2 <= precision <= MAX_DECIMAL_PRECISION:
        raise ExactMathError(f"precision must be an integer in [2, {MAX_DECIMAL_PRECISION}]")
    if type(rounding) is not str or rounding not in _ROUNDING_MODES:
        raise ExactMathError("unsupported Decimal rounding mode")
    if type(operation) is not str:
        raise ExactMathError("decimal operation must be a string")
    if type(values) not in (list, tuple) or len(values) > MAX_DECIMAL_VALUES:
        raise ExactMathError("decimal values must be a bounded array")
    parsed_values = tuple(_decimal_input(value) for value in values)
    with localcontext(Context(
        prec=precision,
        rounding=_ROUNDING_MODES[rounding],
        Emin=-MAX_DECIMAL_EXPONENT,
        Emax=MAX_DECIMAL_EXPONENT,
    )):
        try:
            if operation == "pi":
                if parsed_values:
                    raise ExactMathError("pi takes no input values")
                return _compute_pi(precision, rounding)
            if operation in {"sum", "mean"}:
                if not parsed_values:
                    raise ExactMathError(operation + " requires at least one value")
                result = sum(parsed_values, Decimal(0))
                return result if operation == "sum" else result / Decimal(len(parsed_values))
            if operation in {"add", "sub", "mul", "div"}:
                if len(parsed_values) != 2:
                    raise ExactMathError(operation + " requires exactly two values")
                left, right = parsed_values
                if operation == "add":
                    return left + right
                if operation == "sub":
                    return left - right
                if operation == "mul":
                    return left * right
                if right == 0:
                    raise ExactMathError("division by zero")
                return left / right
            if operation in {"sqrt", "ln", "exp"}:
                if len(parsed_values) != 1:
                    raise ExactMathError(operation + " requires exactly one value")
                value = parsed_values[0]
                if operation == "sqrt":
                    if value < 0:
                        raise ExactMathError("square root requires a non-negative value")
                    return value.sqrt()
                if operation == "ln":
                    if value <= 0:
                        raise ExactMathError("natural logarithm requires a positive value")
                    return value.ln()
                return value.exp()
            if operation == "pow_integer":
                if len(parsed_values) != 2:
                    raise ExactMathError("pow_integer requires a base and integer exponent")
                base, exponent_value = parsed_values
                if exponent_value != exponent_value.to_integral_value():
                    raise ExactMathError("pow_integer exponent must be an integer")
                exponent = int(exponent_value)
                if abs(exponent) > 100_000:
                    raise ExactMathError("integer exponent exceeds its resource budget")
                if base == 0 and exponent < 0:
                    raise ExactMathError("zero cannot be raised to a negative exponent")
                return base ** exponent
        except (InvalidOperation, ArithmeticError, ValueError) as exc:
            if isinstance(exc, ExactMathError):
                raise
            raise ExactMathError("decimal operation failed within the configured context") from exc
    raise ExactMathError("unsupported arbitrary-precision decimal operation")


# A polynomial maps a canonical monomial (sorted variable/exponent pairs) to Q.
_Monomial = tuple[tuple[str, int], ...]
_Polynomial = dict[_Monomial, Fraction]
_ONE_MONOMIAL: _Monomial = ()


def _poly_clean(poly: _Polynomial) -> _Polynomial:
    cleaned = {monomial: coefficient for monomial, coefficient in poly.items() if coefficient}
    if len(cleaned) > MAX_POLYNOMIAL_TERMS:
        raise ExactMathError("polynomial exceeds the term budget")
    for monomial, coefficient in cleaned.items():
        degree = sum(exponent for _, exponent in monomial)
        if degree > MAX_POLYNOMIAL_DEGREE:
            raise ExactMathError("polynomial exceeds the total-degree budget")
        _check_fraction(coefficient)
        if (coefficient.numerator.bit_length() > MAX_POLYNOMIAL_COEFFICIENT_BITS
                or coefficient.denominator.bit_length() > MAX_POLYNOMIAL_COEFFICIENT_BITS):
            raise ExactMathError("polynomial coefficient exceeds its bit budget")
    return cleaned


def _poly_add(left: _Polynomial, right: _Polynomial, sign: int = 1) -> _Polynomial:
    result = dict(left)
    for monomial, coefficient in right.items():
        result[monomial] = result.get(monomial, Fraction(0)) + sign * coefficient
    return _poly_clean(result)


def _monomial_multiply(left: _Monomial, right: _Monomial) -> _Monomial:
    powers: dict[str, int] = {}
    for name, exponent in left + right:
        powers[name] = powers.get(name, 0) + exponent
    return tuple(sorted((name, exponent) for name, exponent in powers.items() if exponent))


def _poly_multiply(left: _Polynomial, right: _Polynomial, counter: list[int]) -> _Polynomial:
    if len(left) * len(right) + counter[0] > MAX_POLYNOMIAL_MULTIPLICATIONS:
        raise ExactMathError("polynomial multiplication exceeds its operation budget")
    counter[0] += len(left) * len(right)
    result: _Polynomial = {}
    for left_monomial, left_coefficient in left.items():
        for right_monomial, right_coefficient in right.items():
            monomial = _monomial_multiply(left_monomial, right_monomial)
            result[monomial] = (
                result.get(monomial, Fraction(0)) + left_coefficient * right_coefficient
            )
    return _poly_clean(result)


def _poly_power(base: _Polynomial, exponent: int, counter: list[int]) -> _Polynomial:
    if exponent < 0 or exponent > 32:
        raise ExactMathError("polynomial exponents must be integers in [0, 32]")
    result: _Polynomial = {_ONE_MONOMIAL: Fraction(1)}
    factor = base
    remaining = exponent
    while remaining:
        if remaining & 1:
            result = _poly_multiply(result, factor, counter)
        remaining >>= 1
        if remaining:
            factor = _poly_multiply(factor, factor, counter)
    return result


def _poly_from_node(
    node: tuple[str, Any, tuple[Any, ...]],
    counter: list[int],
) -> _Polynomial:
    operation, value, args = node
    if operation == "const":
        return {_ONE_MONOMIAL: value} if value else {}
    if operation == "var":
        return {((value, 1),): Fraction(1)}
    if operation == "neg":
        return _poly_clean({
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
    if operation == "div":
        if set(right) - {_ONE_MONOMIAL}:
            raise ExactMathError("polynomial identity division is supported only by nonzero constants")
        divisor = right.get(_ONE_MONOMIAL, Fraction(0))
        if divisor == 0:
            raise ExactMathError("polynomial division by zero")
        return _poly_clean({
            monomial: _check_fraction(coefficient / divisor)
            for monomial, coefficient in left.items()
        })
    if operation == "pow":
        if set(right) - {_ONE_MONOMIAL}:
            raise ExactMathError("polynomial exponent must be an integer constant")
        exponent = right.get(_ONE_MONOMIAL, Fraction(0))
        if exponent.denominator != 1:
            raise ExactMathError("polynomial exponent must be an integer constant")
        return _poly_power(left, exponent.numerator, counter)
    raise ExactMathError("expression is not a supported polynomial over Q")


def _poly_terms(poly: _Polynomial) -> list[dict[str, Any]]:
    terms = []
    for monomial in sorted(poly):
        coefficient = poly[monomial]
        terms.append({
            "monomial": [[name, exponent] for name, exponent in monomial],
            "numerator": str(coefficient.numerator),
            "denominator": str(coefficient.denominator),
        })
    return terms


def _normalize_pair(left: Any, right: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    left_node = _validate_node(left)
    right_node = _validate_node(right)
    counter = [0]
    left_terms = _poly_terms(_poly_from_node(left_node, counter))
    right_terms = _poly_terms(_poly_from_node(right_node, counter))
    return left_terms, right_terms


def create_polynomial_identity_certificate(left: Any, right: Any) -> dict[str, Any]:
    """Normalize two polynomial ASTs over Q and emit a checkable identity certificate."""
    left_terms, right_terms = _normalize_pair(left, right)
    payload = {"left_terms": left_terms, "right_terms": right_terms}
    digest = hashlib.sha256(canonicalize_to_bytes(payload)).hexdigest()
    is_identity = left_terms == right_terms
    return {
        "schema": "FORESELL-POLYNOMIAL-IDENTITY-CERTIFICATE-1",
        "certificate_kind": "canonical_polynomial_normalization_over_Q",
        "coefficient_domain": "Q",
        "left_terms": left_terms,
        "right_terms": right_terms,
        "normalization_digest": digest,
        "identity": is_identity,
        "status": "proved_by_exact_normalization" if is_identity else "not_proved",
        "verification_scope": (
            "polynomial identity over the rational field Q; not a proof of empirical, "
            "physical, biomedical, or analytic claims"
        ),
    }


def verify_polynomial_identity_certificate(
    left: Any,
    right: Any,
    certificate: Any,
) -> bool:
    """Independently recompute normalized forms; never trust the certificate's status flag."""
    if type(certificate) is not dict:
        return False
    try:
        expected = create_polynomial_identity_certificate(left, right)
    except (ExactMathError, TypeError, ValueError, RecursionError):
        return False
    required = {
        "schema", "certificate_kind", "coefficient_domain",
        "left_terms", "right_terms", "normalization_digest", "identity",
        "status", "verification_scope",
    }
    return (
        set(certificate) == required
        and certificate == expected
        and expected["identity"] is True
    )


def render_lean4_polynomial_theorem(left: Any, right: Any) -> str:
    """Render a closed, generated Lean 4 / Mathlib theorem from the typed AST."""
    left_node = _validate_node(left)
    right_node = _validate_node(right)
    # Validate the polynomial subset before producing source for the external tool.
    _normalize_pair(left, right)
    variable_names: set[str] = set()

    def collect(node: tuple[str, Any, tuple[Any, ...]]) -> None:
        operation, value, args = node
        if operation == "var":
            variable_names.add(value)
        for child in args:
            collect(child)

    collect(left_node)
    collect(right_node)
    ordered_names = sorted(variable_names)
    lean_names = {name: f"forsell_v{index}" for index, name in enumerate(ordered_names)}

    def render(node: tuple[str, Any, tuple[Any, ...]]) -> str:
        operation, value, args = node
        if operation == "const":
            return f"(({value.numerator} : ℚ) / {value.denominator})"
        if operation == "var":
            return lean_names[value]
        if operation == "neg":
            return f"(-({render(args[0])}))"
        if operation == "add":
            return f"(({render(args[0])}) + ({render(args[1])}))"
        if operation == "sub":
            return f"(({render(args[0])}) - ({render(args[1])}))"
        if operation == "mul":
            return f"(({render(args[0])}) * ({render(args[1])}))"
        if operation == "div":
            return f"(({render(args[0])}) / ({render(args[1])}))"
        if operation == "pow":
            exponent_poly = _poly_from_node(args[1], [0])
            exponent_value = exponent_poly.get(_ONE_MONOMIAL, Fraction(0))
            if exponent_value.denominator != 1 or not 0 <= exponent_value.numerator <= 32:
                raise ExactMathError("Lean polynomial exponent must be an integer in [0, 32]")
            return f"(({render(args[0])}) ^ {exponent_value.numerator})"
        raise ExactMathError("unsupported Lean polynomial operation")

    binders = "".join(f" ({lean_names[name]} : ℚ)" for name in ordered_names)
    theorem = (
        "import Mathlib\n\n"
        + "example" + binders + " :\n  "
        + render(left_node) + " =\n  " + render(right_node)
        + " := by\n  ring\n"
    )
    return theorem


class Lean4MathlibBackend:
    """Lean 4 + Mathlib proof backend; only generated polynomial theorems are executed."""

    def __init__(self, *, timeout_seconds: int = 20, project_dir: str | Path | None = None):
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= MAX_LEAN_TIMEOUT_SECONDS:
            raise ValueError("Lean proof timeout must be an integer between 1 and 30 seconds")
        if project_dir is not None and (type(project_dir) not in (str, Path)):
            raise TypeError("Lean project_dir must be a path string or Path")
        self.timeout_seconds = timeout_seconds
        configured_project = (
            str(project_dir) if project_dir is not None
            else os.environ.get("FORESELL_LEAN_PROJECT_DIR")
        )
        repository_root = Path(__file__).resolve().parents[1]
        formal_project = repository_root / "formal"
        root_project_ready = (
            (repository_root / "lean-toolchain").is_file()
            and any(
                (repository_root / filename).is_file()
                for filename in ("lakefile.lean", "lakefile.toml")
            )
        )
        default_project = (
            formal_project if (
                (formal_project / "lean-toolchain").is_file()
                and (formal_project / "lakefile.lean").is_file()
            )
            else repository_root if root_project_ready
            else None
        )
        self.project_dir = (
            Path(configured_project).resolve() if configured_project
            else default_project
        )

    @staticmethod
    def _environment() -> dict[str, str]:
        allowed = (
            "PATH", "HOME", "ELAN_HOME", "LEAN_PATH", "LEAN_SRC_PATH",
            "LAKE_HOME", "LAKE_PACKAGES_DIR", "XDG_CACHE_HOME",
        )
        environment = {
            key: os.environ[key] for key in allowed if key in os.environ
        }
        environment["LEAN_NUM_THREADS"] = "1"
        return environment

    def verify(self, left: Any, right: Any) -> dict[str, Any]:
        # The only source executed by Lean is generated from the validated AST.
        # No user-provided Lean source, shell string, package, or tactic is accepted.
        source = render_lean4_polynomial_theorem(left, right)
        source_digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
        lean_executable = shutil.which("lean")
        if lean_executable is None:
            return {
                "backend": "lean4_mathlib",
                "status": "backend_unavailable",
                "proved": False,
                "source_digest": source_digest,
                "reason": "Lean 4 executable was not found on PATH",
            }

        project_ready = bool(
            self.project_dir is not None
            and (self.project_dir / "lean-toolchain").is_file()
            and any(
                (self.project_dir / filename).is_file()
                for filename in ("lakefile.lean", "lakefile.toml")
            )
        )
        lake_executable = shutil.which("lake") if project_ready else None
        working_directory = str(self.project_dir) if project_ready else None
        tool_command = (
            [lake_executable, "env", lean_executable]
            if lake_executable is not None
            else [lean_executable]
        )
        tool_mode = "lake_env_lean" if lake_executable is not None else "lean_direct"

        project_manifest = []
        if project_ready:
            for manifest_name in ("lean-toolchain", "lakefile.lean", "lakefile.toml", "lake-manifest.json"):
                manifest_path = self.project_dir / manifest_name
                if manifest_path.is_file():
                    manifest_bytes = manifest_path.read_bytes()
                    project_manifest.append({
                        "path": manifest_name,
                        "sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                    })
        project_manifest.sort(key=lambda item: item["path"])
        project_manifest_digest = hashlib.sha256(
            canonicalize_to_bytes(project_manifest)
        ).hexdigest()


        from engine.lean_process_supervisor import run_bounded_process

        supervision = {
            "profile": "lean-process-group-bounded-output-v1",
            "kernel_enforced": False,
            "process_group_kill": True,
            "max_capture_bytes_per_stream": 8_388_608,
            "filesystem_isolation": False,
            "network_isolation": False,
            "cgroup_limits_enforced": False,
        }
        try:
            version = run_bounded_process(
                [lean_executable, "--version"],
                input_text="",
                timeout_seconds=min(self.timeout_seconds, 5),
                env=self._environment(),
                cwd=working_directory,
            )
        except (OSError, RuntimeError, ValueError) as exc:
            return {
                "backend": "lean4_mathlib",
                "status": "backend_error",
                "proved": False,
                "source_digest": source_digest,
                "reason": type(exc).__name__,
                "tool_mode": tool_mode,
                "execution_supervision": supervision,
            }
        version_text = (version.stdout or version.stderr).strip()[:256]
        if version.timed_out or version.returncode != 0 or not version_text.startswith("Lean (version 4."):
            return {
                "backend": "lean4_mathlib",
                "status": "unsupported_toolchain",
                "proved": False,
                "source_digest": source_digest,
                "version": version_text,
                "tool_mode": tool_mode,
                "execution_supervision": {
                    **supervision,
                    "output_truncated": version.output_truncated,
                },
            }

        try:
            with tempfile.TemporaryDirectory(prefix="forsell-lean-proof-") as directory:
                source_path = Path(directory) / "GeneratedIdentity.lean"
                source_path.write_text(source, encoding="utf-8")
                completed = run_bounded_process(
                    [*tool_command, str(source_path)],
                    cwd=working_directory or directory,
                    input_text="",
                    timeout_seconds=self.timeout_seconds,
                    env=self._environment(),
                )
        except (OSError, RuntimeError, ValueError) as exc:
            return {
                "backend": "lean4_mathlib",
                "status": "backend_error",
                "proved": False,
                "source_digest": source_digest,
                "version": version_text,
                "reason": type(exc).__name__,
                "tool_mode": tool_mode,
                "execution_supervision": supervision,
            }

        if completed.timed_out:
            return {
                "backend": "lean4_mathlib",
                "status": "timed_out",
                "proved": False,
                "source_digest": source_digest,
                "version": version_text,
                "tool_mode": tool_mode,
                "execution_supervision": {
                    **supervision,
                    "output_truncated": completed.output_truncated,
                },
            }

        diagnostic = (completed.stdout + "\\n" + completed.stderr).strip()
        lowered_diagnostic = diagnostic.lower()
        mathlib_missing = (
            "unknown module prefix" in lowered_diagnostic
            or "unknown package 'mathlib'" in lowered_diagnostic
            or "unknown package mathlib" in lowered_diagnostic
            or ("mathlib" in lowered_diagnostic and "module" in lowered_diagnostic
                and ("not found" in lowered_diagnostic or "does not exist" in lowered_diagnostic))
        )
        status = (
            "proved" if completed.returncode == 0
            else "backend_unavailable" if mathlib_missing
            else "rejected"
        )
        execution_receipt = {
            "schema": "FORESELL-LEAN-EXECUTION-RECEIPT-1",
            "generated_source_sha256": source_digest,
            "lean_version": version_text,
            "project_manifest_sha256": project_manifest_digest,
            "project_manifest": project_manifest,
            "tool_mode": tool_mode,
            "command": (
                ["lake", "env", "lean", "<generated-source>"]
                if lake_executable is not None else ["lean", "<generated-source>"]
            ),
            "return_code": completed.returncode,
            "timed_out": completed.timed_out,
            "output_truncated": completed.output_truncated,
            "stdout_sha256": hashlib.sha256(completed.stdout.encode("utf-8")).hexdigest(),
            "stderr_sha256": hashlib.sha256(completed.stderr.encode("utf-8")).hexdigest(),
            "kernel_checked": completed.returncode == 0,
            "kernel_enforced_sandbox": False,
            "execution_supervision": supervision,
        }
        execution_receipt["receipt_sha256"] = hashlib.sha256(
            canonicalize_to_bytes(execution_receipt)
        ).hexdigest()
        return {
            "backend": "lean4_mathlib",
            "status": status,
            "proved": completed.returncode == 0,
            "source_digest": source_digest,
            "version": version_text,
            "return_code": completed.returncode,
            "tool_mode": tool_mode,
            "project": self.project_dir.name if project_ready else None,
            "execution_receipt": execution_receipt,
            "diagnostic": diagnostic[-4_000:],
            "execution_supervision": {
                **supervision,
                "output_truncated": completed.output_truncated,
            },
            "verification_scope": (
                "Lean 4 kernel checked a generated Mathlib ring proof for a polynomial "
                "identity over rational numbers"
            ) if completed.returncode == 0 else (
                "no proof was accepted; absent Mathlib dependencies are classified as "
                "backend_unavailable and failed theorem checks as rejected"
            ),
        }



def verify_lean_execution_receipt(
    receipt: Any,
    *,
    expected_source_digest: str | None = None,
) -> bool:
    """Verify receipt structure and content hashes; this does not authenticate its producer."""
    required = {
        "schema", "generated_source_sha256", "lean_version",
        "project_manifest_sha256", "project_manifest", "tool_mode", "command",
        "return_code", "timed_out", "output_truncated", "stdout_sha256",
        "stderr_sha256", "kernel_checked", "kernel_enforced_sandbox",
        "execution_supervision", "receipt_sha256",
    }
    if type(receipt) is not dict or set(receipt) != required:
        return False
    if receipt.get("schema") != "FORESELL-LEAN-EXECUTION-RECEIPT-1":
        return False
    digest_fields = (
        "generated_source_sha256", "project_manifest_sha256",
        "stdout_sha256", "stderr_sha256", "receipt_sha256",
    )
    if any(
        type(receipt.get(key)) is not str
        or re.fullmatch(r"[0-9a-f]{64}", receipt[key], re.ASCII) is None
        for key in digest_fields
    ):
        return False
    if expected_source_digest is not None and (
        type(expected_source_digest) is not str
        or receipt["generated_source_sha256"] != expected_source_digest
    ):
        return False
    if (
        type(receipt.get("lean_version")) is not str
        or not receipt["lean_version"].startswith("Lean (version 4.")
        or type(receipt.get("return_code")) is not int
        or type(receipt.get("timed_out")) is not bool
        or type(receipt.get("output_truncated")) is not bool
        or type(receipt.get("kernel_checked")) is not bool
        or receipt["kernel_checked"] is not (
            receipt["return_code"] == 0 and not receipt["timed_out"]
        )
        or receipt.get("kernel_enforced_sandbox") is not False
    ):
        return False
    mode_commands = {
        "lake_env_lean": ["lake", "env", "lean", "<generated-source>"],
        "lean_direct": ["lean", "<generated-source>"],
    }
    mode = receipt.get("tool_mode")
    if type(mode) is not str or receipt.get("command") != mode_commands.get(mode):
        return False
    manifest = receipt.get("project_manifest")
    if type(manifest) is not list:
        return False
    allowed_manifest_paths = {
        "lean-toolchain", "lakefile.lean", "lakefile.toml", "lake-manifest.json",
    }
    seen_paths = set()
    for item in manifest:
        if (
            type(item) is not dict or set(item) != {"path", "sha256"}
            or type(item.get("path")) is not str
            or item.get("path") not in allowed_manifest_paths
            or item["path"] in seen_paths
            or type(item.get("sha256")) is not str
            or re.fullmatch(r"[0-9a-f]{64}", item["sha256"], re.ASCII) is None
        ):
            return False
        seen_paths.add(item["path"])
    if manifest != sorted(manifest, key=lambda item: item["path"]):
        return False
    try:
        manifest_digest = hashlib.sha256(canonicalize_to_bytes(manifest)).hexdigest()
    except (TypeError, ValueError, RecursionError):
        return False
    if manifest_digest != receipt["project_manifest_sha256"]:
        return False
    supervision = receipt.get("execution_supervision")
    if (
        type(supervision) is not dict
        or supervision.get("profile") != "lean-process-group-bounded-output-v1"
        or supervision.get("kernel_enforced") is not False
        or supervision.get("filesystem_isolation") is not False
        or supervision.get("network_isolation") is not False
        or supervision.get("cgroup_limits_enforced") is not False
    ):
        return False
    unsigned = {key: value for key, value in receipt.items() if key != "receipt_sha256"}
    try:
        expected_receipt_digest = hashlib.sha256(
            canonicalize_to_bytes(unsigned)
        ).hexdigest()
    except (TypeError, ValueError, RecursionError):
        return False
    return receipt["receipt_sha256"] == expected_receipt_digest


def exact_rational_result(expression: Any, variables: Any = None) -> dict[str, Any]:
    value = evaluate_rational(expression, variables)
    return {
        "value": value,
        "numerator": str(value.numerator),
        "denominator": str(value.denominator),
        "domain": "Q",
        "exact": True,
        "verification_scope": "exact rational evaluation; no numerical approximation",
    }


def decimal_result(
    operation: str,
    values: Iterable[Any] = (),
    *,
    precision: int = 80,
    rounding: str = "ROUND_HALF_EVEN",
) -> dict[str, Any]:
    value = calculate_decimal(operation, values, precision=precision, rounding=rounding)
    return {
        "operation": operation,
        "value": value,
        "precision": precision,
        "rounding": rounding,
        "numeric_domain": "arbitrary_precision_base_10",
        "exactness": (
            "exact for finite decimal arithmetic when no rounding occurs; rounded to the "
            "declared context for non-terminating divisions and transcendental functions"
        ),
    }
