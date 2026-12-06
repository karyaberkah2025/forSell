"""Bounded, unit-aware scientific and computer-science methods.

These are transparent computational models, not substitutes for empirical validation.
Every method has a narrow input contract and reports its assumptions and scope.
"""
from __future__ import annotations

from decimal import Decimal, Context, InvalidOperation, localcontext
from fractions import Fraction
import heapq
import math
from typing import Any


_DECIMAL_PRECISION = 80
_MAX_SEQUENCE_LENGTH = 1_000_000
_MAX_GRAPH_NODES = 2_000
_MAX_GRAPH_EDGES = 20_000
_MAX_EXACT_MATRIX_DIM = 64
_MAX_EXACT_MATRIX_PRODUCTS = 200_000


class ScientificMethodError(ValueError):
    """Input or resource contract violation in a scientific method."""


def _single(inputs: tuple[Any, ...]) -> Any:
    if type(inputs) is not tuple or len(inputs) != 1:
        raise ScientificMethodError("scientific method requires exactly one input artifact")
    return inputs[0]


def _decimal(value: Any, label: str) -> Decimal:
    if type(value) is bool or type(value) not in (str, int, Decimal):
        raise ScientificMethodError(label + " must be an integer or decimal string")
    try:
        result = value if type(value) is Decimal else Decimal(value)
    except (InvalidOperation, ValueError) as exc:
        raise ScientificMethodError(label + " is not a valid decimal") from exc
    if not result.is_finite() or abs(result.adjusted()) > 100_000:
        raise ScientificMethodError(label + " must be finite and within the exponent budget")
    return result


def _decimal_context():
    return localcontext(Context(prec=_DECIMAL_PRECISION, Emin=-100_000, Emax=100_000))


def _object(payload: Any, required: set[str], optional: set[str] = set()) -> dict[str, Any]:
    if type(payload) is not dict or not required <= set(payload) or set(payload) - required - optional:
        raise ScientificMethodError(
            "input must contain required fields " + repr(sorted(required))
            + " and no unsupported fields"
        )
    return payload


def _method(method: str, inputs: tuple[Any, ...], parameters: dict[str, Any],
            seed: int | None) -> Any:
    del parameters, seed
    payload = _single(inputs)
    if method == "math.rational_matrix_multiply.v1":
        return rational_matrix_multiply(payload)
    if method == "math.rational_determinant.v1":
        return rational_determinant(payload)
    if method == "math.rational_solve_linear_system.v1":
        return rational_solve_linear_system(payload)
    if method == "physics.ideal_gas_law.v1":
        return ideal_gas_law(payload)
    if method == "physics.newton_second_law.v1":
        return newton_second_law(payload)
    if method == "chemistry.molarity.v1":
        return molarity(payload)
    if method == "chemistry.dilution.v1":
        return dilution(payload)
    if method == "biology.exponential_growth.v1":
        return exponential_growth(payload)
    if method == "bioinformatics.dna_sequence_qc.v1":
        return dna_sequence_qc(payload)
    if method == "environment.water_balance.v1":
        return water_balance(payload)
    if method == "clinical.binary_outcome_effect.v1":
        return clinical_binary_outcome_effect(payload)
    if method == "cs.dijkstra_shortest_path.v1":
        return dijkstra_shortest_path(payload)
    if method == "cs.topological_sort.v1":
        return topological_sort(payload)
    raise ScientificMethodError("unknown scientific method")


def _bounded_rational(value: Fraction, label: str) -> Fraction:
    if (value.numerator.bit_length() > 13_000
            or value.denominator.bit_length() > 13_000):
        raise ScientificMethodError(label + " exceeds the 13000-bit rational budget")
    return value


def _rational(value: Any, label: str) -> Fraction:
    if type(value) is bool or type(value) not in (str, int):
        raise ScientificMethodError(label + " must be an integer or exact rational string")
    try:
        result = Fraction(value)
    except (ValueError, ZeroDivisionError, OverflowError) as exc:
        raise ScientificMethodError(label + " must be a valid exact rational") from exc
    return _bounded_rational(result, label)


def _rational_matrix(raw: Any, label: str) -> list[list[Fraction]]:
    if type(raw) is not list or not raw or len(raw) > _MAX_EXACT_MATRIX_DIM:
        raise ScientificMethodError(label + " must be a non-empty matrix with at most 64 rows")
    width = None
    result = []
    for i, row in enumerate(raw):
        if type(row) is not list or not row or len(row) > _MAX_EXACT_MATRIX_DIM:
            raise ScientificMethodError(label + "[" + str(i) + "] must be a non-empty row")
        if width is None:
            width = len(row)
        if len(row) != width:
            raise ScientificMethodError(label + " must be rectangular")
        result.append([_rational(item, f"{label}[{i}][{j}]") for j, item in enumerate(row)])
    return result


def rational_matrix_multiply(payload: Any) -> dict[str, Any]:
    data = _object(payload, {"left", "right"})
    left = _rational_matrix(data["left"], "left")
    right = _rational_matrix(data["right"], "right")
    if len(left[0]) != len(right):
        raise ScientificMethodError("matrix dimensions are not conformable")
    operations = len(left) * len(right) * len(right[0])
    if operations > _MAX_EXACT_MATRIX_PRODUCTS:
        raise ScientificMethodError("exact matrix product exceeds its operation budget")
    transposed = list(zip(*right))
    result = []
    for row_index, row in enumerate(left):
        output_row = []
        for column_index, column in enumerate(transposed):
            total = Fraction(0)
            for a, b in zip(row, column):
                product = _bounded_rational(a * b, "matrix scalar product")
                total = _bounded_rational(total + product, "matrix accumulation")
            output_row.append(total)
        result.append(output_row)
    return {
        "method": "math.rational_matrix_multiply.v1",
        "matrix": result,
        "scalar_products": operations,
        "domain": "Q",
        "exact": True,
    }


def _fraction_determinant(matrix: list[list[Fraction]]) -> Fraction:
    n = len(matrix)
    if any(len(row) != n for row in matrix):
        raise ScientificMethodError("determinant requires a square matrix")
    work = [row[:] for row in matrix]
    sign = 1
    determinant = Fraction(1)
    for column in range(n):
        pivot = next((row for row in range(column, n) if work[row][column]), None)
        if pivot is None:
            return Fraction(0)
        if pivot != column:
            work[column], work[pivot] = work[pivot], work[column]
            sign = -sign
        value = work[column][column]
        determinant = _bounded_rational(
            determinant * value, "determinant accumulation",
        )
        for row in range(column + 1, n):
            factor = _bounded_rational(
                work[row][column] / value, "determinant elimination factor",
            )
            for col in range(column + 1, n):
                product = _bounded_rational(
                    factor * work[column][col], "determinant elimination product",
                )
                work[row][col] = _bounded_rational(
                    work[row][col] - product, "determinant elimination",
                )
            work[row][column] = Fraction(0)
    return determinant * sign


def rational_determinant(payload: Any) -> dict[str, Any]:
    data = _object(payload, {"matrix"})
    matrix = _rational_matrix(data["matrix"], "matrix")
    if len(matrix) != len(matrix[0]):
        raise ScientificMethodError("determinant requires a square matrix")
    value = _fraction_determinant(matrix)
    return {"method": "math.rational_determinant.v1", "determinant": value,
            "domain": "Q", "exact": True, "dimension": len(matrix)}


def rational_solve_linear_system(payload: Any) -> dict[str, Any]:
    data = _object(payload, {"matrix", "vector"})
    matrix = _rational_matrix(data["matrix"], "matrix")
    vector = data["vector"]
    n = len(matrix)
    if n != len(matrix[0]) or type(vector) is not list or len(vector) != n:
        raise ScientificMethodError("exact linear solve requires a square matrix and matching vector")
    b = [_rational(item, f"vector[{i}]") for i, item in enumerate(vector)]
    a = [row[:] for row in matrix]
    for col in range(n):
        pivot = next((row for row in range(col, n) if a[row][col]), None)
        if pivot is None:
            raise ScientificMethodError("linear system is singular over Q")
        if pivot != col:
            a[col], a[pivot] = a[pivot], a[col]
            b[col], b[pivot] = b[pivot], b[col]
        pivot_value = a[col][col]
        for row in range(col + 1, n):
            factor = _bounded_rational(
                a[row][col] / pivot_value, "linear solve elimination factor",
            )
            a[row][col] = Fraction(0)
            for j in range(col + 1, n):
                product = _bounded_rational(
                    factor * a[col][j], "linear solve elimination product",
                )
                a[row][j] = _bounded_rational(
                    a[row][j] - product, "linear solve elimination",
                )
            b_product = _bounded_rational(
                factor * b[col], "linear solve right-hand-side product",
            )
            b[row] = _bounded_rational(
                b[row] - b_product, "linear solve right-hand-side elimination",
            )
    solution = [Fraction(0)] * n
    for row in range(n - 1, -1, -1):
        remainder = b[row] - sum(
            (a[row][j] * solution[j] for j in range(row + 1, n)), Fraction(0)
        )
        solution[row] = _bounded_rational(
            remainder / a[row][row], "linear solve solution",
        )
    original_vector = [
        _rational(item, f"vector[{i}]") for i, item in enumerate(vector)
    ]
    residual = []
    for i in range(n):
        predicted = Fraction(0)
        for j in range(n):
            product = _bounded_rational(
                matrix[i][j] * solution[j], "linear solve residual product",
            )
            predicted = _bounded_rational(
                predicted + product, "linear solve residual accumulation",
            )
        residual.append(_bounded_rational(
            predicted - original_vector[i], "linear solve residual",
        ))
    if any(residual):
        raise ScientificMethodError("exact solver residual verification failed")
    return {"method": "math.rational_solve_linear_system.v1",
            "solution": solution, "residual": residual, "domain": "Q",
            "exact": True, "dimension": n}


def ideal_gas_law(payload: Any) -> dict[str, Any]:
    data = _object(payload, {"pressure_pa", "volume_m3", "amount_mol", "temperature_k", "solve_for"})
    names = ("pressure_pa", "volume_m3", "amount_mol", "temperature_k")
    if data["solve_for"] not in names:
        raise ScientificMethodError("solve_for must identify pressure_pa, volume_m3, amount_mol, or temperature_k")
    values = {name: _decimal(data[name], name) for name in names}
    unknown = data["solve_for"]
    if values[unknown] != 0:
        raise ScientificMethodError("the selected ideal-gas unknown must be supplied as zero")
    pressure, volume, amount, temperature = (values[name] for name in names)
    gas_constant = Decimal("8.31446261815324")
    with _decimal_context():
        if unknown == "pressure_pa":
            if volume <= 0:
                raise ScientificMethodError("volume_m3 must be positive")
            pressure = amount * gas_constant * temperature / volume
        elif unknown == "volume_m3":
            if pressure <= 0:
                raise ScientificMethodError("pressure_pa must be positive")
            volume = amount * gas_constant * temperature / pressure
        elif unknown == "amount_mol":
            if pressure <= 0 or temperature <= 0:
                raise ScientificMethodError("pressure_pa and temperature_k must be positive")
            amount = pressure * volume / (gas_constant * temperature)
        else:
            if amount <= 0:
                raise ScientificMethodError("amount_mol must be positive")
            temperature = pressure * volume / (amount * gas_constant)
        if min(pressure, volume, amount, temperature) <= 0:
            raise ScientificMethodError("ideal-gas state variables must be positive")
        return {
            "method": "physics.ideal_gas_law.v1",
            "pressure_pa": +pressure, "volume_m3": +volume,
            "amount_mol": +amount, "temperature_k": +temperature,
            "gas_constant_j_mol_k": gas_constant,
            "assumptions": ["ideal gas", "equilibrium state", "SI units"],
            "verification_scope": "algebraic evaluation of PV=nRT; not a real-gas correction",
        }


def newton_second_law(payload: Any) -> dict[str, Any]:
    data = _object(payload, {"mass_kg", "acceleration_m_s2", "force_n", "solve_for"})
    names = ("mass_kg", "acceleration_m_s2", "force_n")
    if data["solve_for"] not in names:
        raise ScientificMethodError("solve_for must be mass_kg, acceleration_m_s2, or force_n")
    values = {name: _decimal(data[name], name) for name in names}
    unknown = data["solve_for"]
    if values[unknown] != 0:
        raise ScientificMethodError("the selected unknown must be supplied as zero")
    mass, acceleration, force = (values[name] for name in names)
    with _decimal_context():
        if unknown == "force_n":
            force = mass * acceleration
        elif unknown == "mass_kg":
            if acceleration == 0:
                raise ScientificMethodError("cannot solve mass when acceleration is zero")
            mass = force / acceleration
        else:
            if mass == 0:
                raise ScientificMethodError("cannot solve acceleration when mass is zero")
            acceleration = force / mass
        if mass <= 0:
            raise ScientificMethodError("mass_kg must be positive")
        return {"method": "physics.newton_second_law.v1",
                "mass_kg": +mass, "acceleration_m_s2": +acceleration,
                "force_n": +force, "model": "F=m*a"}


def molarity(payload: Any) -> dict[str, Any]:
    data = _object(payload, {"amount_mol", "volume_l"})
    amount = _decimal(data["amount_mol"], "amount_mol")
    volume = _decimal(data["volume_l"], "volume_l")
    if amount < 0 or volume <= 0:
        raise ScientificMethodError("amount_mol must be non-negative and volume_l positive")
    with _decimal_context():
        result = amount / volume
    return {"method": "chemistry.molarity.v1", "molarity_mol_l": result,
            "assumptions": ["volume is final solution volume", "ideal volumetric measurement"]}


def dilution(payload: Any) -> dict[str, Any]:
    data = _object(payload, {"initial_concentration_mol_l", "initial_volume_l", "final_concentration_mol_l"})
    c1 = _decimal(data["initial_concentration_mol_l"], "initial_concentration_mol_l")
    v1 = _decimal(data["initial_volume_l"], "initial_volume_l")
    c2 = _decimal(data["final_concentration_mol_l"], "final_concentration_mol_l")
    if min(c1, v1, c2) <= 0:
        raise ScientificMethodError("concentrations and initial volume must be positive")
    with _decimal_context():
        v2 = c1 * v1 / c2
    return {"method": "chemistry.dilution.v1", "final_volume_l": v2,
            "diluent_volume_l": v2 - v1, "equation": "C1*V1=C2*V2"}


def exponential_growth(payload: Any) -> dict[str, Any]:
    data = _object(payload, {"initial_population", "rate_per_time", "time"})
    initial = _decimal(data["initial_population"], "initial_population")
    rate = _decimal(data["rate_per_time"], "rate_per_time")
    elapsed = _decimal(data["time"], "time")
    if initial < 0 or elapsed < 0:
        raise ScientificMethodError("initial_population and time must be non-negative")
    with _decimal_context():
        exponent = rate * elapsed
        if abs(exponent) > Decimal("10000"):
            raise ScientificMethodError("growth exponent exceeds configured numeric stability budget")
        population = initial * exponent.exp()
    return {"method": "biology.exponential_growth.v1",
            "predicted_population": population,
            "initial_population": initial, "rate_per_time": rate, "time": elapsed,
            "model": "N(t)=N0*exp(r*t)",
            "assumptions": ["constant per-capita growth rate", "closed population", "no carrying-capacity limit"]}


def dna_sequence_qc(payload: Any) -> dict[str, Any]:
    data = _object(payload, {"sequence"})
    raw = data["sequence"]
    if type(raw) is not str or len(raw) > _MAX_SEQUENCE_LENGTH * 2:
        raise ScientificMethodError("sequence must be a bounded DNA string")
    sequence = "".join(raw.split()).upper()
    if not sequence or len(sequence) > _MAX_SEQUENCE_LENGTH:
        raise ScientificMethodError("normalized DNA sequence must contain 1 to 1000000 bases")
    allowed = set("ACGTN")
    if any(base not in allowed for base in sequence):
        raise ScientificMethodError("sequence contains unsupported symbols; allowed alphabet is A,C,G,T,N")
    informative = sum(base != "N" for base in sequence)
    gc = sequence.count("G") + sequence.count("C")
    reverse = sequence.translate(str.maketrans("ACGTN", "TGCAN"))[::-1]
    fraction = Decimal(gc) / Decimal(informative) if informative else None
    return {"method": "bioinformatics.dna_sequence_qc.v1",
            "length": len(sequence), "ambiguous_bases": sequence.count("N"),
            "informative_bases": informative, "gc_fraction": fraction,
            "gc_percent": fraction * 100 if fraction is not None else None,
            "reverse_complement": reverse,
            "verification_scope": "sequence composition only; no variant pathogenicity or biological function inference"}


def water_balance(payload: Any) -> dict[str, Any]:
    keys = {"storage_start_m3", "precipitation_m3", "inflow_m3", "evaporation_m3", "outflow_m3", "withdrawal_m3"}
    data = _object(payload, keys)
    values = {key: _decimal(data[key], key) for key in keys}
    if any(value < 0 for value in values.values()):
        raise ScientificMethodError("water-balance volumes must be non-negative")
    with _decimal_context():
        final = (values["storage_start_m3"] + values["precipitation_m3"] + values["inflow_m3"]
                 - values["evaporation_m3"] - values["outflow_m3"] - values["withdrawal_m3"])
    return {"method": "environment.water_balance.v1", "storage_end_m3": final,
            "mass_balance_residual_m3": Decimal(0),
            "equation": "S_end=S_start+P+I-E-O-W",
            "assumptions": ["single well-mixed control volume", "all fluxes measured over the same interval"]}


def clinical_binary_outcome_effect(payload: Any) -> dict[str, Any]:
    data = _object(payload, {"treatment_events", "treatment_non_events", "control_events", "control_non_events"})
    counts = {}
    for key in ("treatment_events", "treatment_non_events", "control_events", "control_non_events"):
        value = data[key]
        if type(value) is not int or value < 0 or value > 10_000_000:
            raise ScientificMethodError(key + " must be a non-negative integer count")
        counts[key] = value
    nt = counts["treatment_events"] + counts["treatment_non_events"]
    nc = counts["control_events"] + counts["control_non_events"]
    if nt == 0 or nc == 0:
        raise ScientificMethodError("both study groups must have non-zero denominators")
    rt = counts["treatment_events"] / nt
    rc = counts["control_events"] / nc
    rd = rt - rc
    rr = rt / rc if rc > 0 else None
    se = math.sqrt(rt * (1 - rt) / nt + rc * (1 - rc) / nc)
    return {"method": "clinical.binary_outcome_effect.v1",
            "treatment_risk": rt, "control_risk": rc,
            "risk_difference": rd, "risk_ratio": rr,
            "risk_difference_95ci_normal": [rd - 1.96 * se, rd + 1.96 * se],
            "sample_sizes": {"treatment": nt, "control": nc},
            "analysis_scope": "unadjusted descriptive group contrast; no causal claim, no clinical recommendation; check design and assumptions before inference"}


def _graph(payload: Any) -> tuple[dict[str, list[tuple[str, Decimal]]], set[str]]:
    data = _object(payload, {"nodes", "edges"}, {"start", "target"})
    nodes = data["nodes"]
    edges = data["edges"]
    if type(nodes) is not list or not 1 <= len(nodes) <= _MAX_GRAPH_NODES:
        raise ScientificMethodError("nodes must be a non-empty list of at most 2000 identifiers")
    if any(type(node) is not str or not node or len(node) > 256 for node in nodes) or len(set(nodes)) != len(nodes):
        raise ScientificMethodError("node identifiers must be unique non-empty strings")
    if type(edges) is not list or len(edges) > _MAX_GRAPH_EDGES:
        raise ScientificMethodError("edges must be a list with at most 20000 entries")
    node_set = set(nodes)
    adjacency = {node: [] for node in nodes}
    for index, edge in enumerate(edges):
        if type(edge) is not dict or set(edge) != {"source", "target", "weight"}:
            raise ScientificMethodError(f"edges[{index}] must contain source, target, weight")
        source, target = edge["source"], edge["target"]
        if source not in node_set or target not in node_set:
            raise ScientificMethodError(f"edges[{index}] references an unknown node")
        weight = _decimal(edge["weight"], f"edges[{index}].weight")
        if weight < 0:
            raise ScientificMethodError("Dijkstra requires non-negative edge weights")
        adjacency[source].append((target, weight))
    for neighbors in adjacency.values():
        neighbors.sort(key=lambda item: item[0])
    return adjacency, node_set


def dijkstra_shortest_path(payload: Any) -> dict[str, Any]:
    data = _object(payload, {"nodes", "edges", "start", "target"})
    graph, nodes = _graph(data)
    start, target = data["start"], data["target"]
    if start not in nodes or target not in nodes:
        raise ScientificMethodError("start and target must be graph nodes")
    distances = {node: None for node in nodes}
    previous = {}
    distances[start] = Decimal(0)
    heap = [(Decimal(0), start)]
    while heap:
        distance, node = heapq.heappop(heap)
        if distance != distances[node]:
            continue
        if node == target:
            break
        for neighbor, weight in graph[node]:
            candidate = distance + weight
            current = distances[neighbor]
            if current is None or candidate < current:
                distances[neighbor] = candidate
                previous[neighbor] = node
                heapq.heappush(heap, (candidate, neighbor))
    if distances[target] is None:
        return {"method": "cs.dijkstra_shortest_path.v1", "reachable": False,
                "path": [], "distance": None}
    path = [target]
    while path[-1] != start:
        path.append(previous[path[-1]])
    path.reverse()
    return {"method": "cs.dijkstra_shortest_path.v1", "reachable": True,
            "path": path, "distance": distances[target],
            "algorithm": "Dijkstra; non-negative weights required"}


def topological_sort(payload: Any) -> dict[str, Any]:
    data = _object(payload, {"nodes", "edges"})
    graph, nodes = _graph({**data, "start": None, "target": None})
    indegree = {node: 0 for node in nodes}
    for source in graph:
        for target, _weight in graph[source]:
            indegree[target] += 1
    ready = [node for node, degree in indegree.items() if degree == 0]
    heapq.heapify(ready)
    ordered = []
    while ready:
        node = heapq.heappop(ready)
        ordered.append(node)
        for target, _weight in graph[node]:
            indegree[target] -= 1
            if indegree[target] == 0:
                heapq.heappush(ready, target)
    if len(ordered) != len(nodes):
        raise ScientificMethodError("directed graph contains a cycle; topological ordering does not exist")
    return {"method": "cs.topological_sort.v1", "order": ordered,
            "is_dag": True, "algorithm": "Kahn's algorithm with deterministic lexical tie-breaking"}


def registered_scientific_methods():
    """Return application-owned method functions; no request can supply Python source."""
    identifiers = (
        "math.rational_matrix_multiply.v1",
        "math.rational_determinant.v1",
        "math.rational_solve_linear_system.v1",
        "physics.ideal_gas_law.v1",
        "physics.newton_second_law.v1",
        "chemistry.molarity.v1",
        "chemistry.dilution.v1",
        "biology.exponential_growth.v1",
        "bioinformatics.dna_sequence_qc.v1",
        "environment.water_balance.v1",
        "clinical.binary_outcome_effect.v1",
        "cs.dijkstra_shortest_path.v1",
        "cs.topological_sort.v1",
    )
    return {identifier: (lambda inputs, parameters, seed, identifier=identifier:
                         _method(identifier, inputs, parameters, seed))
            for identifier in identifiers}
