"""Exact rational stoichiometric balancing from explicit molecular compositions."""
from __future__ import annotations

from fractions import Fraction
from math import gcd, lcm
import re
from typing import Any


class ChemistryMethodError(ValueError):
    """Invalid reaction specification or ambiguous stoichiometric nullspace."""


_ELEMENT_RE = re.compile(r"[A-Z][a-z]?\Z", re.ASCII)
_MAX_COMPOUNDS = 64
_MAX_ELEMENTS = 32
_MAX_ATOM_COUNT = 1_000_000
_MAX_RATIONAL_BITS = 13_000


def _bounded(value: Fraction) -> Fraction:
    if (value.numerator.bit_length() > _MAX_RATIONAL_BITS
            or value.denominator.bit_length() > _MAX_RATIONAL_BITS):
        raise ChemistryMethodError("stoichiometric elimination exceeded the rational bit budget")
    return value


def _compound(raw: Any, label: str) -> tuple[str, dict[str, int]]:
    if type(raw) is not dict or set(raw) != {"formula", "composition"}:
        raise ChemistryMethodError(label + " must contain formula and composition")
    formula = raw["formula"]
    composition = raw["composition"]
    if type(formula) is not str or not formula.strip() or len(formula) > 64:
        raise ChemistryMethodError(label + " formula must be a non-empty short string")
    if type(composition) is not dict or not composition or len(composition) > _MAX_ELEMENTS:
        raise ChemistryMethodError(label + " composition must be a non-empty element-count object")
    normalized = {}
    for element, count in composition.items():
        if (type(element) is not str or _ELEMENT_RE.fullmatch(element) is None
                or type(count) is not int or not 1 <= count <= _MAX_ATOM_COUNT):
            raise ChemistryMethodError(label + " has an invalid element symbol or atom count")
        normalized[element] = count
    return formula.strip(), normalized


def balance_reaction(payload: Any) -> dict[str, Any]:
    """Balance a reaction exactly; require a unique positive nullspace ray."""
    if (type(payload) is not dict or set(payload) != {"reactants", "products"}
            or type(payload["reactants"]) is not list or type(payload["products"]) is not list):
        raise ChemistryMethodError("reaction requires reactants and products arrays")
    reactants = tuple(_compound(item, f"reactants[{index}]")
                      for index, item in enumerate(payload["reactants"]))
    products = tuple(_compound(item, f"products[{index}]")
                     for index, item in enumerate(payload["products"]))
    compounds = reactants + products
    if not reactants or not products or len(compounds) > _MAX_COMPOUNDS:
        raise ChemistryMethodError("reaction requires both sides and at most 64 compounds")

    elements = sorted({
        element
        for _formula, composition in compounds
        for element in composition
    })
    if not elements or len(elements) > _MAX_ELEMENTS:
        raise ChemistryMethodError("reaction must contain between 1 and 32 distinct elements")

    matrix = []
    for element in elements:
        row = []
        for index, (_formula, composition) in enumerate(compounds):
            count = composition.get(element, 0)
            row.append(Fraction(count if index < len(reactants) else -count))
        matrix.append(row)

    row_count = len(matrix)
    column_count = len(compounds)
    pivot_columns: list[int] = []
    pivot_row = 0
    for column in range(column_count):
        pivot = next(
            (index for index in range(pivot_row, row_count)
             if matrix[index][column] != 0),
            None,
        )
        if pivot is None:
            continue
        matrix[pivot_row], matrix[pivot] = matrix[pivot], matrix[pivot_row]
        pivot_value = matrix[pivot_row][column]
        matrix[pivot_row] = [_bounded(value / pivot_value) for value in matrix[pivot_row]]
        for index in range(row_count):
            if index == pivot_row:
                continue
            factor = matrix[index][column]
            if factor:
                matrix[index] = [
                    _bounded(value - factor * pivot_entry)
                    for value, pivot_entry in zip(matrix[index], matrix[pivot_row])
                ]
        pivot_columns.append(column)
        pivot_row += 1
        if pivot_row == row_count:
            break

    free_columns = [column for column in range(column_count) if column not in pivot_columns]
    if len(free_columns) != 1:
        raise ChemistryMethodError(
            "reaction does not have a unique one-dimensional stoichiometric solution"
        )
    vector = [Fraction(0) for _ in range(column_count)]
    vector[free_columns[0]] = Fraction(1)
    for row_index in range(len(pivot_columns) - 1, -1, -1):
        column = pivot_columns[row_index]
        vector[column] = _bounded(-sum(
            matrix[row_index][other] * vector[other]
            for other in range(column_count) if other != column
        ))
    if any(value <= 0 for value in vector):
        raise ChemistryMethodError("reaction has no strictly positive balance in the supplied direction")

    common_denominator = 1
    for value in vector:
        common_denominator = lcm(common_denominator, value.denominator)
        if common_denominator.bit_length() > _MAX_RATIONAL_BITS:
            raise ChemistryMethodError(
                "stoichiometric common denominator exceeds the 13000-bit budget"
            )
    integer_coefficients = [
        value.numerator * (common_denominator // value.denominator)
        for value in vector
    ]
    if any(abs(value).bit_length() > _MAX_RATIONAL_BITS for value in integer_coefficients):
        raise ChemistryMethodError("stoichiometric coefficient exceeds the 13000-bit budget")
    common_factor = 0
    for value in integer_coefficients:
        common_factor = gcd(common_factor, value)
    coefficients = [value // common_factor for value in integer_coefficients]
    if any(value.bit_length() > _MAX_RATIONAL_BITS for value in coefficients):
        raise ChemistryMethodError("reduced stoichiometric coefficient exceeds the 13000-bit budget")

    atom_totals = {}
    for element in elements:
        left_total = sum(
            coefficients[index] * compounds[index][1].get(element, 0)
            for index in range(len(reactants))
        )
        right_total = sum(
            coefficients[len(reactants) + index] *
            compounds[len(reactants) + index][1].get(element, 0)
            for index in range(len(products))
        )
        if left_total != right_total:
            raise ChemistryMethodError("internal balance verification failed")
        if max(abs(left_total).bit_length(), abs(right_total).bit_length()) > _MAX_RATIONAL_BITS:
            raise ChemistryMethodError("balanced atom total exceeds the 13000-bit output budget")
        atom_totals[element] = {"reactants": left_total, "products": right_total}

    left_terms = [
        (str(coefficients[index]) + " " if coefficients[index] != 1 else "")
        + compounds[index][0]
        for index in range(len(reactants))
    ]
    right_terms = [
        (str(coefficients[len(reactants) + index]) + " "
         if coefficients[len(reactants) + index] != 1 else "")
        + compounds[len(reactants) + index][0]
        for index in range(len(products))
    ]
    return {
        "method": "chemistry.balance_reaction.v1",
        "balanced": True,
        "equation": " + ".join(left_terms) + " -> " + " + ".join(right_terms),
        "reactant_coefficients": coefficients[:len(reactants)],
        "product_coefficients": coefficients[len(reactants):],
        "element_atom_totals": atom_totals,
        "algorithm": "exact rational nullspace by reduced row echelon form",
        "verification_scope": (
            "elemental atom conservation for the explicit molecular compositions supplied; "
            "does not infer molecular structures, charge states, reaction pathways or energetics"
        ),
    }


def _balance_method(inputs: tuple[Any, ...], parameters: dict[str, Any], seed: int | None):
    del parameters, seed
    if len(inputs) != 1:
        raise ChemistryMethodError("reaction balancing requires one input artifact")
    return balance_reaction(inputs[0])


def registered_chemistry_methods():
    """Return the fixed application-owned chemistry method registry."""
    return {"chemistry.balance_reaction.v1": _balance_method}
