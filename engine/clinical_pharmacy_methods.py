"""Bounded clinical-statistics and pharmacokinetic computation methods.

These functions calculate declared mathematical models from supplied data. They
do not diagnose, prescribe, establish clinical efficacy, or replace measured
pharmacokinetic/clinical observations.
"""
from __future__ import annotations

from decimal import Context, Decimal, InvalidOperation, localcontext
from fractions import Fraction
from typing import Any


_MAX_COUNT = 1_000_000_000
_MAX_DECIMAL_CHARS = 96


class ClinicalPharmacyMethodError(ValueError):
    """A clinical/pharmacy input violates its narrow computational contract."""


def _exact_object(value: Any, required: set[str]) -> dict[str, Any]:
    if type(value) is not dict or set(value) != required:
        raise ClinicalPharmacyMethodError(
            "input must contain exactly " + ", ".join(sorted(required))
        )
    return value


def _count(value: Any, name: str) -> int:
    if type(value) is not int or not 0 <= value <= _MAX_COUNT:
        raise ClinicalPharmacyMethodError(
            name + " must be an integer count between 0 and 1000000000"
        )
    return value


def _decimal(value: Any, name: str, *, allow_zero: bool = False) -> Decimal:
    if type(value) not in (str, int) or type(value) is bool:
        raise ClinicalPharmacyMethodError(name + " must be an exact decimal string or integer")
    raw = str(value)
    if not raw or len(raw) > _MAX_DECIMAL_CHARS:
        raise ClinicalPharmacyMethodError(name + " exceeds the decimal input length budget")
    try:
        parsed = Decimal(raw)
    except InvalidOperation as exc:
        raise ClinicalPharmacyMethodError(name + " is not a valid decimal") from exc
    if not parsed.is_finite() or abs(parsed.adjusted()) > 100:
        raise ClinicalPharmacyMethodError(name + " must be finite and within the exponent budget")
    if parsed < 0 or (not allow_zero and parsed == 0):
        qualifier = "non-negative" if allow_zero else "positive"
        raise ClinicalPharmacyMethodError(name + " must be " + qualifier)
    return parsed


def diagnostic_accuracy_2x2(payload: Any) -> dict[str, Any]:
    """Calculate exact diagnostic test metrics from a reference-standard 2x2 table."""
    data = _exact_object(payload, {
        "true_positive", "false_positive", "false_negative", "true_negative",
    })
    tp = _count(data["true_positive"], "true_positive")
    fp = _count(data["false_positive"], "false_positive")
    fn = _count(data["false_negative"], "false_negative")
    tn = _count(data["true_negative"], "true_negative")
    if tp + fp + fn + tn == 0:
        raise ClinicalPharmacyMethodError("the 2x2 table must contain at least one observation")

    def ratio(numerator: int, denominator: int) -> Fraction | None:
        return Fraction(numerator, denominator) if denominator else None

    sensitivity = ratio(tp, tp + fn)
    specificity = ratio(tn, tn + fp)
    ppv = ratio(tp, tp + fp)
    npv = ratio(tn, tn + fn)
    lr_positive = (
        sensitivity / (1 - specificity)
        if sensitivity is not None and specificity is not None and specificity != 1
        else None
    )
    lr_negative = (
        (1 - sensitivity) / specificity
        if sensitivity is not None and specificity is not None and specificity != 0
        else None
    )
    return {
        "method": "clinical.diagnostic_accuracy_2x2.v1",
        "counts": {
            "true_positive": tp, "false_positive": fp,
            "false_negative": fn, "true_negative": tn,
        },
        "sensitivity": sensitivity,
        "specificity": specificity,
        "positive_predictive_value": ppv,
        "negative_predictive_value": npv,
        "positive_likelihood_ratio": lr_positive,
        "negative_likelihood_ratio": lr_negative,
        "total_observations": tp + fp + fn + tn,
        "exact": True,
        "verification_scope": (
            "Exact descriptive metrics for the supplied 2x2 table and reference standard."
        ),
        "limitations": [
            "Predictive values depend on the prevalence and sampling frame of this dataset.",
            "No confidence intervals, external validation, calibration, or clinical utility analysis is implied.",
            "This calculation does not diagnose an individual or recommend a clinical decision.",
        ],
    }


def one_compartment_iv_bolus(payload: Any) -> dict[str, Any]:
    """Evaluate a one-compartment IV bolus model with first-order elimination."""
    data = _exact_object(payload, {
        "dose_mg", "volume_distribution_L", "clearance_L_per_hour", "time_hours",
    })
    dose = _decimal(data["dose_mg"], "dose_mg")
    volume = _decimal(data["volume_distribution_L"], "volume_distribution_L")
    clearance = _decimal(data["clearance_L_per_hour"], "clearance_L_per_hour")
    elapsed = _decimal(data["time_hours"], "time_hours", allow_zero=True)
    if elapsed > Decimal("1000000"):
        raise ClinicalPharmacyMethodError("time_hours exceeds the one-million-hour model budget")

    with localcontext(Context(prec=50, Emin=-200, Emax=200)):
        elimination_rate = clearance / volume
        initial_concentration = dose / volume
        concentration = initial_concentration * (-(elimination_rate * elapsed)).exp()
        auc = dose / clearance
        half_life = Decimal(2).ln() / elimination_rate

    return {
        "method": "pharmacy.one_compartment_iv_bolus.v1",
        "model": "one_compartment_iv_bolus_first_order_elimination",
        "inputs": {
            "dose_mg": dose,
            "volume_distribution_L": volume,
            "clearance_L_per_hour": clearance,
            "time_hours": elapsed,
        },
        "elimination_rate_per_hour": elimination_rate,
        "initial_concentration_mg_per_L": initial_concentration,
        "concentration_at_time_mg_per_L": concentration,
        "auc_zero_to_infinity_mg_hour_per_L": auc,
        "elimination_half_life_hours": half_life,
        "arithmetic": "Decimal precision 50; exponential model evaluation",
        "verification_scope": (
            "Numerical evaluation of the stated one-compartment IV bolus model only."
        ),
        "assumptions": [
            "Instantaneous intravenous bolus input.",
            "Single, well-mixed apparent distribution compartment.",
            "Linear, first-order elimination with constant clearance and volume.",
            "No absorption phase, multicompartment distribution, active metabolite, or time-varying physiology.",
        ],
        "limitations": [
            "This is not an individual dosing recommendation or clinical prediction.",
            "Model parameters must come from an independently validated source or measured study.",
            "No patient-specific efficacy, safety, toxicity, or therapeutic-window conclusion is established.",
        ],
    }


def _dispatch(method: str, inputs: tuple[Any, ...], parameters: dict[str, Any], seed: int | None) -> Any:
    del parameters, seed
    if type(inputs) is not tuple or len(inputs) != 1:
        raise ClinicalPharmacyMethodError("clinical/pharmacy method requires one input artifact")
    if method == "clinical.diagnostic_accuracy_2x2.v1":
        return diagnostic_accuracy_2x2(inputs[0])
    if method == "pharmacy.one_compartment_iv_bolus.v1":
        return one_compartment_iv_bolus(inputs[0])
    raise ClinicalPharmacyMethodError("unknown clinical/pharmacy method")


def registered_clinical_pharmacy_methods():
    """Return the fixed application-owned clinical/pharmacy method registry."""
    identifiers = (
        "clinical.diagnostic_accuracy_2x2.v1",
        "pharmacy.one_compartment_iv_bolus.v1",
    )
    return {
        identifier: (
            lambda inputs, parameters, seed, identifier=identifier:
            _dispatch(identifier, inputs, parameters, seed)
        )
        for identifier in identifiers
    }
