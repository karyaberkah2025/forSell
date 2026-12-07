"""CLI for running a bounded PBE synthesis job from a JSON specification."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from engine.artifact_store import parse_json_strict
from engine.pbe import Example, Expr, SynthesisConfig, synthesize, verify_program


def _expr_to_dict(expr: Expr) -> dict[str, Any]:
    value = list(expr.value) if expr.op == "field" else expr.value
    return {
        "op": expr.op,
        "value": value,
        "args": [_expr_to_dict(arg) for arg in expr.args],
    }


def load_spec(path: Path) -> tuple[tuple[Example, ...], tuple[Example, ...], SynthesisConfig]:
    raw_bytes = path.read_bytes()
    if len(raw_bytes) > 10 * 1024 * 1024:
        raise ValueError("PBE specification exceeds 10 MiB")
    raw = parse_json_strict(raw_bytes)
    allowed = {
        "schema", "name", "related_research_result_id", "training", "validation", "config",
    }
    if type(raw) is not dict or set(raw) - allowed:
        raise ValueError("PBE specification contains unsupported top-level fields")
    if type(raw) is not dict or raw.get("schema") != "FRONTIER-PBE-SPEC-1":
        raise ValueError("unsupported PBE specification schema")
    def parse_examples(key: str) -> tuple[Example, ...]:
        values = raw.get(key)
        if type(values) is not list:
            raise ValueError(f"{key} must be a list")
        parsed = []
        for index, item in enumerate(values):
            if type(item) is not dict or type(item.get("input")) is not dict or "output" not in item:
                raise ValueError(f"{key}[{index}] must contain an object input and output")
            parsed.append(Example(item["input"], item["output"]))
        return tuple(parsed)
    config_data = raw.get("config", {})
    if type(config_data) is not dict:
        raise ValueError("config must be an object")
    config = SynthesisConfig(**config_data)
    return parse_examples("training"), parse_examples("validation"), config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Synthesize a bounded DSL program from examples")
    parser.add_argument("spec", type=Path, help="JSON file following FRONTIER-PBE-SPEC-1")
    args = parser.parse_args(argv)
    try:
        training, validation, config = load_spec(args.spec)
        result = synthesize(training, validation, config)
        independent_failures = (
            verify_program(result.program, training + validation)
            if result.program is not None else ()
        )
        independent_verification_passed = (
            result.program is not None and not independent_failures
        )
        verified = result.held_out_passed and independent_verification_passed
        output = {
            "schema": "FRONTIER-PBE-RESULT-1",
            "verified": verified,
            "held_out_passed": result.held_out_passed,
            "verification_status": (
                "independently_verified" if verified else
                "reference_verifier_rejected" if result.program is not None and independent_failures else
                "not_verified"
            ),
            "independent_verification_failures": list(independent_failures),
            "program": _expr_to_dict(result.program) if result.program else None,
            "rendered_program": None,
            "cost": result.cost,
            "explored_candidates": result.explored_candidates,
            "training_examples": result.training_examples,
            "validation_examples": result.validation_examples,
            "counterexamples": list(result.counterexamples),
            "reason": result.reason,
        }
        if result.program is not None:
            from engine.pbe import render
            output["rendered_program"] = render(result.program)
        encoded = json.dumps(output, ensure_ascii=False, indent=2) + "\n"
        print(encoded, end="")
        return 0 if verified else 2
    except Exception as exc:
        print(f"PBE synthesis failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
