"""Counterexample-guided polynomial research over exact rationals.

This engine searches a bounded PBE grammar, rejects candidate formulas with
exact rational counterexamples, and repeats synthesis until it finds a formula
whose polynomial identity is proved or the explicit search budget is exhausted.
It proves only equivalence to the supplied symbolic specification over Q.
"""
from __future__ import annotations

from dataclasses import dataclass
from itertools import islice, product
import hashlib
import os
import re
from pathlib import Path
from typing import Any

from engine.artifact_store import canonicalize_to_bytes, parse_json_strict
from engine.exact_math import (
    create_polynomial_identity_certificate,
    evaluate_rational,
    MAX_RATIONAL_BITS,
    verify_polynomial_identity_certificate,
)
from engine.pbe import (
    Example, Expr, SynthesisConfig, render, MAX_SYNTHESIS_EXAMPLE_EVALUATIONS,
)
from engine.pbe_formal import to_polynomial_ast


def _run_tcb_polynomial_verifier(core: Any, left: dict[str, Any], right: dict[str, Any]):
    """Run the independent exact normalizer as an immutable aSelf Lane P worker."""
    from engine.lane_p import LanePExecutor

    source_path = Path(__file__).with_name("polynomial_tcb_worker.py")
    source = source_path.read_text(encoding="utf-8")
    job = LanePExecutor.from_host(core.artifact_store).execute(
        source,
        canonicalize_to_bytes({"left": left, "right": right}),
    )
    result = job.result
    if (
        result.execution_status != "EXITED"
        or result.exit_code != 0
        or result.timed_out
        or result.output_limit_exceeded
        or result.isolation_status != "VERIFIED"
        or result.termination_verified is not True
        or result.cgroup_removed is not True
        or result.cleanup_error is not None
        or type(result.tcb_attestation_artifact_id) is not str
        or re.fullmatch(r"[0-9a-f]{64}", result.tcb_attestation_artifact_id) is None
    ):
        raise RuntimeError(
            "aSelf Lane P did not return a complete verified TCB execution "
            f"(execution={result.execution_status}, isolation={result.isolation_status})"
        )
    certificate = parse_json_strict(result.stdout)
    if type(certificate) is not dict or certificate.get(
        "schema"
    ) != "FORESELL-POLYNOMIAL-IDENTITY-CERTIFICATE-1":
        raise RuntimeError("aSelf Lane P worker returned an invalid polynomial certificate")
    execution = {
        "status": "VERIFIED",
        "execution_location": "aSelf_TCB_Lane_P",
        "run_id": result.run_id,
        "source_artifact_id": job.source_artifact_id,
        "input_artifact_id": job.input_artifact_id,
        "report_artifact_id": result.report_artifact_id,
        "verification_artifact_id": result.verification_artifact_id,
        "os_evidence_artifact_id": result.os_evidence_artifact_id,
        "tcb_attestation_artifact_id": result.tcb_attestation_artifact_id,
        "isolation_status": result.isolation_status,
        "execution_status": result.execution_status,
        "exit_code": result.exit_code,
        "termination_verified": result.termination_verified,
        "cgroup_removed": result.cgroup_removed,
    }
    return certificate, execution


MAX_CEGIS_ITERATIONS = 8
MAX_COUNTEREXAMPLE_EVALUATIONS = 250_000
_COUNTEREXAMPLE_DOMAIN = (-2, -1, 0, 1, 2)


@dataclass(frozen=True, slots=True)
class PolynomialResearchResult:
    """Researcher-readable result for one bounded CEGIS run."""

    payload: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return dict(self.payload)


def _set_nested(target: dict[str, Any], path: tuple[str, ...], value: int) -> None:
    current = target
    for part in path[:-1]:
        prior = current.get(part)
        if prior is None:
            prior = {}
            current[part] = prior
        if type(prior) is not dict:
            raise ValueError("overlapping PBE field paths cannot form one counterexample input")
        current = prior
    current[path[-1]] = value


def _counterexample(
    program_ast: dict[str, Any],
    specification_ast: dict[str, Any],
    field_names: dict[tuple[str, ...], str],
    *,
    max_evaluations: int,
) -> dict[str, Any] | None:
    """Find an exact integer witness; no floating-point sampling is used."""
    variable_names = tuple(sorted(field_names.values()))
    assignments = product(_COUNTEREXAMPLE_DOMAIN, repeat=len(variable_names))
    for values in islice(assignments, max_evaluations):
        variables = dict(zip(variable_names, values))
        actual = evaluate_rational(program_ast, variables)
        expected = evaluate_rational(specification_ast, variables)
        if actual == expected:
            continue
        if actual.denominator != 1 or expected.denominator != 1:
            # PBE's public example format is JSON-compatible and this formal
            # grammar uses integer coefficients, so this is defensive only.
            continue
        input_record: dict[str, Any] = {}
        for path, variable_name in field_names.items():
            _set_nested(input_record, path, variables[variable_name])
        return {
            "input": input_record,
            "expected": expected.numerator,
            "actual": actual.numerator,
            "field_values": {
                ".".join(path): variables[variable_name]
                for path, variable_name in sorted(field_names.items())
            },
            "verification": "exact_rational_evaluation",
        }
    return None


def _same_input(left: tuple[Example, ...], candidate: dict[str, Any]) -> bool:
    return any(example.input == candidate["input"] for example in left)


MAX_POLYNOMIAL_REQUEST_BYTES = 32 * 1024
MAX_POLYNOMIAL_REQUEST_EXAMPLES = 128


@dataclass(frozen=True, slots=True)
class PolynomialConjectureRequest:
    """Strict, typed request for a bounded polynomial conjecture investigation."""

    name: str
    training_examples: tuple[Example, ...]
    validation_examples: tuple[Example, ...]
    specification: Expr
    config: SynthesisConfig
    max_iterations: int
    max_counterexample_evaluations: int

    def to_payload(self) -> dict[str, Any]:
        def expression_dict(expression: Expr) -> dict[str, Any]:
            if expression.op == "field":
                return {"op": "field", "value": list(expression.value)}
            if expression.op == "const":
                return {"op": "const", "value": expression.value}
            return {
                "op": expression.op,
                "args": [expression_dict(child) for child in expression.args],
            }

        return {
            "schema": "FORESELL-POLYNOMIAL-CONJECTURE-REQUEST-1",
            "name": self.name,
            "training_examples": [
                {"input": item.input, "output": item.output}
                for item in self.training_examples
            ],
            "validation_examples": [
                {"input": item.input, "output": item.output}
                for item in self.validation_examples
            ],
            "specification": expression_dict(self.specification),
            "config": {
                "max_cost": self.config.max_cost,
                "max_candidates": self.config.max_candidates,
                "max_per_training_signature": self.config.max_per_training_signature,
            },
            "max_iterations": self.max_iterations,
            "max_counterexample_evaluations": self.max_counterexample_evaluations,
        }


def _parse_polynomial_expression(
    value: Any,
    *,
    depth: int = 0,
    nodes: list[int] | None = None,
) -> Expr:
    if nodes is None:
        nodes = [0]
    nodes[0] += 1
    if depth > 64 or nodes[0] > 256:
        raise ValueError("polynomial specification exceeds its depth or node budget")
    if type(value) is not dict or type(value.get("op")) is not str:
        raise ValueError("polynomial specification nodes must be typed objects")
    operation = value["op"]
    if operation == "field":
        if set(value) != {"op", "value"}:
            raise ValueError("field expression requires exactly op and value")
        path = value["value"]
        if (
            type(path) is not list or not path or len(path) > 32
            or any(type(part) is not str or not part or len(part) > 128 for part in path)
        ):
            raise ValueError("field value must be a bounded non-empty string path")
        return Expr("field", value=tuple(path))
    if operation == "const":
        if (
            set(value) != {"op", "value"}
            or type(value["value"]) is not int
            or value["value"].bit_length() > MAX_RATIONAL_BITS
        ):
            raise ValueError("polynomial constants must be bounded exact integers")
        return Expr("const", value=value["value"])
    arity = {"neg": 1, "add": 2, "sub": 2, "mul": 2}.get(operation)
    if arity is None or set(value) != {"op", "args"}:
        raise ValueError("only field, integer const, neg, add, sub and mul are accepted")
    args = value["args"]
    if type(args) is not list or len(args) != arity:
        raise ValueError(operation + " expression has the wrong arity")
    return Expr(
        operation,
        tuple(
            _parse_polynomial_expression(
                child, depth=depth + 1, nodes=nodes,
            )
            for child in args
        ),
    )


def _expression_field_paths(expression: Expr) -> set[tuple[str, ...]]:
    if expression.op == "field":
        return {expression.value}
    result: set[tuple[str, ...]] = set()
    for child in expression.args:
        result.update(_expression_field_paths(child))
    return result


def _exact_integer_record(value: Any, *, depth: int = 0) -> bool:
    if depth > 32:
        return False
    if type(value) is int:
        return value.bit_length() <= MAX_RATIONAL_BITS
    if type(value) is dict and all(
        type(key) is str and key and _exact_integer_record(item, depth=depth + 1)
        for key, item in value.items()
    ):
        return True
    return False


def _field_value(record: dict[str, Any], path: tuple[str, ...]) -> Any:
    current: Any = record
    for part in path:
        if type(current) is not dict or part not in current:
            raise ValueError("specification field is missing from an example: " + ".".join(path))
        current = current[part]
    if type(current) is not int:
        raise ValueError("specification fields must reference exact integer example values")
    return current


def parse_polynomial_conjecture_request(value: Any) -> PolynomialConjectureRequest:
    """Validate an API/CLI polynomial request before allocating synthesis state."""
    required = {
        "schema", "name", "training_examples", "validation_examples", "specification",
    }
    allowed = required | {
        "config", "max_iterations", "max_counterexample_evaluations",
    }
    if type(value) is not dict or not required <= set(value) or set(value) - allowed:
        raise ValueError("polynomial conjecture request has missing or unsupported fields")
    try:
        raw_size = len(canonicalize_to_bytes(value))
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError("polynomial conjecture request is not canonical JSON") from exc
    if raw_size > MAX_POLYNOMIAL_REQUEST_BYTES:
        raise ValueError("polynomial conjecture request exceeds 32 KiB")
    if value["schema"] != "FORESELL-POLYNOMIAL-CONJECTURE-REQUEST-1":
        raise ValueError("unsupported polynomial conjecture request schema")
    name = value["name"]
    if type(name) is not str or not name.strip() or len(name) > 400:
        raise ValueError("polynomial conjecture name must be non-empty and at most 400 characters")

    def parse_examples(key: str) -> tuple[Example, ...]:
        items = value[key]
        if (
            type(items) is not list or not items
            or len(items) > MAX_POLYNOMIAL_REQUEST_EXAMPLES
        ):
            raise ValueError(
                key + " must contain between 1 and "
                + str(MAX_POLYNOMIAL_REQUEST_EXAMPLES) + " examples"
            )
        parsed: list[Example] = []
        for index, item in enumerate(items):
            if (
                type(item) is not dict or set(item) != {"input", "output"}
                or type(item["input"]) is not dict
                or not item["input"]
                or type(item["output"]) is not int
                or item["output"].bit_length() > MAX_RATIONAL_BITS
                or not _exact_integer_record(item["input"])
            ):
                raise ValueError(key + "[" + str(index) + "] must contain exact integer input fields and exact integer output")
            parsed.append(Example(item["input"], item["output"]))
        return tuple(parsed)

    training = parse_examples("training_examples")
    validation = parse_examples("validation_examples")
    specification = _parse_polynomial_expression(value["specification"])
    field_paths = _expression_field_paths(specification)
    if not field_paths:
        raise ValueError("polynomial specification must reference at least one input field")
    for path in field_paths:
        for example in training + validation:
            _field_value(example.input, path)

    config_value = value.get("config", {})
    if type(config_value) is not dict or set(config_value) - {
        "max_cost", "max_candidates", "max_per_training_signature",
    }:
        raise ValueError("polynomial synthesis config has unsupported fields")
    config = SynthesisConfig(
        max_cost=config_value.get("max_cost", 6),
        max_candidates=config_value.get("max_candidates", 30_000),
        max_per_training_signature=config_value.get("max_per_training_signature", 8),
    )
    max_iterations = value.get("max_iterations", 4)
    if type(max_iterations) is not int or not 1 <= max_iterations <= MAX_CEGIS_ITERATIONS:
        raise ValueError("polynomial max_iterations must be in [1, 8]")
    worst_case_examples = len(training) + len(validation) + max_iterations - 1
    if worst_case_examples * config.max_candidates > MAX_SYNTHESIS_EXAMPLE_EVALUATIONS:
        raise ValueError("polynomial request exceeds the bounded synthesis candidate-example budget")
    max_evaluations = value.get("max_counterexample_evaluations", 25_000)
    if (
        type(max_evaluations) is not int
        or not 1 <= max_evaluations <= MAX_COUNTEREXAMPLE_EVALUATIONS
    ):
        raise ValueError("max_counterexample_evaluations is outside the allowed bound")
    return PolynomialConjectureRequest(
        name=name,
        training_examples=training,
        validation_examples=validation,
        specification=specification,
        config=config,
        max_iterations=max_iterations,
        max_counterexample_evaluations=max_evaluations,
    )



class PolynomialConjectureEngine:
    """Run bounded counterexample-guided synthesis and formal polynomial checking."""

    def __init__(self, core: Any):
        if not callable(getattr(core, "synthesize_program", None)):
            raise TypeError("core must provide synthesize_program()")
        if not callable(getattr(core, "prove_program_equivalence", None)):
            raise TypeError("core must provide prove_program_equivalence()")
        self._core = core

    def run(
        self,
        name: str,
        training_examples: tuple[Example, ...],
        validation_examples: tuple[Example, ...],
        specification: Expr,
        *,
        config: SynthesisConfig | None = None,
        max_iterations: int = 4,
        max_counterexample_evaluations: int = 25_000,
        related_hypothesis_run_node_id: str | None = None,
        related_hypothesis_artifact_id: str | None = None,
    ) -> PolynomialResearchResult:
        require_tcb_raw = os.environ.get("FORESELL_REQUIRE_TCB_MATH", "0")
        if require_tcb_raw not in {"0", "1"}:
            raise ValueError("FORESELL_REQUIRE_TCB_MATH must be exactly 0 or 1")
        require_tcb_math = require_tcb_raw == "1"
        if type(name) is not str or not name.strip() or len(name) > 400:
            raise ValueError("name must be a non-empty string of at most 400 characters")
        if type(training_examples) is not tuple or not training_examples:
            raise TypeError("training_examples must be a non-empty bounded tuple")
        if type(validation_examples) is not tuple or not validation_examples:
            raise TypeError("validation_examples must be a non-empty bounded tuple")
        if any(type(item) is not Example for item in training_examples + validation_examples):
            raise TypeError("training and validation values must be exact PBE Example instances")
        if type(specification) is not Expr:
            raise TypeError("specification must be an exact PBE Expr")
        if type(max_iterations) is not int or not 1 <= max_iterations <= MAX_CEGIS_ITERATIONS:
            raise ValueError(f"max_iterations must be in [1, {MAX_CEGIS_ITERATIONS}]")
        if (
            type(max_counterexample_evaluations) is not int
            or not 1 <= max_counterexample_evaluations <= MAX_COUNTEREXAMPLE_EVALUATIONS
        ):
            raise ValueError(
                "max_counterexample_evaluations must be in "
                f"[1, {MAX_COUNTEREXAMPLE_EVALUATIONS}]"
            )
        if (related_hypothesis_run_node_id is None) != (related_hypothesis_artifact_id is None):
            raise ValueError("hypothesis run node and artifact must be supplied together")
        if related_hypothesis_run_node_id is not None:
            if (
                type(related_hypothesis_run_node_id) is not str
                or not related_hypothesis_run_node_id.startswith("research-run:")
                or type(related_hypothesis_artifact_id) is not str
                or len(related_hypothesis_artifact_id) != 64
                or any(ch not in "0123456789abcdef" for ch in related_hypothesis_artifact_id)
            ):
                raise ValueError("related hypothesis run reference is malformed")
            related_run = self._core.graph_memory.get_node(related_hypothesis_run_node_id)
            if (
                related_run.node_type != "hypothesis_research_run"
                or related_run.content.get("artifact_id") != related_hypothesis_artifact_id
            ):
                raise ValueError("related hypothesis run is not a completed persisted Research Core run")
            prior_artifact = self._core.artifact_store.get(
                "research.agent_run", related_hypothesis_artifact_id,
            )
            if (
                type(prior_artifact) is not dict
                or prior_artifact.get("schema") != "FORESELL-HYPOTHESIS-RESEARCH-RESULT-1"
            ):
                raise ValueError("related hypothesis artifact schema is invalid")
        synthesis_config = config or SynthesisConfig()
        working_training = list(training_examples)
        iterations: list[dict[str, Any]] = []
        final_status = "INCONCLUSIVE"
        termination_reason = "iteration_budget_exhausted"
        final_program_text: str | None = None
        final_specification_text = render(specification)
        final_certificate: dict[str, Any] | None = None
        final_proof: dict[str, Any] | None = None
        proof_method: str | None = None

        for index in range(max_iterations):
            synthesis = self._core.synthesize_program(
                f"{name} / synthesis {index + 1}",
                tuple(working_training),
                validation_examples,
                synthesis_config,
            )
            iteration: dict[str, Any] = {
                "iteration": index + 1,
                "synthesis_artifact_id": synthesis.artifact_id,
                "candidate_verified_on_finite_examples": synthesis.result.verified,
                "candidate_reason": synthesis.result.reason,
                "training_example_count": len(working_training),
                "validation_example_count": len(validation_examples),
                "counterexample": None,
                "formal_proof_artifact_id": None,
                "formal_proof_status": None,
            }
            iterations.append(iteration)
            candidate = synthesis.result.program
            if candidate is None or synthesis.result.verified is not True:
                final_status = "NO_VERIFIED_CANDIDATE"
                termination_reason = "bounded_synthesis_found_no_finitely_verified_candidate"
                break

            final_program_text = render(candidate)
            iteration["candidate_expression"] = final_program_text
            field_names: dict[tuple[str, ...], str] = {}
            try:
                program_ast = to_polynomial_ast(candidate, field_names)
                specification_ast = to_polynomial_ast(specification, field_names)
                certificate = create_polynomial_identity_certificate(
                    program_ast, specification_ast,
                )
            except (TypeError, ValueError, RecursionError) as exc:
                final_status = "UNSUPPORTED_FORMAL_GRAMMAR"
                termination_reason = type(exc).__name__ + ": " + str(exc)[:500]
                break

            final_certificate = certificate
            tcb_execution = None
            if require_tcb_math:
                try:
                    tcb_certificate, tcb_execution = _run_tcb_polynomial_verifier(
                        self._core, program_ast, specification_ast,
                    )
                except Exception as exc:
                    tcb_execution = {
                        "status": "UNAVAILABLE",
                        "execution_location": "aSelf_TCB_Lane_P",
                        "error_type": type(exc).__name__,
                        "reason": str(exc)[:1_000],
                    }
                iteration["tcb_execution"] = tcb_execution
                if (
                    tcb_execution.get("status") == "VERIFIED"
                    and tcb_certificate != certificate
                ):
                    final_status = "TCB_VERIFIER_DISAGREEMENT"
                    termination_reason = (
                        "aSelf Lane P exact normalization differs from the host certificate; "
                        "the theorem is withheld"
                    )
                    break
            proof = self._core.prove_program_equivalence(
                f"{name} / formal check {index + 1}",
                candidate,
                specification,
                related_synthesis_artifact_id=synthesis.artifact_id,
            )
            final_proof = proof
            iteration["formal_proof_artifact_id"] = proof["artifact_id"]
            iteration["formal_proof_status"] = proof["status"]
            iteration["normalization_digest"] = certificate["normalization_digest"]

            if verify_polynomial_identity_certificate(
                program_ast, specification_ast, certificate,
            ):
                if require_tcb_math and (
                    type(tcb_execution) is not dict
                    or tcb_execution.get("status") != "VERIFIED"
                ):
                    final_status = "TCB_UNAVAILABLE"
                    termination_reason = (
                        "the host exact normalizer and Lean are not accepted as theorem evidence "
                        "because the required aSelf Lane P TCB execution was unavailable"
                    )
                elif proof["proved"] is True:
                    final_status = "THEOREM_PROVED"
                    proof_method = (
                        "aself_lane_p_exact_polynomial_normalization+lean_host_corroboration"
                        if require_tcb_math else "lean4_mathlib_kernel"
                    )
                    termination_reason = (
                        "aSelf Lane P independently normalized the polynomial identity; "
                        "Lean also corroborated it on the host"
                        if require_tcb_math
                        else "Lean kernel accepted the generated polynomial identity"
                    )
                elif proof["status"] in {
                    "backend_unavailable", "backend_error", "timed_out", "unsupported_toolchain",
                }:
                    # The exact normalizer is accepted only when its required execution
                    # location (Lane P TCB in production mode) supplied a verified receipt.
                    final_status = "THEOREM_PROVED"
                    proof_method = (
                        "aself_lane_p_exact_polynomial_normalization"
                        if require_tcb_math else "independent_exact_polynomial_normalization"
                    )
                    termination_reason = (
                        "aSelf Lane P exact normalization proved the identity; "
                        "host Lean corroboration was unavailable"
                        if require_tcb_math
                        else "independent exact polynomial normalization proved the identity; "
                             "Lean corroboration was unavailable"
                    )
                else:
                    final_status = "VERIFIER_DISAGREEMENT"
                    termination_reason = (
                        "exact normalization and the Lean backend disagree; "
                        "the theorem is withheld for investigation"
                    )
                break

            witness = _counterexample(
                program_ast,
                specification_ast,
                field_names,
                max_evaluations=max_counterexample_evaluations,
            )
            iteration["counterexample"] = witness
            if witness is None:
                final_status = "CANDIDATE_REJECTED_NO_WITNESS"
                termination_reason = (
                    "canonical polynomial forms differ, but no integer counterexample "
                    "was found within the explicit evaluation budget"
                )
                break

            if _same_input(tuple(working_training), witness):
                final_status = "TRAINING_SPECIFICATION_CONFLICT"
                termination_reason = (
                    "the candidate matches an existing training row but the symbolic "
                    "specification predicts a different value for the same input"
                )
                break
            if _same_input(validation_examples, witness):
                final_status = "VALIDATION_SPECIFICATION_CONFLICT"
                termination_reason = (
                    "the candidate matches an existing held-out row but the symbolic "
                    "specification predicts a different value for the same input"
                )
                break

            if index + 1 == max_iterations:
                final_status = "COUNTEREXAMPLE_FOUND_BUDGET_EXHAUSTED"
                termination_reason = "a valid exact counterexample was found on the final iteration"
                break

            working_training.append(Example(witness["input"], witness["expected"]))
            termination_reason = "counterexample_added_and_synthesis_restarted"

        conjecture_statement = (
            f"∀ rational assignments to the bound input fields: "
            f"{final_program_text} = {final_specification_text}"
            if final_program_text is not None else None
        )
        theorem_statement = (
            conjecture_statement if final_status == "THEOREM_PROVED" else None
        )
        proof_scope = (
            "Polynomial identity over the rational field Q for the supported PBE grammar "
            "(field, integer constants, addition, subtraction, multiplication and negation)."
        )
        what_was_proved = (
            proof_scope if final_status == "THEOREM_PROVED"
            else "No universal theorem was established by this run."
        )
        what_was_not_proved = (
            "This result does not prove that the supplied specification models a real-world "
            "phenomenon, that source data are true, or that a physical/clinical experiment occurred. "
            "Finite training and validation examples alone never establish universal equivalence."
        )
        if require_tcb_math and final_status == "TCB_UNAVAILABLE":
            what_was_not_proved += (
                " The required aSelf Lane P TCB execution did not complete with a verified "
                "attestation; therefore no theorem is accepted in this run."
            )
        retracted_candidates: list[dict[str, Any]] = []
        new_counterexamples: list[dict[str, Any]] = []
        candidate_changes: list[dict[str, Any]] = []
        previous_candidate: str | None = None
        for item in iterations:
            candidate_expression = item.get("candidate_expression")
            if type(candidate_expression) is str:
                if previous_candidate is not None and candidate_expression != previous_candidate:
                    candidate_changes.append({
                        "from": previous_candidate,
                        "to": candidate_expression,
                        "iteration": item["iteration"],
                        "reason": "a preceding exact counterexample changed the synthesis data",
                    })
                previous_candidate = candidate_expression
            witness = item.get("counterexample")
            if type(witness) is dict:
                counterexample_id = hashlib.sha256(
                    canonicalize_to_bytes(witness)
                ).hexdigest()
                new_counterexamples.append({
                    "kind": "exact_counterexample",
                    "counterexample_id": counterexample_id,
                    "iteration": item["iteration"],
                    "input": witness["input"],
                    "expected": witness["expected"],
                    "actual": witness["actual"],
                })
                retracted_candidates.append({
                    "iteration": item["iteration"],
                    "candidate_expression": candidate_expression,
                    "status": "RETRACTED_BY_EXACT_COUNTEREXAMPLE",
                    "counterexample_id": counterexample_id,
                })
        new_results = list(new_counterexamples)
        if theorem_statement is not None and final_proof is not None:
            new_results.append({
                "kind": "formal_theorem",
                "statement": theorem_statement,
                "proof_method": proof_method,
                "formal_proof_artifact_id": final_proof["artifact_id"],
            })
        research_delta = {
            "NEW": new_results,
            "CHANGED": candidate_changes,
            "UNCHANGED": [
                {
                    "item": "user_supplied_symbolic_specification",
                    "expression": final_specification_text,
                },
                {
                    "item": "held_out_validation_set",
                    "example_count": len(validation_examples),
                    "used_to_generate_candidates": False,
                },
            ],
            "NOT_PROVEN": [
                what_was_not_proved,
                "No statement outside the supported polynomial grammar over Q is established.",
            ],
            "RETRACTED": retracted_candidates,
        }
        payload: dict[str, Any] = {
            "schema": "FORESELL-POLYNOMIAL-CEGIS-RESEARCH-1",
            "name": name,
            "related_hypothesis_run_node_id": related_hypothesis_run_node_id,
            "related_hypothesis_artifact_id": related_hypothesis_artifact_id,
            "status": final_status,
            "proof_method": proof_method,
            "execution_requirement": (
                "aSelf_TCB_Lane_P_required" if require_tcb_math
                else "host_exact_normalization_allowed"
            ),
            "tcb_executions": [
                item["tcb_execution"] for item in iterations
                if type(item.get("tcb_execution")) is dict
            ],
            "theorem_statement": theorem_statement,
            "conjecture_statement": conjecture_statement,
            "candidate_expression": final_program_text,
            "specification_expression": final_specification_text,
            "what_was_proved": what_was_proved,
            "what_was_not_proved": what_was_not_proved,
            "research_delta": research_delta,
            "termination_reason": termination_reason,
            "iterations": iterations,
            "total_training_examples": len(working_training),
            "original_training_examples": len(training_examples),
            "validation_examples": len(validation_examples),
            "counterexamples_added": sum(
                1 for item in iterations if item.get("counterexample") is not None
            ),
            "exact_identity_certificate": final_certificate,
            "formal_proof_artifact_id": (
                final_proof["artifact_id"] if final_proof is not None else None
            ),
            "formal_proof_status": (
                final_proof["status"] if final_proof is not None else None
            ),
            "formal_source_digest": (
                final_proof.get("source_digest") if final_proof is not None else None
            ),
            "execution_receipt_sha256": (
                (
                    final_proof.get("proof", {}).get("execution_receipt", {}).get("receipt_sha256")
                    if type(final_proof.get("proof")) is dict
                    and type(final_proof["proof"].get("execution_receipt")) is dict
                    else None
                ) if final_proof is not None else None
            ),
        }
        artifact_id = self._core.artifact_store.put(
            "research.polynomial_cegis",
            canonicalize_to_bytes(payload),
        )
        graph_node_id = "polynomial-research:" + artifact_id
        memory = self._core.graph_memory
        with memory.transaction():
            memory.append_node(graph_node_id, "polynomial_research_run", {
                "name": name,
                "artifact_id": artifact_id,
                "status": final_status,
                "proof_method": proof_method,
                "execution_requirement": payload["execution_requirement"],
                "tcb_executions": payload["tcb_executions"],
                "theorem_statement": theorem_statement,
                "termination_reason": termination_reason,
                "formal_proof_artifact_id": payload["formal_proof_artifact_id"],
                "execution_receipt_sha256": payload["execution_receipt_sha256"],
                "tcb_execution_count": len(payload["tcb_executions"]),
                "counterexamples_added": payload["counterexamples_added"],
                "iteration_count": len(iterations),
                "delta_new_count": len(research_delta["NEW"]),
                "delta_changed_count": len(research_delta["CHANGED"]),
                "delta_retracted_count": len(research_delta["RETRACTED"]),
            })
            if related_hypothesis_run_node_id is not None:
                memory.append_edge(
                    "polynomial-research-hypothesis:" + hashlib.sha256(
                        (artifact_id + "\\0" + related_hypothesis_run_node_id).encode("utf-8")
                    ).hexdigest(),
                    graph_node_id,
                    related_hypothesis_run_node_id,
                    "EXTENDS_HYPOTHESIS_RESEARCH",
                    {"hypothesis_artifact_id": related_hypothesis_artifact_id},
                )
            for item in iterations:
                tcb_record = item.get("tcb_execution")
                if type(tcb_record) is dict and tcb_record.get("status") == "VERIFIED":
                    tcb_node_id = "polynomial-tcb-execution:" + tcb_record["run_id"]
                    memory.append_node(
                        tcb_node_id, "aSelf_tcb_execution",
                        {**tcb_record, "polynomial_research_artifact_id": artifact_id},
                    )
                    memory.append_edge(
                        "polynomial-research-tcb:" + hashlib.sha256(
                            (artifact_id + "\\0" + tcb_record["run_id"]).encode("utf-8")
                        ).hexdigest(),
                        graph_node_id, tcb_node_id, "EXECUTED_IN_ASELF_TCB",
                        {"attestation_artifact_id": tcb_record["tcb_attestation_artifact_id"]},
                    )
                synthesis_id = item["synthesis_artifact_id"]
                memory.append_edge(
                    "polynomial-research-synthesis:" + hashlib.sha256(
                        (artifact_id + "\\0" + synthesis_id).encode("utf-8")
                    ).hexdigest(),
                    graph_node_id,
                    "pbe-synthesis:" + synthesis_id,
                    "INVESTIGATED_SYNTHESIS_CANDIDATE",
                    {"iteration": item["iteration"], "finite_verified": item["candidate_verified_on_finite_examples"]},
                )
                proof_id = item.get("formal_proof_artifact_id")
                if type(proof_id) is str:
                    memory.append_edge(
                        "polynomial-research-proof:" + hashlib.sha256(
                            (artifact_id + "\\0" + proof_id).encode("utf-8")
                        ).hexdigest(),
                        graph_node_id,
                        "pbe-formal-proof:" + proof_id,
                        "CHECKED_FORMAL_EQUIVALENCE",
                        {"iteration": item["iteration"], "status": item["formal_proof_status"]},
                    )
                witness = item.get("counterexample")
                if type(witness) is dict:
                    witness_digest = hashlib.sha256(
                        canonicalize_to_bytes(witness)
                    ).hexdigest()
                    witness_node = "polynomial-counterexample:" + witness_digest
                    memory.append_node(witness_node, "polynomial_counterexample", {
                        "counterexample_id": witness_digest,
                        "input": witness["input"],
                        "expected": witness["expected"],
                        "actual": witness["actual"],
                        "verification": witness["verification"],
                    })
                    memory.append_edge(
                        "polynomial-research-counterexample:" + hashlib.sha256(
                            (artifact_id + "\\0" + witness_digest).encode("utf-8")
                        ).hexdigest(),
                        graph_node_id,
                        witness_node,
                        "FOUND_EXACT_COUNTEREXAMPLE",
                        {"iteration": item["iteration"]},
                    )

        payload["artifact_id"] = artifact_id
        payload["graph_node_id"] = graph_node_id
        payload["published_note_path"] = None
        vault = getattr(self._core, "_obsidian_vault", None)
        if vault is not None:
            payload["published_note_path"] = vault.publish_polynomial_research_execution(payload)
        return PolynomialResearchResult(payload)
