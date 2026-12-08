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
from typing import Any

from engine.artifact_store import canonicalize_to_bytes
from engine.exact_math import (
    create_polynomial_identity_certificate,
    evaluate_rational,
    verify_polynomial_identity_certificate,
)
from engine.pbe import Example, Expr, SynthesisConfig, render
from engine.pbe_formal import to_polynomial_ast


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
    ) -> PolynomialResearchResult:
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
        synthesis_config = config or SynthesisConfig()
        working_training = list(training_examples)
        iterations: list[dict[str, Any]] = []
        final_status = "INCONCLUSIVE"
        termination_reason = "iteration_budget_exhausted"
        final_program: Expr | None = None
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

            final_program = candidate
            final_program_text = render(candidate)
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
                if proof["proved"] is True:
                    final_status = "THEOREM_PROVED"
                    proof_method = "lean4_mathlib_kernel"
                    termination_reason = "Lean kernel accepted the generated polynomial identity"
                elif proof["status"] in {
                    "backend_unavailable", "backend_error", "timed_out", "unsupported_toolchain",
                }:
                    # The independent exact normalizer is itself a proof procedure
                    # for this restricted polynomial grammar. Preserve the Lean
                    # failure as provenance; never relabel it as a Lean proof.
                    final_status = "THEOREM_PROVED"
                    proof_method = "independent_exact_polynomial_normalization"
                    termination_reason = (
                        "independent exact polynomial normalization proved the identity; "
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
        payload: dict[str, Any] = {
            "schema": "FORESELL-POLYNOMIAL-CEGIS-RESEARCH-1",
            "name": name,
            "status": final_status,
            "proof_method": proof_method,
            "theorem_statement": theorem_statement,
            "conjecture_statement": conjecture_statement,
            "candidate_expression": final_program_text,
            "specification_expression": final_specification_text,
            "what_was_proved": what_was_proved,
            "what_was_not_proved": what_was_not_proved,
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
                "theorem_statement": theorem_statement,
                "termination_reason": termination_reason,
                "formal_proof_artifact_id": payload["formal_proof_artifact_id"],
                "execution_receipt_sha256": payload["execution_receipt_sha256"],
                "counterexamples_added": payload["counterexamples_added"],
                "iteration_count": len(iterations),
            })
            for item in iterations:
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
