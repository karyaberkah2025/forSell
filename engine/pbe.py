"""Bounded Programming-by-Example (PBE) engine.

This is a new, explicitly bounded string-transformation synthesizer. Its
results are finite-example solutions, not proofs of behavior on unseen inputs.
"""
from __future__ import annotations

from dataclasses import dataclass
from itertools import product
from typing import Iterable


@dataclass(frozen=True, slots=True)
class Example:
    inputs: tuple[str, ...]
    output: str


@dataclass(frozen=True, slots=True)
class Program:
    op: str
    args: tuple["Program | str | int", ...]

    def evaluate(self, inputs: tuple[str, ...]) -> str:
        if self.op == "arg":
            index = self.args[0]
            if index >= len(inputs):
                raise ValueError("program input index out of range")
            return inputs[index]
        if self.op == "const":
            return str(self.args[0])
        values = [arg.evaluate(inputs) if isinstance(arg, Program) else arg
                  for arg in self.args]
        if self.op == "concat":
            return "".join(str(value) for value in values)
        if self.op == "upper":
            return str(values[0]).upper()
        if self.op == "lower":
            return str(values[0]).lower()
        if self.op == "strip":
            return str(values[0]).strip()
        if self.op == "replace":
            return str(values[0]).replace(str(values[1]), str(values[2]))
        if self.op == "slice":
            return str(values[0])[int(values[1]):int(values[2])]
        raise ValueError(f"unsupported DSL operation: {self.op}")

    def render(self) -> str:
        if self.op == "arg":
            return f"arg[{self.args[0]}]"
        if self.op == "const":
            return repr(self.args[0])
        return f"{self.op}(" + ", ".join(
            arg.render() if isinstance(arg, Program) else repr(arg)
            for arg in self.args
        ) + ")"


@dataclass(frozen=True, slots=True)
class SynthesisResult:
    program: Program | None
    explored: int
    complete: bool
    exact_examples: bool
    diagnostics: tuple[str, ...]


def _validate_examples(examples: tuple[Example, ...]) -> None:
    if not examples:
        raise ValueError("at least one example is required")
    width = len(examples[0].inputs)
    if width == 0 or any(len(e.inputs) != width for e in examples):
        raise ValueError("examples must have the same non-zero input arity")
    if any(type(v) is not str for e in examples for v in (*e.inputs, e.output)):
        raise TypeError("PBE v1 accepts exact strings only")


def _score(program: Program, examples: tuple[Example, ...]) -> int:
    score = 0
    for example in examples:
        try:
            score += program.evaluate(example.inputs) == example.output
        except (ValueError, IndexError):
            pass
    return score


class E1BeamSearch:
    """Deterministic bounded beam search over the PBE v1 DSL."""

    def synthesize(self, examples: tuple[Example, ...], *, max_depth: int = 3,
                   beam_width: int = 500, budget: int = 20_000) -> SynthesisResult:
        _validate_examples(examples)
        if not 1 <= max_depth <= 6 or not 1 <= beam_width <= 10_000:
            raise ValueError("max_depth must be 1..6 and beam_width 1..10000")
        if not 1 <= budget <= 1_000_000:
            raise ValueError("budget must be 1..1000000")
        terminals = [Program("arg", (i,)) for i in range(len(examples[0].inputs))]
        constants = sorted({e.output for e in examples if e.output})
        terminals.extend(Program("const", (value,)) for value in constants[:32])
        frontier = terminals[:]
        seen: set[tuple[str, ...]] = set()
        explored = 0
        complete = True
        for depth in range(max_depth + 1):
            ranked = sorted(frontier, key=lambda p: (-_score(p, examples), len(p.render()), p.render()))
            for candidate in ranked:
                explored += 1
                signature = tuple(candidate.evaluate(e.inputs) for e in examples)
                if signature == tuple(e.output for e in examples):
                    return SynthesisResult(candidate, explored, complete, True, ())
                if explored >= budget:
                    complete = False
                    return SynthesisResult(None, explored, False, False,
                                           ("search budget exhausted",))
                seen.add(signature)
            if depth == max_depth:
                break
            pool = ranked[:beam_width]
            next_frontier: list[Program] = []
            for item in pool:
                next_frontier.extend((Program("upper", (item,)),
                                      Program("lower", (item,)),
                                      Program("strip", (item,))))
                for other in pool:
                    if len(next_frontier) >= budget:
                        complete = False
                        break
                    next_frontier.append(Program("concat", (item, other)))
                if len(next_frontier) >= budget:
                    break
            unique: dict[tuple[str, ...], Program] = {}
            for candidate in next_frontier:
                signature = tuple(candidate.evaluate(e.inputs) for e in examples)
                if signature not in seen:
                    unique.setdefault(signature, candidate)
            frontier = list(unique.values())
            if not frontier:
                break
        return SynthesisResult(None, explored, complete, False,
                               ("no exact program found within configured DSL and bounds",))


class E2OffsetAlignment:
    """Infer constant input substring offsets using cross-example dynamic programming."""

    @staticmethod
    def infer(examples: tuple[Example, ...]) -> tuple[int, int] | None:
        _validate_examples(examples)
        width = len(examples[0].inputs)
        candidates: set[tuple[int, int]] | None = None
        for column in range(width):
            local = {(start, start + len(e.output))
                     for e in examples
                     for start in range(len(e.inputs[column]) + 1)
                     if e.inputs[column][start:start + len(e.output)] == e.output}
            candidates = local if candidates is None else candidates & local
        if not candidates:
            return None
        return min(candidates, key=lambda pair: (pair[1] - pair[0], pair[0], pair[1]))


class E3DSLCapabilityGap:
    """Report likely missing DSL operations without pretending to synthesize them."""

    @staticmethod
    def diagnose(examples: tuple[Example, ...]) -> tuple[str, ...]:
        _validate_examples(examples)
        if all(e.output in e.inputs for e in examples):
            return ("substring extraction is represented by E2 offset alignment",)
        if all(e.output == e.output.upper() for e in examples):
            return ("case transformation may be covered by upper()",)
        if all(e.output == e.output.lower() for e in examples):
            return ("case transformation may be covered by lower()",)
        if all(len(e.inputs) == 1 and e.output in e.inputs[0] for e in examples):
            return ("variable substring offsets may require a richer slice grammar",)
        return ("examples may require an operator outside the bounded PBE v1 DSL",)


class E4CompletenessAudit:
    """Audit whether the configured finite search exhausted its declared bounds."""

    @staticmethod
    def assess(result: SynthesisResult) -> dict[str, object]:
        return {
            "bounded_search_complete": result.complete,
            "exact_examples_satisfied": result.exact_examples,
            "explored_candidates": result.explored,
            "global_completeness_claim": False,
            "reason": "completeness applies only to the declared finite DSL and search bounds",
        }


class E5BoundedFormalization:
    """Check a candidate against a finite validation domain (not an unbounded proof)."""

    @staticmethod
    def verify(program: Program, examples: Iterable[Example]) -> dict[str, object]:
        checked = 0
        failures = []
        for index, example in enumerate(examples):
            checked += 1
            try:
                actual = program.evaluate(example.inputs)
            except Exception as exc:
                failures.append({"index": index, "error": type(exc).__name__})
                continue
            if actual != example.output:
                failures.append({"index": index, "expected": example.output,
                                 "actual": actual})
        return {"verdict": "PASS" if not failures else "FAIL",
                "bounded_cases_checked": checked, "failures": failures,
                "unbounded_correctness_proved": False}


class E6SynchronizedReachability:
    """Execute one candidate over all examples and report synchronized outcomes."""

    @staticmethod
    def execute(program: Program, examples: tuple[Example, ...]) -> tuple[str, ...]:
        _validate_examples(examples)
        outputs = tuple(program.evaluate(example.inputs) for example in examples)
        if outputs != tuple(example.output for example in examples):
            raise ValueError("candidate does not reach all example targets synchronously")
        return outputs


class PBEEngine:
    """PBE E-A1 orchestration over E1..E6 bounded research components."""

    def __init__(self):
        self.e1 = E1BeamSearch()
        self.e2 = E2OffsetAlignment()
        self.e3 = E3DSLCapabilityGap()
        self.e4 = E4CompletenessAudit()
        self.e5 = E5BoundedFormalization()
        self.e6 = E6SynchronizedReachability()

    def synthesize(self, examples: tuple[Example, ...], *, max_depth: int = 3,
                   beam_width: int = 500, budget: int = 20_000) -> dict[str, object]:
        result = self.e1.synthesize(examples, max_depth=max_depth,
                                    beam_width=beam_width, budget=budget)
        output: dict[str, object] = {
            "engine": "PBE-E-A1", "dsl": "PBE-STRING-1",
            "synthesis": result, "e4_completeness": self.e4.assess(result),
            "e3_diagnostics": self.e3.diagnose(examples),
            "e2_common_offsets": self.e2.infer(examples),
        }
        if result.program is not None:
            output["e5_verification"] = self.e5.verify(result.program, examples)
            output["e6_outputs"] = self.e6.execute(result.program, examples)
            output["program"] = result.program.render()
        return output
