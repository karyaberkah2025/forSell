# Lane L Verification Plan

## Present checks

The current verifier checks:
- identifier shape at domain-object construction;
- evidence-link referential integrity;
- presence of evidence links for claims in the graph;
- source and claim references in a ResearchResult;
- experiment references in a ResearchBundle;
- optional source artifact retrieval and digest verification;
- deterministic canonical serialization.

## Explicit non-guarantees

The current implementation does not prove:
- source publisher identity or authenticity;
- truth of source content;
- correctness of human or model reasoning;
- causal validity, statistical significance, or absence of bias;
- complete reproducibility of external experiments;
- absence of all implementation defects.

## Proof-obligation roadmap

| ID | Property | Candidate method | Status |
|---|---|---|---|
| L-INV-01 | Evidence links never dangle | Property-based and invariant tests | Initial unit tests |
| L-INV-02 | Same canonical payload has same artifact ID | Property-based tests | Existing primitive; expand tests |
| L-INV-03 | Tampered source bytes are rejected | Adversarial tests | Initial unit test |
| L-INV-04 | Conflicting evidence remains visible | State-space tests | Initial unit test |
| L-INV-05 | Bundle serialization is deterministic | Repeated serialization tests | Initial unit test |
| L-INV-06 | Verifier fails closed on missing references | Fault injection | Initial unit test |
| L-FORMAL-01 | Graph validation preserves invariants under all operation sequences | TLA+/PlusCal or exhaustive state exploration | Not started |
| L-FORMAL-02 | Canonical identity properties | Independent reference implementation and proof review | Not started |

A test marked initial is not a completed proof. Formal status must only change
when the specification, proof artifact, checker version, and reproducible
verification result are committed and reviewed.
