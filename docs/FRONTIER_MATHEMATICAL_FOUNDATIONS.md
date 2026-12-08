# FRONTIER Mathematical Foundations and Proof Obligations

Status: `ENGINEERING_MATHEMATICS / FORMAL_PROOFS_NOT_YET_ESTABLISHED`

This document records the mathematical claims that arise from the original
FRONTIER Development OS work, especially M1 and Gates 2L-2R. It is not a
mathematical synthesis engine specification and does not assert a pure-mathematics
contribution. It separates implementable invariants, proof obligations, empirical
evidence, and claims that must not be overstated.

## 1. Project objective and assurance boundaries

FRONTIER targets a Provably Correct Development OS across three distinct claims:

1. Functional correctness: an output satisfies a stated formal specification.
2. Source integrity: the bytes executed are the same bytes that were admitted
   and verified.
3. Runtime enforcement: the operating-system kernel actually enforces the
   configured isolation and resource constraints.

These claims require different evidence. A digest can bind bytes but cannot
prove functional correctness. A passing unit test can establish a tested
behavior but cannot alone prove kernel enforcement. A configured cgroup is
not evidence that the kernel enforced the intended limits.

The workstreams remain separated:

- M1 — Source Integrity Binding: canonical grant representation, manifest
  binding, policy fingerprint, and consistency checks against filesystem state.
- M2 — Trust Infrastructure: trust anchors, signatures, attestation, and
  revocation.
- M3 — Host and Runtime Assurance: kernel-level cgroup, seccomp, and namespace
  enforcement.
- M4 — Trusted Source Ingestion Boundary: broker-controlled ingestion and
  immutable source snapshot outside the agent's write authority.
- M5 — Independent Acceptance: adversarial tests, regression evidence, and
  independent assurance reporting.

A control must be attributed to its owning workstream. In particular, M1
consistency validation does not establish M4 immutability or M2 authenticity.

## 2. Canonical encoding and injectivity

### 2.1 Delimiter ambiguity

A delimiter-only encoding is not injective when field values may contain the
delimiter. For example, the tuples `("a|b", "c")` and `("a", "b|c")`
both serialize to `a|b|c`.

### 2.2 Length-prefix construction

For a byte string (x), define a 32-bit big-endian length prefix:

[
E(x) = operatorname{u32be}(|x|) mathbin{|} x
]

For a tuple of (n) byte strings, with a fixed domain tag and fixed tuple
schema, define:

[
C(x_1,ldots,x_n) =
D mathbin{|} operatorname{u64be}(n)
mathbin{|} E(x_1) mathbin{|} cdots mathbin{|} E(x_n)
]

The encoding is injective over the admitted domain if all of the following
hold:

- the domain tag (D) is fixed and unambiguous;
- tuple arity is encoded or fixed by the schema;
- each field length is encoded in a fixed-width, fixed-endian representation;
- each field's byte representation is canonical (for text, a specified
  encoding such as strict UTF-8);
- field order and field types are fixed by the schema;
- field lengths fit the prefix range and are rejected before encoding if they
  do not.

Proof sketch: the decoder first reads the fixed domain tag and tuple arity.
For each field it reads exactly four length bytes, obtains a unique nonnegative
length, and consumes exactly that many following bytes. Repeating this process
for the declared arity yields one unique tuple. Therefore, if two admitted
tuples have the same encoding, their arities, field lengths, and field byte
sequences are equal, so the tuples are equal.

This proves injectivity of the canonical byte encoding. It does **not** prove
that a subsequent finite hash function is injective.

### 2.3 Hashing boundary

For SHA-256:

[
H : {0,1}^{*} ightarrow {0,1}^{256}
]

The input domain is unbounded while the output space is finite. By the
pigeonhole principle, collisions necessarily exist over the unrestricted
input domain. The security claim is computational collision resistance under
the expected attack model, not mathematical collision impossibility.

Hexadecimal rendering of a 256-bit digest as exactly 64 lowercase hexadecimal
characters is a bijection between 256-bit strings and the set of 64-character
lowercase hexadecimal strings.

## 3. Bound-first, parse-second and resource bounds

The intended invariant is that attacker-controlled input is bounded before
operations that can allocate memory proportional to its size.

For a canonical grant with fixed metadata, closure entries, and paths, an
aggregate budget can be expressed as:

[
B_{mathrm{total}} =
B_{mathrm{domain}} +
sum_i (B_{mathrm{tag}} + B_{mathrm{len}} + |UTF8(f_i)|) +
B_{mathrm{count}} +
sum_j (B_{mathrm{len}} + |UTF8(p_j)|)
]

The exact constants and terms must be taken from the implementation's wire
format, not copied from an illustrative formula. Every encoded count and
length must have an explicit maximum. Overflow and over-budget cases must
fail closed before materializing encoded copies, split path components, or
large intermediate collections.

For (n) closure entries, a typical bound is linear in the total input size
(B) for validation and hashing. If canonicalization sorts entries, the
comparison cost also includes sorting; a defensible bound is
(O(n\log n + B)) under conventional string-comparison accounting, with
the precise bound depending on key lengths and sorting implementation.

Worst-case arithmetic examples are capacity calculations, not proof of runtime
memory consumption unless all allocations and interpreter overhead are
included in the measured model.

## 4. Other mathematical foundations and their limits

### 4.1 Set and predicate logic

Validation rules can be expressed as predicates over a finite field set. For
example:

[
\forall f \in F: \operatorname{type}(f)=\text{str}
\land |f| \leq M
]

Set difference is appropriate for computing missing required controllers.
The implementation must still establish that the observed controller set was
obtained from the intended kernel interface and at the correct time.

### 4.2 Filesystem graph traversal

A directory hierarchy can be modelled as a rooted tree. Descriptor-relative
traversal with no-follow semantics constrains resolution to opened directory
objects and avoids trusting a path string after a prior check.

The proof obligation is not merely that a path is syntactically beneath a
root. It must establish, for every traversal step, that the next object was
opened relative to the already validated directory descriptor, symlinks were
not followed where prohibited, and the final object satisfies the expected
type and identity constraints.

This mitigates specific path-substitution and symlink-race classes. It does
not prove all filesystem operations race-free without examining the complete
open/use sequence and the filesystem semantics.

### 4.3 Modular arithmetic and identifiers

SHA-256's internal word operations use arithmetic modulo (2^{32}). This is
a valid algebraic description of those algorithm operations.

Filesystem device and inode identifiers, however, must not be described as
elements of a modular group merely because they are represented by integers.
Their semantics are filesystem/kernel identifiers; no group structure is
implied by the representation.

### 4.4 Formal languages

A path grammar restricted to slash-separated components from a finite
character class, with explicit rejection of empty, `.`, and `..` components,
is regular and can be recognized by a finite-state machine. Do not claim a
context-free grammar is needed unless the actual language has nested structure
requiring that expressive power.

### 4.5 Type constraints

Exact runtime type checks such as `type(x) is T` reject subclasses; this is
a concrete runtime validation rule. It can be described using type-theoretic
language, but that alone is not a formal type-safety proof or a dependent-type
system.

### 4.6 Concurrency and TOCTOU

A race probability cannot generally be calculated as
(P(check)P(modify)P(use)). That product would require a defined probability
space and appropriate independence/conditional-probability assumptions.
For security review, identify the adversarial schedule, mutable object,
check/use interval, and synchronization or descriptor-binding invariant.
Prefer a deterministic adversarial test that exercises the race window over
an unsupported probability formula.

### 4.7 HMAC test doubles

A test double that computes an HMAC-shaped value can validate call wiring,
serialization, and expected accept/reject behavior. It does not establish
production cryptographic security, secure key generation/storage, constant-time
behavior, key rotation, revocation, or trust-anchor authenticity.

## 5. Evidence taxonomy

Keep these result classes distinct:

- `STATIC_REVIEW`: source-level reasoning; no execution implied.
- `UNIT_TEST_PASS`: specified unit tests passed in the recorded environment.
- `ADVERSARIAL_TEST_PASS`: a named negative/positive control passed.
- `KERNEL_ENFORCEMENT_PASS`: live kernel evidence demonstrates the requested
  enforcement behavior on the identified host/kernel.
- `INDEPENDENT_ACCEPTANCE_PASS`: an independent verifier reproduced the
  result from the same pinned inputs.
- `NOT_RUN`, `BLOCKED`, or `INCOMPLETE`: required evidence is absent.

Never promote unit-test success to kernel enforcement, or a CI VM result to
production-host acceptance without an explicit equivalence argument.

## 6. Evidence and claims still required

The supplied project summary identifies the following historical gaps that
must remain visible until new evidence closes them:

- delegated cgroup v2 enforcement on a target Ubuntu 24.04 VM;
- direct observation of kernel counters and lifecycle cleanup, including
  `pids.events:max`, `memory.events:oom_kill`, and `populated 0`;
- M4 immutable ingestion boundary;
- executable/binary provenance pinned to verified bytes;
- target Python 3.10.9 compatibility, distinct from tests on Python 3.13.5;
- independent acceptance evidence for the integrated system.

The current repository's later runtime and CI work must be reported with its
own commit, runner, kernel, and test evidence. It must not be retroactively
treated as evidence that an earlier Gate 2R or dongOw baseline was tested.

## 7. Publication language

Supported language, when tied to actual artifacts:

- mathematical foundations of canonical source-integrity encoding;
- formalized validation invariants and resource bounds;
- filesystem race mitigation through descriptor-relative operations;
- empirical kernel-enforcement evidence on a named environment, when collected.

Do not claim a pure-mathematics contribution, formal theorem verification,
complete functional correctness, or production runtime proof without the
corresponding theorem statements, proof artifacts, and independent execution
evidence.
