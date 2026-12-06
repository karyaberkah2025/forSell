# forSell Lean proof backend

This Lake package pins Lean 4 and Mathlib to the same stable release through
`lean-toolchain` and `lakefile.lean`. GitHub Actions builds the package, primes
the Mathlib cache, and then requires the Python proof-backend integration tests
to receive a kernel-accepted `proved` result.

The application adapter only compiles a theorem generated from the validated
polynomial AST. It does not execute model-written Lean code or arbitrary tactics.
The current adapter scope is polynomial identities over `ℚ`, discharged with
Mathlib's `ring` tactic. It is not a general-purpose theorem prover.
