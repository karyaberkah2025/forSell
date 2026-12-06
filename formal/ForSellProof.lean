import Mathlib

/-!
# forSell formal proof kernel checks

Theorems in this file are compiled by Lean 4 with Mathlib in CI.
The Python adapter generates a separate theorem from a validated polynomial AST;
it never accepts arbitrary Lean source from a research prompt.
-/

namespace ForSellProof

theorem square_expansion_over_rationals (x : ℚ) :
    (x + 1) ^ 2 = x ^ 2 + 2 * x + 1 := by
  ring

theorem rational_distributivity (x y z : ℚ) :
    x * (y + z) = x * y + x * z := by
  ring

theorem rational_fraction_reduction (x : ℚ) :
    x / 3 + 2 * x / 3 = x := by
  ring

end ForSellProof
