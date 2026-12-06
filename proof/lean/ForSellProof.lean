import Mathlib

namespace ForSellProof

/-- Sanity theorem: the exact polynomial normalizer and generated tactic use the same
rational-number semantics as Lean's kernel. -/
theorem rational_polynomial_ring_sanity
    (x y : ℚ) :
    (x + y) ^ 2 = x ^ 2 + 2 * x * y + y ^ 2 := by
  ring

/-- The kernel discharges the distributive identity used in Research Core tests. -/
theorem rational_distributivity
    (x y z : ℚ) :
    x * (y + z) = x * y + x * z := by
  ring

end ForSellProof
