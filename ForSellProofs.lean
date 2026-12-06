import Mathlib

namespace ForSellProofs

theorem distributivity_over_rationals (a b c : ℚ) :
    a * (b + c) = a * b + a * c := by
  ring

theorem difference_of_squares (a b : ℚ) :
    (a + b) * (a - b) = a ^ 2 - b ^ 2 := by
  ring

theorem rearrangement_identity (x y : ℚ) :
    (x + y) ^ 2 = x ^ 2 + 2 * x * y + y ^ 2 := by
  ring

end ForSellProofs
