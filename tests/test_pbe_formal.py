from __future__ import annotations

import os
import shutil
import unittest

from engine.pbe import Expr
from engine.pbe_formal import PBEFormalProofError, prove_pbe_equivalence


def field(name: str) -> Expr:
    return Expr("field", value=(name,))


def const(value: int) -> Expr:
    return Expr("const", value=value)


class PBEFormalProofTests(unittest.TestCase):
    def test_maps_same_pbe_field_to_same_formal_variable(self):
        captured = {}

        class Backend:
            def verify(self, left, right):
                captured["left"] = left
                captured["right"] = right
                return {
                    "backend": "test-backend",
                    "status": "proved",
                    "proved": True,
                    "source_digest": "a" * 64,
                }

        result = prove_pbe_equivalence(
            Expr("add", (field("x"), field("x"))),
            Expr("mul", (const(2), field("x"))),
            backend=Backend(),
        )
        self.assertTrue(result["proved"])
        self.assertEqual(result["field_bindings"], {"x": "forsell_field_0"})
        self.assertEqual(captured["left"]["args"][0], captured["left"]["args"][1])
        self.assertEqual(captured["left"]["args"][0], captured["right"]["args"][1])

    def test_rejects_operations_outside_exact_polynomial_semantics(self):
        unsupported = Expr("div", (field("x"), const(2)))
        with self.assertRaisesRegex(PBEFormalProofError, "supports only"):
            prove_pbe_equivalence(unsupported, field("x"), backend=object())

    def test_rejects_float_constants_instead_of_claiming_exactness(self):
        with self.assertRaisesRegex(PBEFormalProofError, "integer constants only"):
            prove_pbe_equivalence(
                Expr("mul", (field("x"), Expr("const", value=2.0))),
                Expr("mul", (field("x"), const(2))),
                backend=object(),
            )

    def test_lean_kernel_proves_pbe_equivalence_for_all_rational_inputs(self):
        if not shutil.which("lean"):
            if os.environ.get("FORESELL_REQUIRE_LEAN") == "1":
                self.fail("FORESELL_REQUIRE_LEAN=1 but Lean is not installed")
            self.skipTest("Lean 4 is not installed in this test environment")

        result = prove_pbe_equivalence(
            Expr("add", (field("x"), field("x"))),
            Expr("mul", (const(2), field("x"))),
        )
        self.assertTrue(result["proved"], result)
        self.assertEqual(result["status"], "proved")
        self.assertEqual(
            result["verification_scope"],
            "Lean kernel proof of polynomial equivalence over Q; this implies equivalence for "
            "integer-valued inputs under exact integer semantics, but does not certify Python "
            "binary-float execution. The user-supplied specification remains a separate obligation.",
        )


if __name__ == "__main__":
    unittest.main()
