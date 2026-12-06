import unittest

from engine.pbe import (
    E1BeamSearch, E2OffsetAlignment, E4CompletenessAudit,
    E5BoundedFormalization, E6SynchronizedReachability, Example, PBEEngine,
)


class PBETests(unittest.TestCase):
    def test_ea1_synthesizes_and_executes_uppercase_program(self):
        examples = (Example(("hello",), "HELLO"), Example(("world",), "WORLD"))
        result = PBEEngine().synthesize(examples, max_depth=2)
        self.assertEqual(result["engine"], "PBE-E-A1")
        self.assertEqual(result["synthesis"].program.op, "upper")
        self.assertEqual(result["e5_verification"]["verdict"], "PASS")
        self.assertEqual(result["e6_outputs"], ("HELLO", "WORLD"))

    def test_e2_finds_common_substring_offsets(self):
        examples = (Example(("xxABCyy",), "ABC"), Example(("zzABCqq",), "ABC"))
        self.assertEqual(E2OffsetAlignment.infer(examples), (2, 5))

    def test_e4_does_not_claim_global_completeness(self):
        result = E1BeamSearch().synthesize((Example(("a",), "A"),), max_depth=1)
        audit = E4CompletenessAudit.assess(result)
        self.assertFalse(audit["global_completeness_claim"])

    def test_e5_detects_failure_and_e6_fails_closed(self):
        examples = (Example(("abc",), "ABC"), Example(("def",), "XYZ"))
        result = E1BeamSearch().synthesize(examples, max_depth=2)
        self.assertIsNone(result.program)
        self.assertFalse(result.exact_examples)

    def test_e6_requires_all_examples_to_match(self):
        examples = (Example(("one",), "ONE"), Example(("two",), "TWO"))
        program = E1BeamSearch().synthesize(examples, max_depth=2).program
        self.assertEqual(E6SynchronizedReachability.execute(program, examples),
                         ("ONE", "TWO"))


if __name__ == "__main__":
    unittest.main()
