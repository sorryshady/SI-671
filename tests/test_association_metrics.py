from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from association_metrics import confidence, lift, support


class AssociationMetricsTests(unittest.TestCase):
    def setUp(self):
        self.baskets = [["A", "A", "B", "C"], ["A", "B"], ["A"], ["B"], [], ["C"]]

    def test_hand_calculations_and_direction(self):
        for left, right, expected in [({"A"}, {"B"}, (1/3, 2/3, 4/3)),
                                      ({"A", "B"}, {"C"}, (1/6, 1/2, 3/2)),
                                      ({"C"}, {"A"}, (1/6, 1/2, 1))]:
            with self.subTest(left=left, right=right):
                self.assertAlmostEqual(support(self.baskets, left | right), expected[0])
                self.assertAlmostEqual(confidence(self.baskets, left, right), expected[1])
                self.assertAlmostEqual(lift(self.baskets, left, right), expected[2])
        self.assertAlmostEqual(confidence(self.baskets, {"A"}, {"C"}), 1/3)
        self.assertAlmostEqual(confidence(self.baskets, {"C"}, {"A", "B"}), 1/2)
        self.assertEqual(support([["A"], ["A"], []], {"A"}), 2/3)

    def test_zero_counts_and_invalid_inputs(self):
        self.assertEqual(support(self.baskets, {"unknown"}), 0)
        self.assertEqual(confidence(self.baskets, {"A"}, {"unknown"}), 0)
        self.assertEqual(confidence([["A"], ["B"]], {"A"}, {"B"}), 0)
        self.assertEqual(lift([["A"], ["B"]], {"A"}, {"B"}), 0)
        for call in [lambda: support([], {"A"}), lambda: support("ABC", {"A"}),
                     lambda: support(iter(self.baskets), {"A"}), lambda: support(["ABC"], {"A"}),
                     lambda: support([iter(["A"])], {"A"}),
                     lambda: support(self.baskets, "A"), lambda: support(self.baskets, set()),
                     lambda: confidence(self.baskets, set(), {"A"}),
                     lambda: lift(self.baskets, {"A"}, set()),
                     lambda: confidence(self.baskets, {"A"}, {"A"}),
                     lambda: lift(self.baskets, {"A"}, {"A"}),
                     lambda: confidence(self.baskets, {"unknown"}, {"A"}),
                     lambda: lift(self.baskets, {"A"}, {"unknown"}),
                     lambda: lift(self.baskets, {"unknown"}, {"A"})]:
            with self.subTest(call=call), self.assertRaises(ValueError):
                call()


if __name__ == "__main__":
    unittest.main()
