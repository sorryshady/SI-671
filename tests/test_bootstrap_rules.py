from pathlib import Path
import sys
import unittest

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from bootstrap_rules import align_common, classify, count_features, interval, metrics_from_counts, resampling_weights


class RuleBootstrapTests(unittest.TestCase):
    def test_alignment_retains_common_isolates_and_filters_catalog(self):
        profiles = {"15.1": {"b": {"A", "X"}, "a": set(), "gone": {"A"}},
                    "18.0": {"a": {"B"}, "b": set(), "new": {"B"}}}
        techniques = {"15.1": dict.fromkeys("ABX"), "18.0": dict.fromkeys("ABY")}
        groups, common, baskets = align_common(profiles, techniques)
        self.assertEqual((groups, common), (["a", "b"], ["A", "B"]))
        self.assertEqual(baskets, {"15.1": [set(), {"A"}], "18.0": [{"B"}, set()]})

    def test_paired_duplicate_group_weights_and_independent_sampling_trap(self):
        old = [{"A", "B"}, set()]
        new = [{"A", "B"}, {"A"}]
        weights = np.array([[2, 0], [0, 2], [1, 1]])
        a = weights @ count_features(old, [("A", "B")]).reshape(2, -1)
        b = weights @ count_features(new, [("A", "B")]).reshape(2, -1)
        old_support, _ = metrics_from_counts(a.reshape(3, 1, 3), 2)
        new_support, _ = metrics_from_counts(b.reshape(3, 1, 3), 2)
        np.testing.assert_equal(old_support[:, 0], [1, 0, .5])
        np.testing.assert_equal(new_support - old_support, 0)
        self.assertNotEqual(float(new_support[0, 0] - old_support[1, 0]), 0)
        first = resampling_weights(2, draws=8, seed=7)
        np.testing.assert_equal(first, resampling_weights(2, draws=8, seed=7))
        np.testing.assert_equal(first.sum(axis=1), 2)

    def test_zero_joint_undefined_marginals_and_valid_threshold(self):
        supports, lifts = metrics_from_counts(np.array([[1, 1, 0], [0, 1, 0]]), 2)
        np.testing.assert_equal(supports, [0, 0])
        self.assertEqual(lifts[0], 0)
        self.assertTrue(np.isnan(lifts[1]))
        values = np.r_[np.zeros(3960), np.full(40, np.nan)]
        self.assertEqual(interval(values, True, 3960), ([0, 0], 3960))
        values[0] = np.nan
        self.assertEqual(interval(values, True, 3960), (None, 3959))
        self.assertEqual(interval(np.zeros(4000), False, 3960), (None, 4000))

    def test_interpolation_bands_equality_and_undefined_priority(self):
        ci, valid = interval(np.array([0., 10.]))
        np.testing.assert_allclose(ci, [.25, 9.75])
        self.assertEqual(valid, 2)
        self.assertEqual(classify([-.05, .05], [-.25, .25]), "within_both_bands")
        self.assertEqual(classify([.051, .1], [-.5, .5]), "beyond_a_band")
        self.assertEqual(classify([-.1, -.051], [-.25, .25]), "beyond_a_band")
        self.assertEqual(classify([.05, .1], [-.25, .25]), "inconclusive")
        self.assertEqual(classify([-.1, .1], [-.1, .1]), "inconclusive")
        self.assertEqual(classify([.1, .2], None), "unestimable")


if __name__ == "__main__":
    unittest.main()
