from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from pair_null import check_state, propose, run_chain, sample_summary, signal_diagnostics


class PairNullTests(unittest.TestCase):
    def test_valid_swap_and_invalid_stays_keep_isolates_degrees(self):
        edges = [("g", "A"), ("h", "B")]
        edge_set = set(edges)
        groups = {"g": {"A"}, "h": {"B"}, "isolated": set()}
        techniques = {"A": {"g"}, "B": {"h"}, "isolated": set()}
        gd, td = {g: len(items) for g, items in groups.items()}, {t: len(items) for t, items in techniques.items()}
        self.assertFalse(propose(edges, edge_set, groups, techniques, 0, 0))
        self.assertTrue(propose(edges, edge_set, groups, techniques, 0, 1))
        self.assertEqual(edge_set, {("g", "B"), ("h", "A")})
        check_state(edges, edge_set, groups, techniques, gd, td)
        full_edges = [("g", "A"), ("h", "B"), ("g", "B")]
        before = full_edges.copy()
        self.assertFalse(propose(full_edges, set(full_edges), {}, {}, 0, 1))
        self.assertEqual(full_edges, before)

    def test_tiny_matching_support_stays_and_fixed_seed(self):
        profiles = {"g": {"A"}, "h": {"B"}, "isolated": set()}
        first = run_chain(profiles, ["A", "B", "isolated"], [("A", "B")], 7, 2, 1, draws=128)
        self.assertEqual(first, run_chain(profiles, ["A", "B", "isolated"], [("A", "B")], 7, 2, 1, draws=128))
        self.assertEqual(first["attempts"], 260)
        self.assertGreater(first["accepted"], 0)
        self.assertGreater(first["stayed"], 0)
        self.assertEqual(set(first["edge_retention"]), {0, 1})
        self.assertEqual(first["counts"], [[0]] * 128)
        self.assertEqual(first["retained_invariant_checks"], 128)

    def test_empirical_quantiles_ties_and_strict_flag(self):
        result = sample_summary(2, [1] * 95 + [2] * 5)
        self.assertEqual((result["null_q025"], result["null_q95"], result["null_q975"]), (1, 1, 2))
        self.assertTrue(result["observed_gt_null_q95"])
        self.assertFalse(sample_summary(1, [1] * 100)["observed_gt_null_q95"])

    def test_split_rhat_constants_and_known_variance(self):
        self.assertEqual(signal_diagnostics([[1] * 8] * 4)["status"], "constant_undefined")
        self.assertEqual(signal_diagnostics([[1] * 8, [2] * 8, [1] * 8, [2] * 8])["status"], "between_chain_constants_concerning")
        result = signal_diagnostics([[0, 2, 0, 2, 0, 2, 0, 2]] * 4)
        self.assertAlmostEqual(result["W"], 4/3)
        self.assertEqual(result["B"], 0)
        self.assertAlmostEqual(result["split_rhat"], (3/4) ** .5)


if __name__ == "__main__":
    unittest.main()
