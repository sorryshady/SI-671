from pathlib import Path
import sys
import unittest

import networkx as nx
from sklearn.metrics import adjusted_rand_score

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from communities import fit, overlap, partition_comparison, project, q95, reference_diagnostics, threshold_status


class CommunityTests(unittest.TestCase):
    def test_jaccard_recomputed_after_group_and_technique_restriction(self):
        old = {"common": {"A", "B"}, "removed": {"A", "X"}}
        graph = project(old, "ABXZ")
        self.assertEqual(graph["A"]["B"]["weight"], .5)
        restricted = project({"common": old["common"] & set("ABZ")}, "ABZ")
        self.assertEqual(restricted["A"]["B"]["weight"], 1)
        self.assertEqual(set(nx.isolates(restricted)), {"Z"})
        self.assertEqual(overlap(graph, restricted)["binary_jaccard"], .5)
        self.assertEqual(overlap(graph, restricted)["weighted_min_over_max"], 1/3)

    def test_isolates_edgeless_canonical_labels_and_q_sum(self):
        graph = project({"g": {"B", "A"}, "h": {"D", "C"}}, "ZDCBA")
        communities, q, modularity = fit(graph)
        self.assertEqual(communities, [("A", "B"), ("C", "D"), ("Z",)])
        self.assertAlmostEqual(sum(q), modularity)
        self.assertAlmostEqual(modularity, .5)
        self.assertEqual(q[-1], 0)
        empty = project({"g": set()}, "BA")
        self.assertEqual(fit(empty), ([("A",), ("B",)], [None, None], None))
        self.assertIsNone(overlap(empty, empty)["binary_jaccard"])
        self.assertEqual(threshold_status(None, None), "no_edges")

    def test_ari_is_label_permutation_invariant_and_excludes_isolates(self):
        graph = project({"g": {"A", "B"}, "h": {"C", "D"}}, "ABCDE")
        a, _, _ = fit(graph)
        comparison = partition_comparison({"15.1": graph, "18.0": graph}, {"15.1": a, "18.0": a[::-1]})
        self.assertEqual(comparison["adjusted_rand_index"], 1)
        self.assertEqual(comparison["eligible_common_techniques"], 4)
        self.assertEqual(comparison["excluded_common_techniques"], 1)
        self.assertEqual(adjusted_rand_score([0, 0, 1, 1], [9, 9, 3, 3]), 1)

    def test_quantile_strict_ties_and_statistic_specific_warnings(self):
        self.assertEqual(q95([0] * 60 + [1] * 4), 1)
        self.assertEqual(threshold_status(1, 1), "not_above_reference")
        self.assertEqual(threshold_status(2, 1), "above_reference")
        self.assertEqual(threshold_status(2, 1, warning=True), "inconclusive")
        self.assertEqual(threshold_status(0, 1, warning=True, isolate=True), "untested_isolate")
        self.assertTrue(reference_diagnostics([[1.] * 16] * 4)["warning"])
        self.assertTrue(reference_diagnostics([[1.] * 16, [2.] * 16, [1.] * 16, [2.] * 16])["warning"])
        self.assertFalse(reference_diagnostics([[0., 1.] * 8] * 4)["warning"])


if __name__ == "__main__":
    unittest.main()
