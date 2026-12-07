from fractions import Fraction
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from robustness import choose_cases, collapse, frequent_exclusions, mapped_pair, parent_map, threshold_eligible, witness_groups


def pattern(uuid, external, child=False):
    return {"type": "attack-pattern", "id": uuid, "x_mitre_is_subtechnique": child,
            "external_references": [{"source_name": "mitre-attack", "external_id": external}]}


class RobustnessTests(unittest.TestCase):
    def test_active_hierarchy_not_id_prefix_and_profile_dedup(self):
        nodes = [pattern("p", "T0001"), pattern("c", "T9999.001", True), pattern("other", "T0002.001")]
        relation = {"type": "relationship", "relationship_type": "subtechnique-of", "source_ref": "c", "target_ref": "p"}
        mapping = parent_map(nodes + [relation, dict(relation, x_mitre_deprecated=True), dict(relation, revoked=True)])
        self.assertEqual(mapping, {"T0001": "T0001", "T9999.001": "T0001", "T0002.001": "T0002.001"})
        self.assertEqual(collapse({"g": {"T0001", "T9999.001"}, "isolated": set()}, mapping), {"g": {"T0001"}, "isolated": set()})
        for records in (nodes, nodes + [relation, relation], nodes + [dict(relation, target_ref="missing")]):
            with self.assertRaises(ValueError):
                parent_map(records)

    def test_mapped_self_changed_alias_and_ineligible(self):
        mappings = {"15.1": {"A": "P", "B": "P", "C": "Q", "D": "P"},
                    "18.0": {"A": "P", "B": "P", "C": "Q", "D": "Q"}}
        self.assertEqual(mapped_pair(("A", "B"), mappings, {"P", "Q"})[0], "self_collision")
        self.assertEqual(mapped_pair(("B", "C"), mappings, {"P", "Q"}), mapped_pair(("A", "C"), mappings, {"P", "Q"}))
        self.assertEqual(mapped_pair(("C", "D"), mappings, {"P", "Q"})[0], "self_collision")
        mappings["18.0"]["D"] = "R"
        self.assertEqual(mapped_pair(("C", "D"), mappings, {"P", "Q", "R"})[0], "changed_mapping")
        self.assertEqual(mapped_pair(("A", "C"), mappings, {"P"})[0], "ineligible")

    def test_frequency_ties_empty_groups_and_exact_thresholds(self):
        baskets = {"15.1": [{"B"}, {"A"}, set()], "18.0": [{"B"}, {"B"}, set()]}
        excluded, ranked = frequent_exclusions(baskets, ["C", "B", "A"], number=1)
        self.assertEqual(excluded, {"A", "B"})
        self.assertEqual(ranked["15.1"], [("A", 1)])
        self.assertFalse(threshold_eligible(7, 8, 148, Fraction(1, 20)))
        self.assertTrue(threshold_eligible(8, 8, 148, Fraction(1, 20)))
        self.assertFalse(threshold_eligible(29, 30, 148, Fraction(1, 5)))
        self.assertTrue(threshold_eligible(30, 30, 148, Fraction(1, 5)))

    def test_rational_orientation_ranking_and_witness_priority(self):
        baskets = {"15.1": [{"A", "B"}, {"A"}, set()], "18.0": [{"A", "B"}, set(), set()]}
        chosen = choose_cases(baskets, [("A", "B")])
        self.assertEqual((chosen[0]["antecedent"], chosen[0]["delta"]), ("A", Fraction(1, 2)))
        tied = {"15.1": [{"A", "B"}, {"A", "B"}, {"A"}, {"B"}],
                "18.0": [{"A", "B"}, {"A", "B"}, set(), set()]}
        self.assertEqual(choose_cases(tied, [("A", "B")])[0]["antecedent"], "A")
        states = {"b": ((True, True), (True, False)), "a": ((True, False), (True, True)),
                  "c": ((False, False), (True, False))}
        self.assertEqual(witness_groups(states), ["a", "c"])
        del states["c"]
        self.assertEqual(witness_groups(states), ["a", "b"])
        self.assertEqual(witness_groups({"g": ((True, False), (False, False))}), ["g"])


if __name__ == "__main__":
    unittest.main()
