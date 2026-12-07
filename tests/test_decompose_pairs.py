import csv
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from decompose_pairs import HEADERS, analyze, reproduce


def run_fixture(old, new, old_techniques, new_techniques, limit=100):
    profiles = {"15.1": old, "18.0": new}
    techniques = {"15.1": dict.fromkeys(old_techniques, "old name"),
                  "18.0": dict.fromkeys(new_techniques, "new name")}
    rows, summary = analyze(profiles, techniques, limit)
    return {(row["technique_a"], row["technique_b"]): row for row in rows}, summary


class PairDecompositionTests(unittest.TestCase):
    def assert_components(self, row, full_old, full_new, matched_old, matched_new, catalog, links):
        self.assertEqual(tuple(row[key] for key in ("full_count_15_1", "full_count_18_0", "matched_count_15_1",
                                                   "matched_count_18_0", "catalog_contribution", "common_link_contribution")),
                         (full_old, full_new, matched_old, matched_new, catalog, links))
        self.assertEqual(row["delta_count"], catalog + links)

    def test_common_links_and_group_only_churn(self):
        rows, summary = run_fixture({"g1": {"A", "B"}, "g2": set()},
                                    {"g1": {"A", "B"}, "g2": {"A", "B"}}, "AB", "AB")
        self.assert_components(rows[("A", "B")], 1, 2, 1, 2, 0, 1)
        self.assertEqual(summary["common_groups"], 2)
        self.assertEqual(summary["universes"]["15.1"]["isolated_groups"], 1)
        rows, _ = run_fixture({"shared": set(), "gone": {"A", "B"}},
                              {"shared": set(), "new1": {"A", "B"}, "new2": {"A", "B"}}, "AB", "AB")
        self.assert_components(rows[("A", "B")], 1, 2, 0, 0, 1, 0)

    def test_technique_and_simultaneous_churn_count_once(self):
        rows, _ = run_fixture({"shared": {"A", "Y"}},
                              {"shared": {"A", "X"}, "new": {"A", "X"}}, "AY", "AX")
        self.assert_components(rows[("A", "X")], 0, 2, 0, 0, 2, 0)
        self.assert_components(rows[("A", "Y")], 1, 0, 0, 0, -1, 0)
        self.assertFalse(rows[("A", "X")]["matched_eligible"])
        self.assertFalse(rows[("A", "Y")]["matched_eligible"])

    def test_opposing_contributions_can_cancel(self):
        rows, summary = run_fixture({"g1": {"A", "B"}, "g2": {"A", "B"}},
                                    {"g1": {"A", "B"}, "g2": set(), "new": {"A", "B"}}, "AB", "AB")
        self.assert_components(rows[("A", "B")], 2, 2, 2, 1, 1, -1)
        self.assertEqual(rows[("A", "B")]["component_category"], "both_opposing")
        self.assertEqual(summary["zero_net_nonzero_components"], 1)

    def test_tied_cutoff_uses_canonical_ids_and_union(self):
        rows, summary = run_fixture({"g": {"C", "B", "A"}}, {"g": {"D", "C", "A"}}, "ABCD", "ABCD", limit=1)
        self.assertEqual(set(rows), {("A", "B"), ("A", "C")})
        self.assertEqual(summary["cutoffs"]["15.1"], {"count": 1, "above_cutoff": 0, "tied_at_cutoff": 3, "ties_selected": 1})
        self.assertEqual(rows[("A", "C")]["rank_15_1"], 2)
        self.assertFalse(rows[("A", "C")]["selected_15_1"])
        self.assertTrue(rows[("A", "C")]["selected_18_0"])
        reversed_rows, reversed_summary = run_fixture({"g": {"A", "B", "C"}}, {"g": {"A", "C", "D"}}, "DCBA", "DCBA", limit=1)
        self.assertEqual((rows, summary), (reversed_rows, reversed_summary))

    def test_input_validation_preserves_existing_outputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "results"
            output.mkdir()
            for filename in ("pair_decomposition.csv", "pair_summary.json"):
                (output / filename).write_bytes(b"previous\n")
            base = {
                "groups": [(release, "G0001", "group") for release in ("15.1", "18.0")],
                "techniques": [(release, technique, "technique") for release in ("15.1", "18.0") for technique in ("T0001", "T0002")],
                "group_techniques": [(release, "G0001", technique) for release in ("15.1", "18.0") for technique in ("T0001", "T0002")],
            }
            def write(tables):
                hashes = {}
                for name, records in tables.items():
                    path = root / f"{name}.csv"
                    with path.open("w", newline="", encoding="utf-8") as source:
                        writer = csv.writer(source)
                        writer.writerow(HEADERS[name])
                        writer.writerows(records)
                    hashes[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
                return hashes
            cases = [dict(base, groups=base["groups"] + [("15.1", "G0001", "different name")]),
                     dict(base, groups=base["groups"][:1]),
                     dict(base, group_techniques=base["group_techniques"] + [("18.0", "G9999", "T0001")])]
            for tables in cases:
                hashes = write(tables)
                with self.assertRaises(ValueError):
                    reproduce(root, hashes, output)
            hashes = write(base)
            (root / "groups.csv").write_bytes(b"changed\n")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                reproduce(root, hashes, output)
            for filename in ("pair_decomposition.csv", "pair_summary.json"):
                self.assertEqual((output / filename).read_bytes(), b"previous\n")


if __name__ == "__main__":
    unittest.main()
