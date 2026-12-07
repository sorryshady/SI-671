"""Validate fixed hand/ATT&CK rules against mlxtend; no full-catalog mining."""

import csv
from datetime import date
import hashlib
from importlib.metadata import version
import json
import math
from pathlib import Path
import platform

import pandas as pd
from mlxtend.frequent_patterns import apriori, association_rules

from association_metrics import confidence, lift, support


ROOT = Path(__file__).resolve().parents[1]
TOLERANCE = 1e-12


def compare(baskets, cases):
    columns = sorted(set().union(*(left | right for left, right in cases)))
    frame = pd.DataFrame([{item: item in basket for item in columns} for basket in baskets], dtype=bool)
    frequent = apriori(frame, min_support=1 / len(baskets), use_colnames=True)
    rules = association_rules(frequent, metric="confidence", min_threshold=0)
    results = []
    for left, right in cases:
        match = rules[(rules.antecedents == frozenset(left)) & (rules.consequents == frozenset(right))]
        assert len(match) == 1, (left, right, "expected one library rule")
        ours = {"support": support(baskets, left | right),
                "confidence": confidence(baskets, left, right), "lift": lift(baskets, left, right)}
        theirs = {metric: float(match.iloc[0][metric]) for metric in ours}
        assert all(math.isclose(ours[key], theirs[key], rel_tol=0, abs_tol=TOLERANCE) for key in ours), (ours, theirs)
        results.append({"antecedent": sorted(left), "consequent": sorted(right), "core": ours, "mlxtend": theirs})
    return results


def main():
    if not __debug__:
        raise RuntimeError("run without -O: validation requires assertions enabled")
    hand = [{"A", "B", "C"}, {"A", "B"}, {"A"}, {"B"}, set(), {"C"}]
    cases = [({"A"}, {"B"}), ({"A", "B"}, {"C"}), ({"C"}, {"A"}), ({"A"}, {"C"})]
    record = {"validated_on": date.today().isoformat(), "command": ".venv/bin/python scripts/validate_association_metrics.py",
              "python_version": platform.python_version(),
              "versions": {package: version(package) for package in ("mlxtend", "pandas", "numpy", "scipy", "scikit-learn", "matplotlib", "joblib")},
              "absolute_tolerance": TOLERANCE, "relative_tolerance": 0,
              "method": "Boolean projection to selected items; retain all rows including empty baskets; apriori min_support=1/N; association_rules confidence threshold=0.",
              "hand_counts": {"N": 6, "A": 3, "B": 3, "C": 2, "AB": 2, "AC": 1, "ABC": 1},
              "hand_rules": compare(hand, cases), "real_data": {}}
    provenance = json.loads((ROOT / "data/validation.json").read_text())
    input_hashes = {}
    for filename in ("groups.csv", "group_techniques.csv"):
        content = (ROOT / "data/processed" / filename).read_bytes()
        input_hashes[filename] = hashlib.sha256(content).hexdigest()
        assert input_hashes[filename] == provenance["csv_sha256_first_run"][filename], "rerun pinned ingestion first"
    record["input_csv_sha256"] = input_hashes
    with (ROOT / "data/processed/groups.csv").open(newline="", encoding="utf-8") as source:
        groups = list(csv.DictReader(source))
    with (ROOT / "data/processed/group_techniques.csv").open(newline="", encoding="utf-8") as source:
        links = list(csv.DictReader(source))
    a, b = "T1003", "T1005"
    for release, expected in (("15.1", (149, 9, 38, 3)), ("18.0", (172, 13, 43, 4))):
        profiles = {row["group_id"]: set() for row in groups if row["release"] == release}
        for row in links:
            if row["release"] == release:
                profiles[row["group_id"]].add(row["technique_id"])
        baskets = list(profiles.values())
        observed = (len(baskets), sum(a in row for row in baskets), sum(b in row for row in baskets),
                    sum({a, b} <= row for row in baskets))
        assert observed == expected, (release, observed, expected)
        record["real_data"][release] = {"counts_N_A_B_AB": observed,
            "empty_full_profiles": sum(not basket for basket in baskets),
            "rules": compare(baskets, [({a}, {b}), ({b}, {a})])}
    record["status"] = "passed: 8 fixed rules agree with actual mlxtend within absolute tolerance"
    output = ROOT / "data/association_validation.json"
    temporary = output.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    temporary.replace(output)
    print(record["status"])
    print(f"Wrote {output}")


if __name__ == "__main__":
    main()
