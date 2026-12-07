"""Compute editable-pair evidence, keeping unavailable, undefined and zero distinct."""

import csv
import hashlib
import json
from pathlib import Path
import re

from association_metrics import lift, support
from decompose_pairs import load_tables


def inspect_pair(root, technique_a, technique_b):
    if technique_a == technique_b:
        raise ValueError("Choose two different technique IDs; a technique cannot form a distinct pair with itself.")
    if any(not isinstance(value, str) or not re.fullmatch(r"T\d{4}(?:\.\d{3})?", value) for value in (technique_a, technique_b)):
        raise ValueError("Use two ATT&CK technique IDs such as T1204.001 and T1566.002.")
    root = Path(root)
    manifest = json.loads((root / "data/validation.json").read_text())
    profiles, techniques, hashes = load_tables(root / "data/processed", manifest["csv_sha256_first_run"])
    null_summary = json.loads((root / "results/pair_null_summary.json").read_text())
    if (hashlib.sha256((root / "results/pair_null.csv").read_bytes()).hexdigest() != null_summary["pair_null_csv_sha256"]
            or hashes != null_summary["source_csv_sha256"]):
        raise ValueError("null reference hash/source mismatch; rerun the reviewed pipeline")
    return pair_evidence(profiles, techniques, technique_a, technique_b, root / "results/pair_null.csv")


def pair_evidence(profiles, techniques, a, b, null_path=None):
    pair = tuple(sorted((a, b)))
    unknown = set(pair) - (techniques["15.1"].keys() | techniques["18.0"].keys())
    if unknown:
        raise ValueError(f"Unknown catalog ID(s): {', '.join(sorted(unknown))}. Choose IDs from techniques.csv.")
    common_groups = profiles["15.1"].keys() & profiles["18.0"].keys()
    eligible = set(pair) <= (techniques["15.1"].keys() & techniques["18.0"].keys())
    releases = {}
    for release in ("15.1", "18.0"):
        available = set(pair) <= techniques[release].keys()
        full = list(profiles[release].values())
        matched = [profiles[release][group] for group in sorted(common_groups)]
        full_count = sum(set(pair) <= basket for basket in full)
        matched_count = sum(set(pair) <= basket for basket in matched) if eligible else 0
        def metrics(baskets, can_compare):
            if not can_compare:
                return {"support": None, "lift": None, "status": "unavailable_catalog"}
            try:
                value = lift(baskets, {a}, {b})
                status = "available"
            except ValueError:
                value, status = None, "undefined_zero_marginal_lift"
            return {"support": support(baskets, set(pair)), "lift": value, "status": status}
        releases[release] = {"names": {technique: techniques[release].get(technique) for technique in pair},
            "catalog_available": available, "full_group_denominator": len(full), "full_pair_count": full_count,
            "full_metrics": metrics(full, available), "matched_group_denominator": len(matched),
            "matched_pair_count": matched_count, "matched_metrics": metrics(matched, eligible)}
    old, new = releases["15.1"], releases["18.0"]
    links = new["matched_pair_count"] - old["matched_pair_count"]
    catalog = (new["full_pair_count"] - new["matched_pair_count"]) - (old["full_pair_count"] - old["matched_pair_count"])
    delta = new["full_pair_count"] - old["full_pair_count"]
    null = {release: {"status": "unavailable_outside_fixed_cohort", "q95": None, "strict_observed_gt_q95": None} for release in releases}
    if null_path is not None:
        with Path(null_path).open(newline="", encoding="utf-8") as source:
            for row in csv.DictReader(source):
                if (row["technique_a"], row["technique_b"]) == pair:
                    release = row["release"]
                    passed = row["sampling_diagnostics_passed"] == "True"
                    if int(row["observed_count"]) != releases[release]["full_pair_count"]:
                        raise ValueError("null observed count does not match current pair data")
                    null[release] = {"status": "fixed_cohort_empirical_reference" if passed else "unassessed_diagnostic_warning", "q95": int(row["null_q95"]),
                        "null_mean": float(row["null_mean"]), "diagnostics_passed": passed,
                        "strict_observed_gt_q95": releases[release]["full_pair_count"] > int(row["null_q95"]) if passed else None}
    explanation = (f"{pair[0]} / {pair[1]}: full documented counts {old['full_pair_count']} → {new['full_pair_count']}; "
                   f"common-group counts {old['matched_pair_count']} → {new['matched_pair_count']}. "
                   f"Net count change {delta:+d} = catalog contribution {catalog:+d} + common-link contribution {links:+d}. "
                   "Metrics use their labeled denominators; count bookkeeping zeros do not replace unavailable metrics. "
                   "Null quantiles exist only for the fixed selected cohort and are not confidence intervals or significance tests. "
                   "Documentation change does not establish behavioral change.")
    if not eligible:
        explanation += " Matched comparison is unavailable because both IDs are not active in both catalogs; matched zeros are bookkeeping only."
    return {"pair": list(pair), "matched_eligible": eligible, "releases": releases,
            "count_decomposition": {"delta": delta, "catalog": catalog, "common_links": links}, "null": null, "explanation": explanation}
