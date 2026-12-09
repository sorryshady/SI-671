"""Three separate prespecified sensitivity checks and traceable changed-rule dossiers."""

import argparse
from collections import Counter
import csv
from fractions import Fraction
import hashlib
import io
import json
import math
from pathlib import Path
import re
import sys
import tempfile

import numpy as np

from bootstrap_rules import align_common, calculate, count_features, resampling_weights
from decompose_pairs import ROOT, RELEASES, load_tables
from reproduce_tables import SOURCES, active

DESIGN_SHA256 = "d46ad6ff1779abc6b0a71d8fa31ba26eb963098bdf7b6c6198a9109a5ec72049"  # frozen design document, fixed before this analysis ran
THRESHOLDS = (Fraction(1, 20), Fraction(1, 10), Fraction(1, 5))


def external_id(obj):
    ids = [ref["external_id"] for ref in obj.get("external_references", []) if ref.get("source_name") == "mitre-attack" and "external_id" in ref]
    if len(ids) != 1:
        raise ValueError(f"expected one mitre-attack ID: {obj['id']}")
    return ids[0]


def parent_map(objects):
    nodes = {obj["id"]: obj for obj in objects if obj["type"] == "attack-pattern" and active(obj)}
    parents = {uuid: [] for uuid, obj in nodes.items() if obj.get("x_mitre_is_subtechnique", False)}
    for obj in objects:
        if obj["type"] != "relationship" or obj.get("relationship_type") != "subtechnique-of" or not active(obj):
            continue
        child, parent = obj["source_ref"], obj["target_ref"]
        if child not in nodes:
            continue
        if child not in parents or parent not in nodes or nodes[parent].get("x_mitre_is_subtechnique", False):
            raise ValueError("active subtechnique relationship has invalid child/parent")
        parents[child].append(parent)
    if any(len(values) != 1 for values in parents.values()):
        raise ValueError("active flagged child must have exactly one active parent relationship")
    return {external_id(obj): external_id(nodes[parents[uuid][0]]) if uuid in parents else external_id(obj)
            for uuid, obj in nodes.items()}


def collapse(profiles, mapping):
    return {group: {mapping[technique] for technique in basket} for group, basket in profiles.items()}


def mapped_pair(pair, mappings, common):
    mapped = {release: tuple(sorted(mappings[release][technique] for technique in pair)) for release in RELEASES}
    if any(a == b for a, b in mapped.values()):
        status = "self_collision"
    elif mapped["15.1"] != mapped["18.0"]:
        status = "changed_mapping"
    elif not set(mapped["15.1"]) <= common:
        status = "ineligible"
    else:
        status = "comparable"
    return status, mapped


def frequent_exclusions(baskets, common, number=10):
    ranked = {}
    for release in RELEASES:
        frequencies = Counter(technique for basket in baskets[release] for technique in basket)
        ranked[release] = [(technique, frequencies[technique]) for technique in sorted(common, key=lambda technique: (-frequencies[technique], technique))[:number]]
    return {technique for values in ranked.values() for technique, _ in values}, ranked


def threshold_eligible(old, new, size, threshold):
    cutoff = math.ceil(size * threshold)
    return old >= cutoff and new >= cutoff


def choose_cases(baskets, pairs):
    candidates = []
    features = {release: count_features(baskets[release], pairs).sum(axis=0) for release in RELEASES}
    for index, pair in enumerate(pairs):
        orientations = []
        for side in (0, 1):
            old, new = features["15.1"][index], features["18.0"][index]
            if old[side] and new[side]:
                before, after = Fraction(int(old[2]), int(old[side])), Fraction(int(new[2]), int(new[side]))
                delta = after - before
                if delta:
                    orientations.append({"pair": pair, "antecedent": pair[side], "consequent": pair[1-side],
                                         "before": before, "after": after, "delta": delta})
        if orientations:
            candidates.append(min(orientations, key=lambda row: (-abs(row["delta"]), row["antecedent"], row["consequent"])))
    key = lambda row: (-abs(row["delta"]), row["antecedent"], row["consequent"])
    positives = sorted((row for row in candidates if row["delta"] > 0), key=key)[:10]
    negatives = sorted((row for row in candidates if row["delta"] < 0), key=key)[:10]
    chosen = positives + negatives
    used = {row["pair"] for row in chosen}
    chosen.extend(sorted((row for row in candidates if row["pair"] not in used), key=key)[:20-len(chosen)])
    return chosen


def witness_groups(states):
    changed_joint = sorted(group for group, (old, new) in states.items() if old[1] != new[1])
    changed_any = sorted(group for group, (old, new) in states.items() if old != new)
    if not changed_any:
        return []
    first = changed_joint[0] if changed_joint else changed_any[0]
    old, new = states[first]
    direction = int(new[1]) - int(old[1])
    def priority(group):
        before, after = states[group]
        if before[0] != after[0] and before[1] == after[1]:
            return 0, group
        if direction and int(after[1]) - int(before[1]) == -direction:
            return 1, group
        return 2, group
    others = sorted((group for group in changed_any if group != first), key=priority)
    return [first] + others[:1]


def evidence_index(objects):
    nodes = {obj["id"]: obj for obj in objects if obj["type"] in ("intrusion-set", "attack-pattern") and active(obj)}
    groups = {external_id(obj): obj["name"] for obj in nodes.values() if obj["type"] == "intrusion-set"}
    techniques = {external_id(obj): obj["name"] for obj in nodes.values() if obj["type"] == "attack-pattern"}
    edges = {}
    for obj in objects:
        if obj["type"] != "relationship" or obj.get("relationship_type") != "uses" or not active(obj):
            continue
        source, target = nodes.get(obj["source_ref"]), nodes.get(obj["target_ref"])
        if not source or not target or source["type"] != "intrusion-set" or target["type"] != "attack-pattern":
            continue
        record = {"relationship_id": obj["id"],
                  "references": [{key: ref[key] for key in ("source_name", "external_id", "url") if key in ref}
                                 for ref in obj.get("external_references", [])],
                  "citation_labels": sorted(set(re.findall(r"\(Citation: ([^)]+)\)", obj.get("description", ""))))}
        edges.setdefault((external_id(source), external_id(target)), []).append(record)
    for records in edges.values():
        records.sort(key=lambda record: record["relationship_id"])
    return groups, techniques, edges


def dossiers(baskets, group_ids, cases, evidence):
    result = []
    for number, case in enumerate(cases, 1):
        a, b = case["antecedent"], case["consequent"]
        states = {group: ((a in baskets["15.1"][index], {a, b} <= baskets["15.1"][index]),
                          (a in baskets["18.0"][index], {a, b} <= baskets["18.0"][index])) for index, group in enumerate(group_ids)}
        counts = {}
        for release, side in (("15.1", 0), ("18.0", 1)):
            counts[release] = {"nA": sum(pair[side][0] for pair in states.values()), "nAB": sum(pair[side][1] for pair in states.values())}
        changes = {"antecedent_gains": sum(not old[0] and new[0] for old, new in states.values()),
                   "antecedent_losses": sum(old[0] and not new[0] for old, new in states.values()),
                   "joint_gains": sum(not old[1] and new[1] for old, new in states.values()),
                   "joint_losses": sum(old[1] and not new[1] for old, new in states.values())}
        witnesses = []
        for group in witness_groups(states):
            witness = {"group_id": group, "releases": {}}
            for release in RELEASES:
                names, _, edges = evidence[release]
                witness["releases"][release] = {"group_name": names[group],
                    "antecedent": {"present": (group, a) in edges, "active_uses_records": edges.get((group, a), [])},
                    "consequent": {"present": (group, b) in edges, "active_uses_records": edges.get((group, b), [])}}
                for technique, side in ((a, "antecedent"), (b, "consequent")):
                    index = group_ids.index(group)
                    if witness["releases"][release][side]["present"] != (technique in baskets[release][index]):
                        raise ValueError("STIX witness edge does not match baseline table")
            witnesses.append(witness)
        result.append({"case_id": f"R{number:02}", "antecedent": a, "consequent": b,
            "names": {release: {"antecedent": evidence[release][1][a], "consequent": evidence[release][1][b]} for release in RELEASES},
            "confidence_exact": {"15.1": str(case["before"]), "18.0": str(case["after"]), "delta": str(case["delta"])},
            "confidence_decimal": {"15.1": float(case["before"]), "18.0": float(case["after"]), "delta": float(case["delta"])},
            "counts": counts, "group_state_changes": changes, "witnesses": witnesses})
    return result


def csv_bytes(rows):
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue().encode()


def reproduce(raw_directory):
    provenance = json.loads((ROOT / "data/validation.json").read_text())
    profiles, techniques, source_hashes = load_tables(ROOT / "data/processed", provenance["csv_sha256_first_run"])
    baseline_summary = json.loads((ROOT / "results/rule_bootstrap_summary.json").read_text())
    baseline_bytes = (ROOT / "results/rule_bootstrap.csv").read_bytes()
    if (hashlib.sha256(baseline_bytes).hexdigest() != baseline_summary["rule_bootstrap_csv_sha256"]
            or baseline_summary["source_csv_sha256"] != source_hashes):
        raise ValueError("baseline bootstrap provenance mismatch")
    baseline = list(csv.DictReader(io.StringIO(baseline_bytes.decode())))
    pairs = [(row["technique_a"], row["technique_b"]) for row in baseline]
    selected_bytes = (ROOT / "results/pair_decomposition.csv").read_bytes()
    selected = list(csv.DictReader(io.StringIO(selected_bytes.decode())))
    if (hashlib.sha256(selected_bytes).hexdigest() != baseline_summary["selected_pair_csv_sha256"]
            or pairs != [(row["technique_a"], row["technique_b"]) for row in selected]):
        raise ValueError("baseline original pair selection mismatch")
    group_ids, common, baskets = align_common(profiles, techniques)
    weights = resampling_weights(len(group_ids))
    weights_hash = hashlib.sha256(weights.astype('<u2').tobytes(order='C')).hexdigest()
    if weights_hash != baseline_summary["weights_sha256_little_endian_uint16_C_order"] or group_ids != baseline_summary["common_group_ids"]:
        raise ValueError("baseline paired weights/group order mismatch")
    verified = calculate(baskets, pairs, weights)
    if baseline != [{key: str(value) for key, value in row.items()} for row in verified]:
        raise ValueError("baseline counts/points/intervals/labels do not reproduce")
    raw_bytes = {release: (raw_directory / f"enterprise-attack-{release}.json").read_bytes() for release in RELEASES}
    if any(hashlib.sha256(content).hexdigest() != SOURCES[release] for release, content in raw_bytes.items()):
        raise ValueError("raw STIX SHA-256 mismatch")
    objects = {release: json.loads(content)["objects"] for release, content in raw_bytes.items()}
    mappings = {release: parent_map(objects[release]) for release in RELEASES}
    if any(set(mappings[release]) != set(techniques[release]) for release in RELEASES):
        raise ValueError("active parent mapping universe does not match node table")
    collapsed = {release: collapse(profiles[release], mappings[release]) for release in RELEASES}
    parent_universes = {release: dict.fromkeys(mappings[release].values()) for release in RELEASES}
    parent_groups, parent_common, parent_baskets = align_common(collapsed, parent_universes)
    if parent_groups != group_ids:
        raise ValueError("parent collapse changed common group universe")
    mapped = [mapped_pair(pair, mappings, set(parent_common)) for pair in pairs]
    unique_parent_pairs = sorted({values["15.1"] for status, values in mapped if status == "comparable"})
    parent_results = {tuple((row["technique_a"], row["technique_b"])): row for row in calculate(parent_baskets, unique_parent_pairs, weights)} if unique_parent_pairs else {}
    aliases = Counter(values["15.1"] for status, values in mapped if status == "comparable")
    excluded, ranked = frequent_exclusions(baskets, common)
    rows = []
    for original, (status, values) in zip(verified, mapped):
        a, b = original["technique_a"], original["technique_b"]
        parent = parent_results.get(values["15.1"]) if status == "comparable" else None
        row = dict(original)
        row.update({"parent_status": status, "mapped_pair_15_1": "|".join(values["15.1"]), "mapped_pair_18_0": "|".join(values["18.0"]),
                    "parent_alias_count": aliases[values["15.1"]] if parent else "", "parent_category": parent["category"] if parent else ""})
        for key in ("n_ab_15_1", "n_ab_18_0", "delta_support", "delta_support_low", "delta_support_high", "delta_lift", "delta_lift_low", "delta_lift_high", "lift_valid_draws"):
            row["parent_" + key] = parent[key] if parent else ""
        row["survives_top_ten_union_exclusion"] = not {a, b} & excluded
        for threshold in THRESHOLDS:
            row[f"eligible_support_{float(threshold):.2f}"] = threshold_eligible(original["n_ab_15_1"], original["n_ab_18_0"], len(group_ids), threshold)
        row["retained_under_each_separate_check"] = (original["category"] == "within_both_bands" and parent is not None and parent["category"] == "within_both_bands"
                and row["survives_top_ten_union_exclusion"] and all(row[f"eligible_support_{float(threshold):.2f}"] for threshold in THRESHOLDS))
        rows.append(row)
    evidence = {release: evidence_index(objects[release]) for release in RELEASES}
    cases = dossiers(baskets, group_ids, choose_cases(baskets, pairs), evidence)
    if len(cases) != 20:
        raise ValueError("expected 20 distinct changed-rule cases")
    dossier = {"selection": "purposeful confidence-change extremes, 10 positive and 10 negative when available; one exact-rational-max orientation per original pair",
        "absence": "no qualifying active uses relation; not evidence of non-use", "reference_access": "local STIX labels/URLs only; linked public sources not retrieved",
        "raw_source_sha256": SOURCES, "cases": cases}
    output = {"robustness_crosswalk.csv": csv_bytes(rows), "changed_rule_dossiers.json": (json.dumps(dossier, indent=2, sort_keys=True) + "\n").encode()}
    def category_counts(subset):
        return dict(sorted(Counter(row["category"] for row in subset).items()))
    summary = {"command": f"python3 scripts/robustness.py {raw_directory}", "numpy_version": np.__version__, "source_csv_sha256": source_hashes,
        "raw_source_sha256": SOURCES, "baseline_bootstrap_csv_sha256": hashlib.sha256(baseline_bytes).hexdigest(),
        "design_sha256": DESIGN_SHA256,
        "paired_weights_sha256": weights_hash, "baseline_reproduced_all_fields": True, "selected_original_pairs": len(rows), "common_groups": len(group_ids),
        "baseline_categories": category_counts(rows), "parent_status_counts": dict(sorted(Counter(row["parent_status"] for row in rows).items())),
        "parent_mapping_sha256": {release: hashlib.sha256(json.dumps(mapping, sort_keys=True).encode()).hexdigest() for release, mapping in mappings.items()},
        "parent_common_techniques": len(parent_common), "unique_comparable_parent_pairs": len(parent_results),
        "unique_parent_categories": category_counts(parent_results.values()), "original_alias_parent_categories": dict(sorted(Counter(row["parent_category"] for row in rows if row["parent_category"]).items())),
        "parent_pair_aliases": {"|".join(pair): count for pair, count in sorted(aliases.items()) if count > 1},
        "top_ten_by_release": ranked, "excluded_union": sorted(excluded), "frequency_survivors": sum(row["survives_top_ten_union_exclusion"] for row in rows),
        "frequency_survivor_categories": category_counts(row for row in rows if row["survives_top_ten_union_exclusion"]),
        "support_thresholds": {str(threshold): {"cutoff_count": math.ceil(len(group_ids)*threshold), "eligible_pairs": sum(row[f"eligible_support_{float(threshold):.2f}"] for row in rows),
            "categories": category_counts(row for row in rows if row[f"eligible_support_{float(threshold):.2f}"])} for threshold in THRESHOLDS},
        "retained_under_each_separate_check": sum(row["retained_under_each_separate_check"] for row in rows),
        "manual_cases": {"count": len(cases), "positive": sum(Fraction(case["confidence_exact"]["delta"]) > 0 for case in cases), "negative": sum(Fraction(case["confidence_exact"]["delta"]) < 0 for case in cases), "witness_count": sum(len(case["witnesses"]) for case in cases), "review_note": "dossiers only; independent qualitative review is separate report/changed_rule_review.md, not human signoff"},
        "artifact_sha256": {filename: hashlib.sha256(content).hexdigest() for filename, content in output.items()},
        "limits": "Fixed selected originals; unique mapped pairs are not repeated observations. Exclusion/threshold survivor metrics unchanged by construction. Retention under separate checks is not joint factorial or whole-catalog/null/community robustness. Extreme cases not representative; source URLs not fetched; absent documentation not non-use."}
    output["robustness_summary.json"] = (json.dumps(summary, indent=2, sort_keys=True) + "\n").encode()
    with tempfile.TemporaryDirectory(dir=ROOT / "results") as temporary:
        for filename, content in output.items():
            (Path(temporary) / filename).write_bytes(content)
        for filename in output:
            (Path(temporary) / filename).replace(ROOT / "results" / filename)
    print(json.dumps({key: summary[key] for key in ("parent_status_counts", "unique_comparable_parent_pairs", "frequency_survivors", "retained_under_each_separate_check", "manual_cases")}, sort_keys=True))
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw_directory", type=Path)
    args = parser.parse_args()
    try:
        reproduce(args.raw_directory)
    except (OSError, ValueError, KeyError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
