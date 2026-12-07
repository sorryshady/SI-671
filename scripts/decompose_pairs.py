"""Select each release's top 100 co-occurring pairs and decompose count changes."""

from collections import Counter
import csv
import hashlib
import io
from itertools import combinations
import json
from pathlib import Path
import re
import sys
import tempfile

from reproduce_tables import HEADERS

ROOT = Path(__file__).resolve().parents[1]
RELEASES = ("15.1", "18.0")


def load_tables(directory, expected_hashes):
    tables, hashes = {}, {}
    for name, header in HEADERS.items():
        filename = f"{name}.csv"
        content = (directory / filename).read_bytes()
        hashes[filename] = hashlib.sha256(content).hexdigest()
        if hashes[filename] != expected_hashes[filename]:
            raise ValueError(f"{filename}: SHA-256 mismatch; rerun pinned ingestion")
        reader = csv.DictReader(io.StringIO(content.decode("utf-8"), newline=""))
        if reader.fieldnames != list(header):
            raise ValueError(f"{filename}: unexpected schema")
        rows = list(reader)
        if any(set(row) != set(header) or any(not isinstance(value, str) or not value for value in row.values())
               or row["release"] not in RELEASES for row in rows):
            raise ValueError(f"{filename}: malformed row or release")
        if len({tuple(row.values()) for row in rows}) != len(rows):
            raise ValueError(f"{filename}: duplicate row")
        tables[name] = rows
    nodes = {}
    for name, id_column, pattern in (("groups", "group_id", r"G\d{4}"),
                                     ("techniques", "technique_id", r"T\d{4}(?:\.\d{3})?")):
        nodes[name] = {release: {} for release in RELEASES}
        for row in tables[name]:
            universe = nodes[name][row["release"]]
            external_id = row[id_column]
            if not re.fullmatch(pattern, external_id) or external_id in universe:
                raise ValueError(f"{name}: invalid or duplicate ID {external_id}")
            universe[external_id] = row["name"]
        if any(not universe for universe in nodes[name].values()):
            raise ValueError(f"{name}: missing release universe")
    profiles = {release: {group: set() for group in nodes["groups"][release]} for release in RELEASES}
    for row in tables["group_techniques"]:
        release, group, technique = row["release"], row["group_id"], row["technique_id"]
        if group not in profiles[release] or technique not in nodes["techniques"][release]:
            raise ValueError("group_techniques: endpoint outside active node universe")
        profiles[release][group].add(technique)
    return profiles, nodes["techniques"], hashes


def pair_counts(baskets):
    counts = Counter()
    for basket in baskets:
        counts.update(combinations(sorted(basket), 2))
    return counts


def analyze(profiles, techniques, limit=100):
    full = {release: pair_counts(profiles[release].values()) for release in RELEASES}
    common_groups = profiles["15.1"].keys() & profiles["18.0"].keys()
    common_techniques = techniques["15.1"].keys() & techniques["18.0"].keys()
    matched = {release: pair_counts(profiles[release][group] & common_techniques for group in common_groups)
               for release in RELEASES}
    ranks, selections, cutoffs = {}, {}, {}
    for release in RELEASES:
        ordered = sorted(full[release], key=lambda pair: (-full[release][pair], pair))
        ranks[release] = {pair: rank for rank, pair in enumerate(ordered, 1)}
        selections[release] = set(ordered[:limit])
        threshold = full[release][ordered[min(limit, len(ordered)) - 1]] if ordered else None
        cutoffs[release] = {
            "count": threshold,
            "above_cutoff": sum(count > threshold for count in full[release].values()) if threshold is not None else 0,
            "tied_at_cutoff": sum(count == threshold for count in full[release].values()),
            "ties_selected": sum(full[release][pair] == threshold for pair in selections[release]),
        }
    observed = full["15.1"].keys() | full["18.0"].keys()
    selected = selections["15.1"] | selections["18.0"]
    rows = []
    for pair in sorted(observed):
        old, new = (full[release][pair] for release in RELEASES)
        eligible = set(pair) <= common_techniques
        old_matched, new_matched = (matched[release][pair] if eligible else 0 for release in RELEASES)
        catalog = (new - new_matched) - (old - old_matched)
        links = new_matched - old_matched
        delta = new - old
        if not (0 <= old_matched <= old and 0 <= new_matched <= new and delta == catalog + links):
            raise ValueError(f"decomposition failed for {pair}")
        if pair not in selected:
            continue
        category = ("neither" if catalog == links == 0 else "catalog_only" if not links else
                    "common_link_only" if not catalog else "both_opposing" if catalog * links < 0 else "both_same_sign")
        rows.append({
            "technique_a": pair[0], "technique_b": pair[1],
            "name_a": techniques["18.0"].get(pair[0], techniques["15.1"].get(pair[0])),
            "name_b": techniques["18.0"].get(pair[1], techniques["15.1"].get(pair[1])),
            "rank_15_1": ranks["15.1"].get(pair, ""), "rank_18_0": ranks["18.0"].get(pair, ""),
            "selected_15_1": pair in selections["15.1"], "selected_18_0": pair in selections["18.0"],
            "matched_eligible": eligible,
            "full_count_15_1": old, "full_count_18_0": new,
            "matched_count_15_1": old_matched, "matched_count_18_0": new_matched,
            "catalog_contribution": catalog, "common_link_contribution": links,
            "delta_count": delta, "component_category": category,
        })
    summary = {
        "command": "python3 scripts/decompose_pairs.py", "top_k_per_release": limit,
        "ranking": "descending distinct-group pair count, then ascending canonical technique ID tuple",
        "rank_columns": "full observed-pair rank, including beyond cutoff; blank if unobserved",
        "names": "v18.0 preferred; v15.1 fallback",
        "formulas": {"delta": "F18-F15", "catalog": "(F18-M18)-(F15-M15)", "common_links": "M18-M15"},
        "matched_policy": "M counts common active groups only when both technique IDs are common; otherwise M=0 bookkeeping, matched_eligible=false. No support ratios are decomposed.",
        "universes": {release: {"groups": len(profiles[release]), "techniques": len(techniques[release]),
                        "isolated_groups": sum(not basket for basket in profiles[release].values()),
                        "observed_pairs": len(full[release])} for release in RELEASES},
        "common_groups": len(common_groups), "common_techniques": len(common_techniques),
        "selected_per_release": {release: len(selections[release]) for release in RELEASES},
        "selection_intersection": len(selections["15.1"] & selections["18.0"]), "selection_union": len(selected),
        "cutoffs": cutoffs, "all_observed_union_pairs_checked": len(observed), "all_count_identities_passed": True,
        "selected_matched_eligible": sum(row["matched_eligible"] for row in rows),
        "component_categories": dict(sorted(Counter(row["component_category"] for row in rows).items())),
        "net_changes": {"gains": sum(row["delta_count"] > 0 for row in rows),
                        "unchanged": sum(row["delta_count"] == 0 for row in rows),
                        "losses": sum(row["delta_count"] < 0 for row in rows)},
        "zero_net_nonzero_components": sum(row["delta_count"] == 0 and row["catalog_contribution"] != 0 for row in rows),
        "interpretation": "Descriptive documentation counts; no significance test or real-world behavior claim. Zero net change does not establish group-level stability.",
    }
    return rows, summary


def reproduce(directory, expected_hashes, output_dir):
    profiles, techniques, hashes = load_tables(directory, expected_hashes)
    rows, summary = analyze(profiles, techniques)
    if not rows:
        raise ValueError("no observed pairs available for selection")
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    content = buffer.getvalue()
    summary["source_csv_sha256"] = hashes
    summary["pair_decomposition_csv_sha256"] = hashlib.sha256(content.encode("utf-8")).hexdigest()
    output_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output_dir) as temporary:
        staged = Path(temporary)
        (staged / "pair_decomposition.csv").write_text(content, encoding="utf-8", newline="")
        (staged / "pair_summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        for filename in ("pair_decomposition.csv", "pair_summary.json"):
            (staged / filename).replace(output_dir / filename)
    return summary


def main():
    try:
        provenance = json.loads((ROOT / "data/validation.json").read_text())
        summary = reproduce(ROOT / "data/processed", provenance["csv_sha256_first_run"], ROOT / "results")
    except (OSError, ValueError, KeyError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"Selected {summary['selection_union']} pairs; overlap {summary['selection_intersection']}; all {summary['all_observed_union_pairs_checked']} observed-pair count identities passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
