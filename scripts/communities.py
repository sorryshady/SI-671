"""Prespecified Jaccard projections, local communities, overlap and refitted graph null."""

from collections import Counter
import csv
import hashlib
import io
import json
import math
from pathlib import Path
import platform
import random
from statistics import fmean
import sys
import tempfile

import networkx as nx
import sklearn
from sklearn.metrics import adjusted_rand_score

from decompose_pairs import ROOT, RELEASES, load_tables, pair_counts
from pair_null import SEEDS, check_state, propose, signal_diagnostics

DESIGN_SHA256 = "0494435a999cbb7efb29acce603e2af4036dbba68a42b91f849cfa3c4f674e89"  # frozen design document, fixed before this analysis ran
ALGORITHM_SEED = 67120261202


def project(profiles, technique_ids):
    graph = nx.Graph()
    graph.add_nodes_from(sorted(technique_ids))
    degree = Counter(technique for basket in profiles.values() for technique in basket)
    counts = pair_counts(profiles.values())
    graph.add_weighted_edges_from((a, b, count / (degree[a] + degree[b] - count))
                                 for (a, b), count in sorted(counts.items()))
    return graph


def fit(graph):
    active = [node for node in graph if graph.degree(node) > 0]
    communities = nx.community.louvain_communities(graph.subgraph(active).copy(), weight="weight", resolution=1.0,
                    threshold=1e-7, seed=ALGORITHM_SEED) if active else []
    communities.extend({node} for node in graph if graph.degree(node) == 0)
    communities = sorted((tuple(sorted(nodes)) for nodes in communities), key=lambda nodes: (-len(nodes), nodes))
    edge_rows = sorted((min(a, b), max(a, b), data["weight"]) for a, b, data in graph.edges(data=True))
    total_weight = math.fsum(weight for _, _, weight in edge_rows)
    if not total_weight:
        return communities, [None] * len(communities), None
    owner = {node: index for index, nodes in enumerate(communities) for node in nodes}
    degree_weights = {node: [] for node in graph}
    internal_weights = [[] for _ in communities]
    for a, b, weight in edge_rows:
        degree_weights[a].append(weight)
        degree_weights[b].append(weight)
        if owner[a] == owner[b]:
            internal_weights[owner[a]].append(weight)
    weighted_degree = {node: math.fsum(weights) for node, weights in degree_weights.items()}
    contributions = [math.fsum(internal_weights[index]) / total_weight -
                     (math.fsum(weighted_degree[node] for node in nodes) / (2 * total_weight)) ** 2
                     for index, nodes in enumerate(communities)]
    modularity = math.fsum(contributions)
    library_q = nx.community.modularity(graph, communities, weight="weight", resolution=1.0)
    if not math.isclose(modularity, library_q, rel_tol=0, abs_tol=1e-12):
        raise ValueError("community contributions do not sum to global modularity")
    return communities, contributions, modularity


def overlap(old, new):
    def weights(graph):
        return {tuple(sorted((a, b))): data["weight"] for a, b, data in graph.edges(data=True)}
    a, b = weights(old), weights(new)
    union, intersection = a.keys() | b.keys(), a.keys() & b.keys()
    denominator = math.fsum(max(a.get(pair, 0), b.get(pair, 0)) for pair in sorted(union))
    return {"edges_15_1": len(a), "edges_18_0": len(b), "intersection": len(intersection), "union": len(union),
            "binary_jaccard": len(intersection) / len(union) if union else None,
            "weighted_min_over_max": math.fsum(min(a.get(pair, 0), b.get(pair, 0)) for pair in sorted(union)) / denominator if denominator else None}


def partition_comparison(graphs, partitions):
    common = graphs["15.1"].nodes.keys() & graphs["18.0"].nodes.keys()
    eligible = sorted(node for node in common if all(graphs[release].degree(node) > 0 for release in RELEASES))
    labels = {release: {node: label for label, nodes in enumerate(partitions[release]) for node in nodes} for release in RELEASES}
    score = adjusted_rand_score([labels["15.1"][node] for node in eligible], [labels["18.0"][node] for node in eligible]) if len(eligible) >= 2 else None
    return {"eligible_common_techniques": len(eligible), "excluded_common_techniques": len(common) - len(eligible),
            "adjusted_rand_index": score, "eligible_ids": eligible}


def reference_diagnostics(chains):
    result = signal_diagnostics(chains)
    warning = result["status"] != "defined" or result["split_rhat"] > 1.20
    return {key: value for key, value in result.items() if key != "lag1_by_chain"} | {"warning": warning}


def threshold_status(value, threshold, warning=False, isolate=False):
    if value is None or threshold is None:
        return "no_edges"
    if isolate:
        return "untested_isolate"
    if warning:
        return "inconclusive"
    return "above_reference" if value > threshold else "not_above_reference"


def q95(values):
    return sorted(values)[math.ceil(.95 * len(values)) - 1]


def replay(profiles, technique_ids, pairs, frozen_chains, release):
    rows = []
    for seed, frozen in zip(SEEDS[release], frozen_chains):
        if frozen["seed"] != seed:
            raise ValueError("frozen null chain seed/order mismatch")
        groups = {group: set(items) for group, items in profiles.items()}
        techniques = {technique: set() for technique in technique_ids}
        edges = sorted((group, technique) for group, items in groups.items() for technique in items)
        edge_set, original = set(edges), set(edges)
        for group, technique in edges:
            techniques[technique].add(group)
        gd, td = {g: len(items) for g, items in groups.items()}, {t: len(items) for t, items in techniques.items()}
        edge_count, accepted = len(edges), 0
        rng = random.Random(seed)
        for state in range(129):
            for _ in range((20 if state == 0 else 1) * edge_count):
                accepted += propose(edges, edge_set, groups, techniques, rng.randrange(edge_count), rng.randrange(edge_count))
            if state == 0 or state % 8:
                continue
            check_state(edges, edge_set, groups, techniques, gd, td)
            counts = [len(techniques[a] & techniques[b]) for a, b in pairs]
            retention = len(edge_set & original) / edge_count
            if counts != frozen["counts"][state - 1] or retention != frozen["edge_retention"][state - 1]:
                raise ValueError(f"frozen pair-count/retention replay mismatch: {release}/{seed}/{state}")
            graph = project(groups, technique_ids)
            communities, contributions, modularity = fit(graph)
            maximum = max(q for nodes, q in zip(communities, contributions) if graph.degree(nodes[0]) > 0)
            rows.append({"release": release, "seed": seed, "retained_index": state, "modularity_Q": modularity,
                         "max_community_q": maximum})
        if accepted != frozen["accepted"] or 148 * edge_count != frozen["attempts"]:
            raise ValueError("frozen sampler attempts/acceptance replay mismatch")
    return rows


def csv_bytes(rows):
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue().encode()


def reproduce():
    provenance = json.loads((ROOT / "data/validation.json").read_text())
    profiles, techniques, hashes = load_tables(ROOT / "data/processed", provenance["csv_sha256_first_run"])
    pair_summary = json.loads((ROOT / "results/pair_null_summary.json").read_text())
    trace_bytes = (ROOT / "results/pair_null_traces.json").read_bytes()
    traces = json.loads(trace_bytes)
    selection_bytes = (ROOT / "results/pair_decomposition.csv").read_bytes()
    selection = list(csv.DictReader(io.StringIO(selection_bytes.decode())))
    pairs = [(row["technique_a"], row["technique_b"]) for row in selection]
    if (pair_summary["source_csv_sha256"] != hashes or hashlib.sha256(trace_bytes).hexdigest() != pair_summary["pair_null_traces_sha256"]
            or hashlib.sha256(selection_bytes).hexdigest() != pair_summary["selected_pair_csv_sha256"]
            or traces["pair_order"] != [list(pair) for pair in pairs] or pair_summary["seeds"] != SEEDS):
        raise ValueError("frozen pair-null provenance mismatch")
    if any(result["selected_burn_E"] != 20 or result["selected_gap_E"] != 1 for result in pair_summary["releases"].values()):
        raise ValueError("community prespec expects the original reviewed null schedule")
    graphs = {release: project(profiles[release], techniques[release]) for release in RELEASES}
    fitted = {release: fit(graphs[release]) for release in RELEASES}
    common_groups = profiles["15.1"].keys() & profiles["18.0"].keys()
    common_techniques = techniques["15.1"].keys() & techniques["18.0"].keys()
    matched = {release: project({group: profiles[release][group] & common_techniques for group in sorted(common_groups)}, common_techniques)
               for release in RELEASES}
    membership, community_rows, null_rows, release_results = [], [], [], {}
    for release in RELEASES:
        schedules = traces["releases"][release]
        if len(schedules) != 1 or schedules[0]["burn_E"] != 20 or schedules[0]["gap_E"] != 1 or len(schedules[0]["chains"]) != 4:
            raise ValueError("unexpected frozen null trace schedule")
        sampled = replay(profiles[release], techniques[release], pairs, schedules[0]["chains"], release)
        null_rows.extend(sampled)
        reference = {}
        for statistic in ("modularity_Q", "max_community_q"):
            chains = [[row[statistic] for row in sampled if row["seed"] == seed] for seed in SEEDS[release]]
            reference[statistic] = {"mean": fmean(value for chain in chains for value in chain),
                "q95": q95([value for chain in chains for value in chain]), "diagnostics": reference_diagnostics(chains)}
        communities, contributions, modularity = fitted[release]
        for index, (nodes, q) in enumerate(zip(communities, contributions), 1):
            local_id = f"C{index:03}"
            isolate = graphs[release].degree(nodes[0]) == 0
            community_rows.append({"release": release, "community_id": local_id, "size": len(nodes), "isolate": isolate,
                "q_contribution": q if q is not None else "", "null_max_q95": reference["max_community_q"]["q95"],
                "reference_status": threshold_status(q, reference["max_community_q"]["q95"], reference["max_community_q"]["diagnostics"]["warning"], isolate)})
            for node in nodes:
                membership.append({"release": release, "technique_id": node, "name": techniques[release][node],
                    "community_id": local_id, "community_size": len(nodes), "projected_degree": graphs[release].degree(node), "isolate": isolate})
        release_results[release] = {"techniques": len(graphs[release]), "projected_edges": graphs[release].number_of_edges(),
            "isolated_techniques": len(list(nx.isolates(graphs[release]))), "communities_including_isolates": len(communities),
            "nonisolated_communities": sum(graphs[release].degree(nodes[0]) > 0 for nodes in communities),
            "total_edge_weight": graphs[release].size(weight="weight"), "observed_modularity_Q": modularity,
            "sum_q_contributions": math.fsum(q for q in contributions if q is not None), "null_reference": reference,
            "global_Q_reference_status": threshold_status(modularity, reference["modularity_Q"]["q95"], reference["modularity_Q"]["diagnostics"]["warning"]),
            "community_status_counts": dict(sorted(Counter(row["reference_status"] for row in community_rows if row["release"] == release).items()))}
        print(f"{release}: {release_results[release]['nonisolated_communities']} nonisolated communities; replay/refit 64 null graphs complete", flush=True)
    membership.sort(key=lambda row: (row["release"], row["technique_id"]))
    outputs = {"community_membership.csv": csv_bytes(membership), "community_contributions.csv": csv_bytes(community_rows),
               "community_null.csv": csv_bytes(null_rows)}
    summary = {"command": "python3 scripts/communities.py", "python_version": platform.python_version(), "networkx_version": nx.__version__,
        "scikit_learn_version": sklearn.__version__, "source_csv_sha256": hashes,
        "pair_null_traces_sha256": hashlib.sha256(trace_bytes).hexdigest(),
        "pair_null_summary_sha256": hashlib.sha256((ROOT / "results/pair_null_summary.json").read_bytes()).hexdigest(),
        "design_sha256": DESIGN_SHA256,
        "projection": "all active technique nodes; c>0 edges; Jaccard c/(di+dj-c)",
        "louvain": {"seed": ALGORITHM_SEED, "resolution": 1.0, "threshold": 1e-7, "weight": "weight", "isolate_policy": "fit positive-degree subgraph, append singleton isolates", "community_ids": "LOCAL; descending size then ascending sorted-member tuple"},
        "overlap_full": overlap(graphs["15.1"], graphs["18.0"]), "overlap_matched": overlap(matched["15.1"], matched["18.0"]),
        "matched_groups": len(common_groups), "matched_techniques": len(common_techniques),
        "observed_partition_comparison": partition_comparison(graphs, {release: fitted[release][0] for release in RELEASES}),
        "null_replay": {"seeds": SEEDS, "burn_E": 20, "gap_E": 1, "retained_indices_1_based": list(range(8, 129, 8)),
                        "graphs_per_release": 64, "all_selected_state_degree_simple_graph_pair_trace_retention_checks": "passed"},
        "releases": release_results, "artifact_sha256": {filename: hashlib.sha256(content).hexdigest() for filename, content in outputs.items()},
        "limits": "Exploratory empirical references, no p-values or calibrated multiplicity correction. Refitted null partitions, not matched labels. Q and max-q diagnostics separately suppress flags when warned; diagnostics do not prove uniformity/convergence. q/max-q are size-sensitive. No causal/behavioral/release-change claim."}
    outputs["community_summary.json"] = (json.dumps(summary, indent=2, sort_keys=True) + "\n").encode()
    with tempfile.TemporaryDirectory(dir=ROOT / "results") as temporary:
        for filename, content in outputs.items():
            (Path(temporary) / filename).write_bytes(content)
        for filename in outputs:
            (Path(temporary) / filename).replace(ROOT / "results" / filename)
    return summary


def main():
    try:
        reproduce()
    except (OSError, ValueError, KeyError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
