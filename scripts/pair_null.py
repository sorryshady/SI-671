"""Prespecified exploratory degree-preserving null for the fixed selected pairs."""

from collections import Counter
import csv
import hashlib
import io
import json
import math
from pathlib import Path
import random
from statistics import fmean, variance
import sys
import tempfile

from decompose_pairs import ROOT, RELEASES, analyze, load_tables

DESIGN_SHA256 = "f4be16a972dd8dadb26f6ec209782c0e0a84544cb0f5c94199f26e21d9b19d0e"  # frozen design document, fixed before this analysis ran
SEEDS = {"15.1": [150101, 150102, 150103, 150104], "18.0": [180001, 180002, 180003, 180004]}


def propose(edges, edge_set, groups, techniques, i, j):
    g, a = edges[i]
    h, b = edges[j]
    if g == h or a == b or (g, b) in edge_set or (h, a) in edge_set:
        return False
    edge_set.remove((g, a))
    edge_set.remove((h, b))
    edge_set.update(((g, b), (h, a)))
    edges[i], edges[j] = (g, b), (h, a)
    groups[g].remove(a)
    groups[g].add(b)
    groups[h].remove(b)
    groups[h].add(a)
    techniques[a].remove(g)
    techniques[a].add(h)
    techniques[b].remove(h)
    techniques[b].add(g)
    return True


def check_state(edges, edge_set, groups, techniques, group_degrees, technique_degrees):
    if (len(edges) != sum(group_degrees.values()) or len(edge_set) != len(edges) or set(edges) != edge_set
            or {g: len(items) for g, items in groups.items()} != group_degrees
            or {t: len(items) for t, items in techniques.items()} != technique_degrees
            or {(g, t) for g, items in groups.items() for t in items} != edge_set
            or {(g, t) for t, items in techniques.items() for g in items} != edge_set):
        raise ValueError("null graph violated node/degree/edge/simple-graph invariants")


def run_chain(profiles, technique_ids, pairs, seed, burn_multiplier, gap_multiplier, draws=128):
    groups = {g: set(items) for g, items in profiles.items()}
    techniques = {t: set() for t in technique_ids}
    edges = sorted((g, t) for g, items in groups.items() for t in items)
    if not edges:
        raise ValueError("null graph requires at least one edge")
    edge_set = set(edges)
    original = set(edges)
    for g, t in edges:
        techniques[t].add(g)
    group_degrees = {g: len(items) for g, items in groups.items()}
    technique_degrees = {t: len(items) for t, items in techniques.items()}
    rng = random.Random(seed)
    edge_count = len(edges)
    accepted = attempts = 0
    counts, retention = [], []
    for draw in range(draws + 1):
        steps = (burn_multiplier if draw == 0 else gap_multiplier) * edge_count
        for _ in range(steps):
            i, j = rng.randrange(edge_count), rng.randrange(edge_count)
            accepted += propose(edges, edge_set, groups, techniques, i, j)
        attempts += steps
        if draw == 0:
            continue
        check_state(edges, edge_set, groups, techniques, group_degrees, technique_degrees)
        counts.append([len(techniques[a] & techniques[b]) for a, b in pairs])
        retention.append(len(edge_set & original) / edge_count)
    if accepted == 0:
        raise ValueError("null chain had zero accepted proposals")
    return {"seed": seed, "attempts": attempts, "accepted": accepted, "stayed": attempts - accepted,
            "acceptance_rate": accepted / attempts, "counts": counts, "edge_retention": retention,
            "retained_invariant_checks": draws}


def lag_one(values):
    average = fmean(values)
    denominator = sum((value - average) ** 2 for value in values)
    return (sum((a - average) * (b - average) for a, b in zip(values, values[1:])) / denominator
            if denominator else None)


def signal_diagnostics(chains):
    halves = [half for chain in chains for half in (chain[:len(chain)//2], chain[len(chain)//2:])]
    n = len(halves[0])
    within = fmean(variance(half) for half in halves)
    between = n * variance(fmean(half) for half in halves)
    status = "defined" if within else "constant_undefined" if between == 0 else "between_chain_constants_concerning"
    rhat = math.sqrt(((n - 1) * within / n + between / n) / within) if within else None
    return {"split_rhat": rhat, "status": status, "W": within, "B": between,
            "chain_means": [fmean(chain) for chain in chains], "lag1_by_chain": [lag_one(chain) for chain in chains]}


def diagnostics(chains, pairs):
    signals = {"|".join(pair): signal_diagnostics([[row[index] for row in chain["counts"]] for chain in chains])
               for index, pair in enumerate(pairs)}
    signals["observed_edge_retention"] = signal_diagnostics([chain["edge_retention"] for chain in chains])
    retention_halves = [{"seed": chain["seed"], "early_mean": fmean(chain["edge_retention"][:64]),
                         "late_mean": fmean(chain["edge_retention"][64:])} for chain in chains]
    concerns = [name for name, result in signals.items()
                if result["status"] == "between_chain_constants_concerning" or
                result["split_rhat"] is not None and result["split_rhat"] > 1.10]
    for row in retention_halves:
        row["absolute_difference"] = abs(row["early_mean"] - row["late_mean"])
        if row["absolute_difference"] > 0.02:
            concerns.append(f"retention_trend_seed_{row['seed']}")
    defined = [result["split_rhat"] for result in signals.values() if result["split_rhat"] is not None]
    autocorrelations = [value for result in signals.values() for value in result["lag1_by_chain"] if value is not None]
    return {"concern": bool(concerns), "concern_signals": concerns, "signals": signals,
            "max_defined_split_rhat": max(defined) if defined else None,
            "constant_undefined_signals": [name for name, result in signals.items() if result["status"] == "constant_undefined"],
            "lag1_summary": {"min": min(autocorrelations), "max": max(autocorrelations), "mean": fmean(autocorrelations)} if autocorrelations else None,
            "retention_halves": retention_halves,
            "chains": [{key: value for key, value in chain.items() if key not in ("counts", "edge_retention")} for chain in chains]}


def sample_summary(observed, values):
    ordered = sorted(values)
    quantiles = {label: ordered[math.ceil(probability * len(ordered)) - 1]
                 for label, probability in (("null_q025", .025), ("null_q95", .95), ("null_q975", .975))}
    average = fmean(values)
    return {"observed_count": observed, "null_mean": average, **quantiles,
            "observed_minus_mean": observed - average, "observed_gt_null_q95": observed > quantiles["null_q95"]}


def reproduce():
    provenance = json.loads((ROOT / "data/validation.json").read_text())
    profiles, techniques, hashes = load_tables(ROOT / "data/processed", provenance["csv_sha256_first_run"])
    selected_content = (ROOT / "results/pair_decomposition.csv").read_bytes()
    selection_summary = json.loads((ROOT / "results/pair_summary.json").read_text())
    selection_hash = hashlib.sha256(selected_content).hexdigest()
    if selection_hash != selection_summary["pair_decomposition_csv_sha256"]:
        raise ValueError("selected-pair CSV hash mismatch")
    selected = list(csv.DictReader(io.StringIO(selected_content.decode("utf-8"))))
    expected, _ = analyze(profiles, techniques)
    if selected != [{key: str(value) for key, value in row.items()} for row in expected] or len(selected) != 111:
        raise ValueError("selected-pair table does not match reviewed top-100 union")
    pairs = [(row["technique_a"], row["technique_b"]) for row in selected]
    traces, release_summaries, rows = {}, {}, []
    for release in RELEASES:
        schedules = []
        traces[release] = []
        for burn, gap in ((20, 1), (40, 2)):
            chains = [run_chain(profiles[release], techniques[release], pairs, seed, burn, gap) for seed in SEEDS[release]]
            check = diagnostics(chains, pairs)
            schedules.append({"burn_E": burn, "gap_E": gap, "diagnostics": check})
            traces[release].append({"burn_E": burn, "gap_E": gap, "chains": chains})
            if not check["concern"]:
                break
        adequate = not check["concern"]
        release_rows = []
        for index, pair in enumerate(pairs):
            observed = int(selected[index]["full_count_" + release.replace(".", "_")])
            values = [state[index] for chain in chains for state in chain["counts"]]
            result = sample_summary(observed, values)
            if not adequate:
                result["observed_gt_null_q95"] = ""
            release_rows.append({"release": release, "technique_a": pair[0], "technique_b": pair[1],
                                 **result, "sampling_diagnostics_passed": adequate})
        rows.extend(release_rows)
        release_summaries[release] = {"schedules": schedules, "selected_burn_E": burn, "selected_gap_E": gap,
            "sampling_diagnostics_passed": adequate, "retained_states_used": 512,
            "above_q95_count": sum(row["observed_gt_null_q95"] is True for row in release_rows) if adequate else None,
            "graph": {"groups": len(profiles[release]), "techniques": len(techniques[release]),
                      "edges": sum(map(len, profiles[release].values())), "isolated_groups": sum(not items for items in profiles[release].values()),
                      "isolated_techniques": len(techniques[release]) - len(set().union(*profiles[release].values()))}}
        print(f"{release}: schedule burn={burn}E/gap={gap}E; diagnostics {'passed' if adequate else 'INADEQUATE'}", flush=True)
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    csv_content = buffer.getvalue()
    trace_content = json.dumps({"pair_order": pairs, "releases": traces}, sort_keys=True, separators=(",", ":")) + "\n"
    summary = {"command": "python3 scripts/pair_null.py", "source_csv_sha256": hashes, "selected_pair_csv_sha256": selection_hash,
        "design_sha256": DESIGN_SHA256,
        "seeds": SEEDS, "draws_per_chain": 128, "chains_per_release": 4, "selected_pairs": 111, "exploratory_comparisons": 222,
        "proposal": "two edge indices independently uniformly with replacement; invalid proposal stays; attempt-based burn/gap",
        "quantiles": "nearest rank ceil(p*n); empirical null quantiles, NOT confidence intervals or simultaneous bands",
        "limits": "Observed-selected pairs; exploratory, no p-values or multiplicity/selection correction. No significance or behavior/change claim. Diagnostics heuristic, no proof of convergence/uniformity; draws correlated. Constant/undefined signals do not demonstrate mixing.",
        "releases": release_summaries,
        "pair_null_csv_sha256": hashlib.sha256(csv_content.encode()).hexdigest(),
        "pair_null_traces_sha256": hashlib.sha256(trace_content.encode()).hexdigest()}
    outputs = {"pair_null.csv": csv_content, "pair_null_traces.json": trace_content,
               "pair_null_summary.json": json.dumps(summary, indent=2, sort_keys=True) + "\n"}
    with tempfile.TemporaryDirectory(dir=ROOT / "results") as temporary:
        for filename, content in outputs.items():
            (Path(temporary) / filename).write_text(content, encoding="utf-8", newline="")
        for filename in outputs:
            (Path(temporary) / filename).replace(ROOT / "results" / filename)
    return summary


def main():
    try:
        summary = reproduce()
    except (OSError, ValueError, KeyError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0 if all(result["sampling_diagnostics_passed"] for result in summary["releases"].values()) else 2


if __name__ == "__main__":
    sys.exit(main())
