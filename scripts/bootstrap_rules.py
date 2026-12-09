"""Prespecified paired-group bootstrap for the 111 reviewed technique pairs."""

from collections import Counter
import csv
import hashlib
import io
import json
import math
from pathlib import Path
import platform
import sys
import tempfile

import numpy as np

from association_metrics import lift, support
from decompose_pairs import ROOT, analyze, load_tables

DESIGN_SHA256 = "f949e5f3daed67860e691bcb14932a015107b7820428b21d6d273896eb7ce98f"  # frozen design document, fixed before this analysis ran
SEED = 67120261202
DRAWS = 4000
MIN_VALID = 3960
MARGINS = {"support": 0.05, "lift": 0.25}


def align_common(profiles, techniques):
    groups = sorted(profiles["15.1"].keys() & profiles["18.0"].keys())
    common_techniques = techniques["15.1"].keys() & techniques["18.0"].keys()
    return groups, sorted(common_techniques), {
        release: [profiles[release][group] & common_techniques for group in groups]
        for release in ("15.1", "18.0")}


def count_features(baskets, pairs):
    return np.array([[(int(a in basket), int(b in basket), int(a in basket and b in basket))
                      for a, b in pairs] for basket in baskets], dtype=np.int64)


def resampling_weights(size, draws=DRAWS, seed=SEED):
    rng = np.random.Generator(np.random.PCG64(seed))
    indices = rng.integers(0, size, size=(draws, size), dtype=np.int64)
    return np.array([np.bincount(row, minlength=size) for row in indices], dtype=np.int64)


def metrics_from_counts(counts, size):
    left, right, joint = np.moveaxis(counts, -1, 0)
    denominator = left * right
    lifts = np.full(joint.shape, np.nan, dtype=float)
    np.divide(size * joint, denominator, out=lifts, where=denominator > 0)
    return joint / size, lifts


def interval(values, observed_defined=True, minimum_valid=0):
    valid = values[np.isfinite(values)]
    if not observed_defined or len(valid) < minimum_valid or not len(valid):
        return None, len(valid)
    return np.quantile(valid, [.025, .975], method="linear").tolist(), len(valid)


def classify(support_interval, lift_interval):
    if lift_interval is None:
        return "unestimable"
    intervals = ((support_interval, MARGINS["support"]), (lift_interval, MARGINS["lift"]))
    if all(low >= -margin and high <= margin for (low, high), margin in intervals):
        return "within_both_bands"
    if any(low > margin or high < -margin for (low, high), margin in intervals):
        return "beyond_a_band"
    return "inconclusive"


def calculate(baskets, pairs, weights):
    size = len(baskets["15.1"])
    if weights.shape[1] != size or not np.all(weights.sum(axis=1) == size):
        raise ValueError("invalid common-group bootstrap multiplicities")
    points, samples, counts = {}, {}, {}
    for release in ("15.1", "18.0"):
        features = count_features(baskets[release], pairs)
        counts[release] = features.sum(axis=0)
        points[release] = metrics_from_counts(counts[release], size)
        weighted = (weights @ features.reshape(size, -1)).reshape(len(weights), len(pairs), 3)
        samples[release] = metrics_from_counts(weighted, size)
        for index, (a, b) in enumerate(pairs):
            if not math.isclose(points[release][0][index], support(baskets[release], {a, b}), abs_tol=1e-12):
                raise ValueError("support point mismatch against validated core")
            try:
                core_lift = lift(baskets[release], {a}, {b})
            except ValueError:
                core_lift = np.nan
            point_lift = points[release][1][index]
            if not (np.isnan(core_lift) and np.isnan(point_lift)) and not math.isclose(core_lift, point_lift, abs_tol=1e-12):
                raise ValueError("lift point mismatch against validated core")
    deltas = [samples["18.0"][metric] - samples["15.1"][metric] for metric in (0, 1)]
    rows = []
    for index, (a, b) in enumerate(pairs):
        support_ci, _ = interval(deltas[0][:, index])
        observed_defined = np.isfinite(points["15.1"][1][index]) and np.isfinite(points["18.0"][1][index])
        lift_ci, valid = interval(deltas[1][:, index], observed_defined, MIN_VALID)
        row = {"technique_a": a, "technique_b": b, "common_groups": size}
        for release in ("15.1", "18.0"):
            suffix = release.replace(".", "_")
            for label, value in zip(("n_a", "n_b", "n_ab"), counts[release][index]):
                row[f"{label}_{suffix}"] = int(value)
        for metric, number, ci in (("support", 0, support_ci), ("lift", 1, lift_ci)):
            old, new = (points[release][number][index] for release in ("15.1", "18.0"))
            row.update({f"{metric}_15_1": float(old) if np.isfinite(old) else "",
                        f"{metric}_18_0": float(new) if np.isfinite(new) else "",
                        f"delta_{metric}": float(new - old) if np.isfinite(new - old) else "",
                        f"delta_{metric}_low": ci[0] if ci else "", f"delta_{metric}_high": ci[1] if ci else ""})
        row["lift_valid_draws"] = valid
        row["category"] = classify(support_ci, lift_ci)
        rows.append(row)
    return rows


def figure(rows):
    import matplotlib
    matplotlib.use("Agg")
    from matplotlib import pyplot as plt
    examples = []
    for category in sorted({row["category"] for row in rows} - {"unestimable"}):
        examples.append(next(row for row in rows if row["category"] == category))
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.4), sharey=True)
    for ax, metric, units in zip(axes, ("support", "lift"), ("absolute support fraction", "lift units")):
        ax.axvspan(-MARGINS[metric], MARGINS[metric], color="#dcebe3", label="Practical band")
        ax.axvline(0, color="0.5", linewidth=.7)
        for y, row in enumerate(examples):
            low, high = row[f"delta_{metric}_low"], row[f"delta_{metric}_high"]
            ax.hlines(y, low, high, color="#315674", linewidth=2)
            ax.vlines([low, high], y-.06, y+.06, color="#315674")
            ax.plot(row[f"delta_{metric}"], y, "o", color="#183548", markersize=5)
        ax.set_xlabel(f"v18.0 − v15.1 ({units})")
        ax.set_title(f"Δ{metric}: pointwise 95% percentile intervals")
        ax.grid(axis="x", alpha=.2)
    axes[0].set_yticks(range(len(examples)), [f"{row['technique_a']} / {row['technique_b']}\n{row['category']}" for row in examples])
    fig.suptitle("Illustrative: first canonical pair in each estimable category", fontsize=11)
    fig.text(.5, .01, "Paired observed-group bootstrap; practical bands are analyst-chosen. No joint/selection/multiplicity guarantee.", ha="center", fontsize=8)
    fig.tight_layout(rect=(0, .06, 1, .92))
    buffer = io.BytesIO()
    fig.savefig(buffer, format="png", dpi=150, metadata={"Software": "SI671 paired bootstrap"})
    plt.close(fig)
    return buffer.getvalue(), matplotlib.__version__, [(row["technique_a"], row["technique_b"]) for row in examples]


def reproduce():
    provenance = json.loads((ROOT / "data/validation.json").read_text())
    profiles, techniques, source_hashes = load_tables(ROOT / "data/processed", provenance["csv_sha256_first_run"])
    content = (ROOT / "results/pair_decomposition.csv").read_bytes()
    selection_summary = json.loads((ROOT / "results/pair_summary.json").read_text())
    selection_hash = hashlib.sha256(content).hexdigest()
    selected = list(csv.DictReader(io.StringIO(content.decode())))
    expected, _ = analyze(profiles, techniques)
    if selection_hash != selection_summary["pair_decomposition_csv_sha256"] or selected != [{key: str(value) for key, value in row.items()} for row in expected]:
        raise ValueError("selected pairs do not match reviewed hash/selection")
    groups, common_techniques, baskets = align_common(profiles, techniques)
    if (len(groups), len(common_techniques), len(selected)) != (148, 636, 111):
        raise ValueError("unexpected common universes or pair count")
    pairs = [(row["technique_a"], row["technique_b"]) for row in selected]
    for release in ("15.1", "18.0"):
        counts = count_features(baskets[release], pairs).sum(axis=0)
        if any(counts[index, 2] != int(row["matched_count_" + release.replace(".", "_")]) for index, row in enumerate(selected)):
            raise ValueError("matched pair counts do not reconcile")
    weights = resampling_weights(len(groups))
    rows = calculate(baskets, pairs, weights)
    csv_buffer = io.StringIO(newline="")
    writer = csv.DictWriter(csv_buffer, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    csv_bytes = csv_buffer.getvalue().encode()
    png, matplotlib_version, examples = figure(rows)
    summary = {"command": "python3 scripts/bootstrap_rules.py", "python_version": platform.python_version(),
        "numpy_version": np.__version__, "matplotlib_version": matplotlib_version,
        "source_csv_sha256": source_hashes, "selected_pair_csv_sha256": selection_hash,
        "design_sha256": DESIGN_SHA256,
        "seed": SEED, "rng": "numpy.Generator(PCG64)", "draws": DRAWS, "common_group_ids": groups,
        "common_technique_ids": common_techniques, "selected_pairs": len(pairs),
        "weights_sha256_little_endian_uint16_C_order": hashlib.sha256(weights.astype('<u2').tobytes(order='C')).hexdigest(),
        "paired_sampling": "same group multiplicities across both releases and all pairs",
        "percentile_method": "numpy.quantile([.025,.975], method=linear) on deltas", "minimum_valid_lift_draws": MIN_VALID,
        "practical_margins_absolute": MARGINS, "category_counts": dict(sorted(Counter(row["category"] for row in rows).items())),
        "lift_valid_draws_range": [min(row["lift_valid_draws"] for row in rows), max(row["lift_valid_draws"] for row in rows)],
        "matched_count_reconciliation": "all 111 pairs in both releases passed", "core_point_parity": "all support/lift points passed",
        "isolated_common_groups": {release: sum(not basket for basket in values) for release, values in baskets.items()},
        "figure_examples": examples, "rule_bootstrap_csv_sha256": hashlib.sha256(csv_bytes).hexdigest(),
        "figure_png_sha256": hashlib.sha256(png).hexdigest(),
        "limits": "111 observed-selected symmetric pairs, not 222 directional tests. Paired-group reweighting sensitivity under resampling assumption; pointwise percentile intervals, not calibrated joint/equivalence/simultaneous inference. No selection/multiplicity correction or causal/behavioral/population-generalization guarantee. Nonestimable lift has classification priority."}
    outputs = {"rule_bootstrap.csv": csv_bytes, "rule_bootstrap_summary.json": (json.dumps(summary, indent=2, sort_keys=True) + "\n").encode()}
    figure_dir = ROOT / "report/figures"
    figure_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "results") as temporary:
        for filename, data in outputs.items():
            (Path(temporary) / filename).write_bytes(data)
        (Path(temporary) / "rule_bootstrap.png").write_bytes(png)
        for filename in outputs:
            (Path(temporary) / filename).replace(ROOT / "results" / filename)
        (Path(temporary) / "rule_bootstrap.png").replace(figure_dir / "rule_bootstrap.png")
    print(json.dumps(summary["category_counts"], sort_keys=True))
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
