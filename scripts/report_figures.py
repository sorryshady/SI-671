"""Draw the report's added figures and the link-level counts they use.

Usage: python3 scripts/report_figures.py RAW_DIRECTORY
Reads the committed results/, data/processed/ and the two verified STIX files.
Writes report/figures/*.pdf and report/figures/report_extras.json. No resampling is rerun.
"""

from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import sys

import matplotlib
matplotlib.use("Agg")
from matplotlib import pyplot as plt

from reproduce_tables import active

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "report/figures"
OLD, NEW = "15.1", "18.0"
BLUE, ORANGE, GRAY, BAND = "#1f5a8a", "#c8560f", "#8a8a8a", "#e3efe8"


def read(path):
    with open(ROOT / path, newline="") as handle:
        return list(csv.DictReader(handle))


def direct_uses(raw, release):
    """UUID -> (group ID, technique ID) for active direct links, as in reproduce_tables."""
    objects = json.loads((raw / f"enterprise-attack-{release}.json").read_text())["objects"]
    ids = {o["id"]: next(r["external_id"] for r in o["external_references"] if r["source_name"] == "mitre-attack")
           for o in objects if o["type"] in ("intrusion-set", "attack-pattern") and active(o)}
    return {o["id"]: (ids[o["source_ref"]], ids[o["target_ref"]]) for o in objects
            if o["type"] == "relationship" and active(o) and o["relationship_type"] == "uses"
            and o["source_ref"].startswith("intrusion-set") and o["target_ref"].startswith("attack-pattern")
            and o["source_ref"] in ids and o["target_ref"] in ids}


def retarget_kind(old, new):
    if old.split(".")[0] != new.split(".")[0]:
        return "different_parent"
    if "." not in old:
        return "parent_to_subtechnique"
    return "subtechnique_to_parent" if "." not in new else "sibling_subtechnique"


def link_changes(old, new, pairs):
    """Split the change in direct links into kept, retargeted, deleted and added records."""
    profiles = {OLD: defaultdict(set), NEW: defaultdict(set)}
    for release, links in ((OLD, old), (NEW, new)):
        for group, technique in links.values():
            profiles[release][group].add(technique)
    names = {release: {r["group_id"]: r["name"] for r in read("data/processed/groups.csv") if r["release"] == release} for release in (OLD, NEW)}
    shared = set(names[OLD]) & set(names[NEW])
    retargeted = {u: (old[u], new[u]) for u in old.keys() & new.keys() if old[u] != new[u]}
    old_by_link, new_by_link = ({link: u for u, link in links.items()} for links in (old, new))
    removed = [(g, t) for g in shared for t in profiles[OLD][g] - profiles[NEW][g]]
    added = [(g, t) for g in shared for t in profiles[NEW][g] - profiles[OLD][g]]
    # A retargeted record must explain exactly one removed and one added link.
    removed_retarget = sum(old_by_link[link] in retargeted for link in removed)
    added_retarget = sum(new_by_link[link] in retargeted for link in added)
    assert removed_retarget == added_retarget == len(retargeted)
    new_group_links = sum(len(profiles[NEW][g]) for g in names[NEW] if g not in shared)
    assert len(old) - len(removed) + len(added) + new_group_links == len(new)
    cohort = {t for pair in pairs for t in pair}
    losses, gains, net = Counter(), Counter(), {}
    without_top = {}
    for a, b in pairs:
        before = {g for g in shared if {a, b} <= profiles[OLD][g]}
        after = {g for g in shared if {a, b} <= profiles[NEW][g]}
        losses.update(before - after)
        gains.update(after - before)
        net[a, b] = len(after) - len(before)
        without_top[a, b] = len(after - {"G1003"}) - len(before - {"G1003"})
    label = lambda counter: {names[NEW][g]: n for g, n in counter.most_common()}
    return {
        "links_old": len(old), "links_new": len(new), "shared_groups": len(shared),
        "shared_groups_unchanged": sum(profiles[OLD][g] == profiles[NEW][g] for g in shared),
        "links_kept": len(old) - len(removed), "removed": len(removed), "added_shared_groups": len(added),
        "removed_by_retarget": removed_retarget, "removed_other": len(removed) - removed_retarget,
        "added_new_records": len(added) - added_retarget, "new_groups": len(names[NEW]) - len(shared), "new_group_links": new_group_links,
        "removed_by_group": label(Counter(g for g, _ in removed)), "added_by_group": dict(list(label(Counter(g for g, _ in added)).items())[:10]),
        "removed_touching_cohort_techniques": sum(t in cohort for _, t in removed), "cohort_techniques": len(cohort),
        "retargets_group_changed": sum(a[0] != b[0] for a, b in retargeted.values()),
        "retarget_groups": len({a[0] for a, _ in retargeted.values()}),
        "retarget_kinds": dict(Counter(retarget_kind(a[1], b[1]) for a, b in retargeted.values())),
        "retarget_targets": {f"{a}>{b}": n for (a, b), n in Counter((a[1], b[1]) for a, b in retargeted.values()).most_common()},
        "retargets_t1082_t1680_groups": sorted(names[NEW][a[0]] for a, b in retargeted.values() if (a[1], b[1]) == ("T1082", "T1680")),
        "pair_joint_losses_by_group": label(losses), "pair_joint_losses": sum(losses.values()), "pair_joint_gains": sum(gains.values()),
        "pair_joint_gains_by_group": dict(list(label(gains).items())[:10]),
        "pairs_net_negative": sum(v < 0 for v in net.values()), "pairs_net_negative_without_ember_bear": sum(v < 0 for v in without_top.values()),
        "link_joiners_leavers_39": {
            "joined": sorted(names[NEW][g] for g in names[NEW] if {"T1204.001", "T1566.002"} <= profiles[NEW][g] and not {"T1204.001", "T1566.002"} <= profiles[OLD][g]),
            "left": sorted(names[OLD][g] for g in names[OLD] if {"T1204.001", "T1566.002"} <= profiles[OLD][g] and not {"T1204.001", "T1566.002"} <= profiles[NEW][g])},
    }


def save(fig, name):
    fig.savefig(OUT / f"{name}.pdf", metadata={"CreationDate": None}, bbox_inches="tight")
    plt.close(fig)


def clean(ax):
    ax.spines[["top", "right"]].set_visible(False)


def fig_decomposition(rows):
    points = Counter((int(r["catalog_contribution"]), int(r["common_link_contribution"])) for r in rows)
    fig, ax = plt.subplots(figsize=(4.4, 3.2))
    ax.axhspan(-2.6, 0, color="#f7e6db", zorder=0)
    ax.axhline(0, color="0.4", lw=.8)
    for (x, y), n in points.items():
        ax.scatter(x, y, s=60 + 32 * n, color=ORANGE if x * y < 0 else BLUE, alpha=.85, edgecolor="white", zorder=2)
        ax.text(x, y, n, ha="center", va="center", color="white", fontsize=7, zorder=3)
    ax.plot([0, 2.5], [0, -2.5], color="0.4", lw=.8, ls="--", zorder=1)
    ax.text(2.55, -2.5, "total unchanged", fontsize=7, color="0.3", va="center")
    ax.set(xlim=(-.6, 8.7), ylim=(-2.8, 5.7), xlabel="Catalog contribution (groups entering or leaving the catalog)", ylabel="Common-link contribution\n(148 shared groups)")
    clean(ax)
    save(fig, "decomposition")


def fig_intervals(rows):
    fig, axes = plt.subplots(1, 2, figsize=(6.8, 5.0))
    for ax, metric, margin, label in zip(axes, ("support", "lift"), (.05, .25), ("Change in support", "Change in lift")):
        ax.axvspan(-margin, margin, color=BAND, zorder=0)
        ax.axvline(0, color="0.5", lw=.6)
        ordered = sorted(rows, key=lambda r: float(r[f"delta_{metric}"]))
        for y, r in enumerate(ordered):
            color = BLUE if r["category"] == "within_both_bands" else ORANGE
            ax.plot([float(r[f"delta_{metric}_low"]), float(r[f"delta_{metric}_high"])], [y, y], color=color, lw=1)
            ax.plot(float(r[f"delta_{metric}"]), y, "o", color=color, ms=1.9)
        ax.set(xlabel=f"{label}, v18.0 − v15.1", yticks=[], ylim=(-1.5, 111.5))
        clean(ax)
        ax.spines["left"].set_visible(False)
    axes[0].set_ylabel("111 selected pairs, sorted by change")
    axes[0].plot([], [], color=BLUE, label="Within both bands (84)")
    axes[0].plot([], [], color=ORANGE, label="Inconclusive (27)")
    fig.legend(*axes[0].get_legend_handles_labels(), loc="upper center", ncol=2, frameon=False, fontsize=8)
    fig.tight_layout(rect=(0, 0, 1, .95))
    save(fig, "intervals")


def within(rows, support, lift):
    return sum(all(-m <= float(r[f"delta_{k}_low"]) and float(r[f"delta_{k}_high"]) <= m for k, m in (("support", support), ("lift", lift))) for r in rows)


def fig_margins(rows):
    grids = ([round(.005 * i, 3) for i in range(2, 21)], [round(.025 * i, 3) for i in range(2, 25)])
    fig, axes = plt.subplots(1, 2, figsize=(4.4, 2.0), sharey=True)
    for ax, grid, chosen, name in zip(axes, grids, (.05, .25), ("support", "lift")):
        counts = [within(rows, m, .25) if name == "support" else within(rows, .05, m) for m in grid]
        ax.plot(grid, counts, color=BLUE, lw=1.6)
        ax.plot(chosen, within(rows, .05, .25), "o", color=ORANGE, ms=6)
        ax.annotate("chosen: 84", (chosen, 84), xytext=(8, -14), textcoords="offset points", fontsize=8, color=ORANGE)
        ax.axhline(111, color="0.6", lw=.7, ls=":")
        ax.set(xlabel=f"±{name} margin", ylim=(0, 118))
        ax.set_xticks([.02, .04, .06, .08, .1] if name == "support" else [.1, .2, .3, .4, .5, .6])
        clean(ax)
    axes[0].set_ylabel("Pairs within both bands")
    save(fig, "margins")


def fig_null(rows):
    fig, axes = plt.subplots(1, 2, figsize=(6.8, 3.2), sharex=True, sharey=True)
    for ax, release in zip(axes, (OLD, NEW)):
        for r in (r for r in rows if r["release"] == release):
            above = r["observed_gt_null_q95"] == "True"
            ax.plot(float(r["null_mean"]), int(r["observed_count"]), "o", ms=4, alpha=.75, color=ORANGE if above else GRAY, mec="white", mew=.4)
            if (r["technique_a"], r["technique_b"]) == ("T1204.001", "T1566.002"):
                ax.annotate("Malicious Link /\nSpearphishing Link", (float(r["null_mean"]), 39), xytext=(0, 18), textcoords="offset points", fontsize=7, ha="center", va="bottom", arrowprops={"arrowstyle": "-", "lw": .5})
        ax.plot([14, 64], [14, 64], color="0.4", lw=.8, ls="--")
        ax.set(title=f"v{release}", xlabel="Mean count in randomized graphs", xlim=(8, 66))
        clean(ax)
    axes[0].set_ylabel("Observed count")
    axes[0].plot([], [], "o", color=ORANGE, label="Above randomized 95th percentile (45 per release)")
    axes[0].plot([], [], "o", color=GRAY, label="Not above")
    fig.legend(*axes[0].get_legend_handles_labels(), loc="upper center", ncol=2, frameon=False, fontsize=8)
    fig.tight_layout(rect=(0, 0, 1, .93))
    save(fig, "pair_null")


def fig_communities(null, contributions, observed):
    fig, axes = plt.subplots(1, 2, figsize=(6.8, 2.7))
    for release, color in ((OLD, GRAY), (NEW, BLUE)):
        values = [float(r["modularity_Q"]) for r in null if r["release"] == release]
        axes[0].hist(values, bins=12, color=color, alpha=.7, label=f"v{release} randomized")
        axes[0].axvline(observed[release], color=color, lw=2, ls="--")
        axes[0].text(observed[release] + .001, 13.5, f"v{release}\nobserved", fontsize=7, color=color, va="top")
    axes[0].set(xlabel="Modularity Q", ylabel="Randomized graphs (of 64)", ylim=(0, 18), xlim=(.19, .335))
    axes[0].legend(frameon=False, fontsize=7, loc="upper left")
    for release, color, shift in ((OLD, GRAY, -.13), (NEW, BLUE, .13)):
        rows = [r for r in contributions if r["release"] == release and r["isolate"] == "False"]
        for i, r in enumerate(rows):
            axes[1].bar(i + 1 + shift, float(r["q_contribution"]), width=.24, color=color)
        axes[1].axhline(float(rows[0]["null_max_q95"]), color=color, lw=1, ls=":")
    axes[1].set(xlabel="Community, largest first", ylabel="Contribution q", xticks=range(1, 10))
    for ax in axes:
        clean(ax)
    fig.tight_layout()
    save(fig, "communities")


def main():
    raw = Path(sys.argv[1])
    plt.rcParams.update({"font.size": 8.5, "pdf.fonttype": 42})
    decomposition, bootstrap = read("results/pair_decomposition.csv"), read("results/rule_bootstrap.csv")
    pairs = [(r["technique_a"], r["technique_b"]) for r in decomposition]
    extras = link_changes(direct_uses(raw, OLD), direct_uses(raw, NEW), pairs)
    # Cross-checks against the reviewed pipeline outputs.
    assert (extras["links_old"], extras["links_new"], extras["shared_groups"]) == (3387, 4362, 148)
    assert extras["pair_joint_gains"] - extras["pair_joint_losses"] == sum(int(r["common_link_contribution"]) for r in decomposition)
    assert within(bootstrap, .05, .25) == 84
    community = json.loads((ROOT / "results/community_summary.json").read_text())
    null = read("results/community_null.csv")
    contributions = read("results/community_contributions.csv")
    observed = {release: sum(float(r["q_contribution"]) for r in contributions if r["release"] == release) for release in (OLD, NEW)}
    assert community and abs(observed[OLD] - .30878) < 1e-4 and abs(observed[NEW] - .27420) < 1e-4
    OUT.mkdir(parents=True, exist_ok=True)
    fig_decomposition(decomposition)
    fig_intervals(bootstrap)
    fig_margins(bootstrap)
    fig_null(read("results/pair_null.csv"))
    fig_communities(null, contributions, observed)
    (OUT / "report_extras.json").write_text(json.dumps(extras, indent=2) + "\n")
    print(json.dumps(extras, indent=2))


if __name__ == "__main__":
    main()
