# Stable Patterns or Changing Documentation?

Course project on how technique-to-technique associations across documented group profiles change between Enterprise ATT&CK v15.1 (2024) and v18.0 (2025), accounting for catalog growth. Direct group→technique links are the input data.

Start with [memory bank/README.md](memory%20bank/README.md) and [memory bank/Current progress.md](memory%20bank/Current%20progress.md). Repository rules are in [AGENTS.md](AGENTS.md).

**Final deliverables** · [Read the report](report/SI671-final-report-acm.pdf) · [Open the timed narration](video/script.md) · [Present the six slides](video/slides.html) ([PDF](video/SI671-video-visuals.pdf)) 

Estimated preparation is **91%**. Analysis, clean reproduction, report review and presentation materials are complete. The remaining milestone is to rehearse, record and check the five-minute video. [Progress tracker](memory%20bank/Progress%20tracker.md)

## Reproduce from a clean environment

Use Python 3.12.3 and internet access. This single command creates a temporary isolated environment, installs pinned packages from `requirements-reproduce.txt`, downloads both pinned ATT&CK releases into a temporary raw directory, runs the tests and analysis pipeline, executes the pair-inspection notebook in that environment, and compares 19 artifacts against the reviewed baseline:

```sh
python3 scripts/clean_reproduce.py
```

Expect roughly 95 MB of source downloads plus package installation. The run writes its compact receipt to `data/delivery_validation.json` and saves the executed default notebook. The December 7, 2026 run passed all 32 tests and all 19 artifact comparisons; exact hashes, runtime, commands, and notebook evidence are in the receipt.

The clean runner uses the original design files from the reviewed Git commit for the four design hashes. The working copies have editorial updates. Running individual analysis steps against those copies records their current document hashes.

For the pair demonstration, open [`notebooks/pair_inspection.ipynb`](notebooks/pair_inspection.ipynb) in Jupyter or an editor after setting up `.venv-repro` below; select its Python kernel, edit the technique IDs in its first input cell, and run all cells. The clean command executes the notebook's default pair in a private kernel and checks its semantic output. Its example is T1204.001/T1566.002: full counts 39/39, common-group counts 39/37, and decomposition +2 catalog/−2 common links. The fixed-cohort null q95 values are 21/23; these are exploratory empirical references, not confidence intervals or significance tests.

## Run individual steps with existing data

To retain a local virtual environment and downloaded data, use the actual downloader CLI and pinned reproduction requirements:

```sh
python3 -m venv .venv-repro
.venv-repro/bin/python -m pip install -r requirements-reproduce.txt
.venv-repro/bin/python scripts/download_sources.py data/raw
.venv-repro/bin/python scripts/reproduce_tables.py data/raw
.venv-repro/bin/python -m unittest discover -s tests -v
.venv-repro/bin/python scripts/validate_association_metrics.py
.venv-repro/bin/python scripts/decompose_pairs.py
.venv-repro/bin/python scripts/pair_null.py
.venv-repro/bin/python scripts/bootstrap_rules.py
.venv-repro/bin/python scripts/communities.py
.venv-repro/bin/python scripts/robustness.py data/raw
```

Raw JSON remains outside Git in ignored `data/raw/`; the downloader verifies SHA-256, reuses a cache only after hashing, and writes the current upstream license plus release notices there. A previous external raw directory may also be passed to `reproduce_tables.py` and `robustness.py`; old machine-specific paths in historical notes are not portable setup instructions. `requirements-reproduce.txt` includes the analysis and validation requirements plus the notebook execution stack.

Ingestion itself uses the Python standard library and validates both pinned hashes before publishing CSVs. The full project test suite and analyses require the listed external packages. `--output-dir PATH` overrides ingestion's default ignored `data/processed/` directory.

Three CSVs combine both releases, use UTF-8 and LF newlines, and sort by all columns:

| File | Columns |
|---|---|
| `data/processed/groups.csv` | `release,group_id,name` |
| `data/processed/techniques.csv` | `release,technique_id,name` |
| `data/processed/group_techniques.csv` | `release,group_id,technique_id` |

Groups are active `intrusion-set` objects; techniques are active `attack-pattern` objects including subtechniques. Active means neither `revoked` nor `x_mitre_deprecated`, for nodes and relationships. Resolve STIX references to exact `mitre-attack` external IDs, retain only direct group→technique `uses` relationships, and deduplicate pairs. Inactive endpoints, reverse links, and software/campaign paths are excluded. Full active node universes include isolated nodes; relationships outside those universes do not contribute rows.

| Release | STIX objects | Groups | Techniques | Direct links (unique) | Isolated groups | Isolated techniques |
|---|---:|---:|---:|---:|---:|---:|
| 15.1 | 21,542 | 149 | 637 | 3,387 | 6 | 216 |
| 18.0 | 24,774 | 172 | 691 | 4,362 | 4 | 203 |

[Validation/provenance record](data/validation.json) is a dated record of source URLs/hashes, measured counts, and identical CSV hashes across two runs on 2026-12-01; the CLI generates CSVs only and does not regenerate this record. These are ingestion checks, not association findings. Raw JSON remains outside Git; generated CSVs are ignored. Output files are replaced individually after validation; an operating-system failure during replacement can interrupt publication.

Sources: MITRE [v15.1 JSON](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-15.1.json), [v18.0 JSON](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-18.0.json), and [source license](https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt), recorded in [provenance](data/validation.json). The downloader includes the upstream license text and origin/hash metadata in [`scripts/MITRE-LICENSE.txt`](scripts/MITRE-LICENSE.txt) and [`scripts/license_source.json`](scripts/license_source.json). Release-specific copyright/trademark notices are preserved separately; preserve applicable notices and license when redistributing source data.

The standard-library API is `support(transactions, items)`, `confidence(transactions, antecedent, consequent)`, and `lift(transactions, antecedent, consequent)` in `scripts/association_metrics.py`. Transactions and baskets must be reusable collections; pass itemsets as collections, not bare strings. Empty baskets count in N, duplicate items count once per basket, and identical baskets remain separate transactions. Itemsets must be nonempty; rule sides must also be disjoint. Undefined denominators raise `ValueError`; zero joint count with positive marginals returns zero.

Actual library validation uses a separate ignored virtual environment. Local setup inherited compatible installed dependencies via `--system-site-packages` and installed only mlxtend; versions are recorded in [association validation](data/association_validation.json):

```sh
python3 -m venv --system-site-packages .venv
.venv/bin/python -m pip install --no-deps -r requirements-validation.txt
.venv/bin/python scripts/validate_association_metrics.py
```

If inherited dependencies are absent, omit `--no-deps` to install mlxtend’s requirements into the environment. Core metric functions and unit tests need no third-party packages. Validation projects Boolean transactions to A/B/C for the hand fixture and T1003/T1005 for each real release; it preserves all group rows, including empty profiles, and runs actual `mlxtend.frequent_patterns.apriori` plus `association_rules`. Eight fixed-rule comparisons passed with absolute tolerance `1e-12` and relative tolerance zero. The runner regenerates `data/association_validation.json` after all comparisons pass and verifies input CSV hashes against the ingestion record. This validates calculations on selected rules; no full catalog mining or change explanation is implied.

Run the stdlib pair-selection/count-decomposition step after ingestion:

```sh
python3 scripts/decompose_pairs.py
```

This verifies all three input table hashes against `data/validation.json`, validates schemas/IDs/endpoints, and retains isolated groups. It ranks observed unordered pairs by distinct-group count, descending, with ascending ID-tuple tie breaks; selects the union of each release’s first 100; and writes tracked [pair rows](results/pair_decomposition.csv) and [summary/provenance](results/pair_summary.json). The rows include full ranks, selection flags, eligibility, full/matched counts, and the two signed contributions. Rank blanks mean unobserved pairs; names prefer v18.0. With F=all-group counts and M=common-group counts restricted to common technique IDs, delta F = delta(F−M) + delta M. Release-exclusive techniques use M=0 bookkeeping and ineligible matched comparisons; no support ratios are decomposed.

Observed: 89 of 100 pairs overlap, giving a 111-pair union; all 40,234 observed-pair count identities pass. The selected set has 105 count gains, four unchanged totals, and two losses; 17 pairs have opposing catalog/common-link contributions. Two output runs were byte-identical and all nine tests pass. These descriptive documentation counts do not establish significance or real-world behavior. See the [editable report](report/report.md) for exact methods, tied cutoffs, named examples, and limitations; no further analysis is planned. Input validation finishes before publication; files are replaced individually, so an OS failure during publication can leave mixed versions.

Run the prespecified pair null with `python3 scripts/pair_null.py` after pair decomposition. [Frozen design](memory%20bank/Pair%20null%20design.md) specifies four seeds per release, attempt-based edge swaps, burn 20E/gap E, 128 draws per chain, diagnostic thresholds, and one bounded escalation. Tracked outputs are [222 pair/release rows](results/pair_null.csv), [configuration/diagnostics](results/pair_null_summary.json), and [audit traces](results/pair_null_traces.json). Both releases passed the initial schedule; each has 45 of 111 observed counts strictly above its empirical null 95% quantile. These are exploratory comparisons of observed-selected pairs, not significance tests, confidence intervals, or evidence of behavioral change. All 13 tests pass, and the three null artifacts are byte-identical across two runs. Degree/node/simple-graph invariants pass at every retained state. Diagnostics are heuristic and do not prove uniform sampling or convergence.

Run common-group paired sensitivity analysis with `python3 scripts/bootstrap_rules.py`. This step and its report figure require the already-installed NumPy 1.26.4 and Matplotlib 3.8.4, pinned in `requirements-analysis.txt`; ingestion, core metrics, decomposition, and null remain stdlib. Bootstrap tests now also need NumPy. No dependency installation was needed for this milestone.

The [frozen bootstrap design](memory%20bank/Rule%20bootstrap%20design.md) fixes 4,000 paired group resamples, one shared multiplicity matrix across releases/pairs, linear pointwise percentile intervals, the 99%-valid lift threshold, and analyst-chosen absolute bands ±0.05 support/±0.25 lift. [111 results](results/rule_bootstrap.csv), [provenance](results/rule_bootstrap_summary.json), and [illustrative figure](report/figures/rule_bootstrap.png) are tracked. Observed categories: 84 `within_both_bands`, 27 `inconclusive`, none `beyond_a_band` or `unestimable`. All 17 tests pass; both real runs are byte-identical. This describes sensitivity to reweighting the observed common groups, not a calibrated joint equivalence test or population/behavior claim. Observed selection and multiplicity are uncorrected; zero-containing intervals alone are not a stability criterion.

Run the community milestone with `python3 scripts/communities.py` (installed NetworkX 3.4.2 and scikit-learn 1.7.2 are now pinned in `requirements-analysis.txt`). [Frozen design](memory%20bank/Community%20design.md), [membership](results/community_membership.csv), [community contributions](results/community_contributions.csv), [128 refitted null scores](results/community_null.csv), and [summary/provenance](results/community_summary.json) are tracked. Projection includes every active technique; positive co-occurrence edges have Jaccard weights. Matched overlap restricts groups AND techniques before recomputing weights. Louvain fits only nonisolated nodes; isolates are appended singleton bookkeeping communities.

Observed full binary/weighted overlap is 0.68571/0.54563; matched overlap is 0.79516/0.67690. ARI is 0.56923 on 415 jointly nonisolated common IDs, excluding 221. Fitted nonisolated communities number 8/9, with 216/203 singleton isolates. Global modularity exceeds each release’s empirical null Q95; one nonisolated community each exceeds the null maximum-contribution q95. Reference diagnostics pass; comparisons are exploratory, size/algorithm-sensitive and not significance, matching community labels, or behavioral/release-change evidence. All 21 tests pass. Final code/numeric/documentation review passed; all four artifacts repeat across distinct hash seeds.

Run the bounded sensitivity/review preparation with:

```sh
.venv-repro/bin/python scripts/robustness.py data/raw
```

[Frozen scope/method](memory%20bank/Robustness%20design.md), [111-original crosswalk](results/robustness_crosswalk.csv), [summary](results/robustness_summary.json), and [20 dossiers](results/changed_rule_dossiers.json) are tracked. Active STIX hierarchy joins, not ID prefixes, collapse profiles before intersecting transformed universes. Of 107 comparable original aliases, 76 map to within-band results; those represent 51 within-band results among only 79 unique parent pairs. Four originals become self-pairs. The top-ten union contains 11 techniques and leaves only two originals, both baseline-inconclusive. Support cutoffs 0.05/0.10 retain 111 originals; 0.20 retains 56 (49 within bands, seven inconclusive). Zero originals meet the strict retention definition under every separate check, reflecting this fixed cohort’s eligibility filters—not proof that all rules are unstable. These are separate checks, not a joint factorial or whole-catalog/null/community robustness claim.

All 25 tests pass; crosswalk/summary/dossiers repeat byte-for-byte. The [source review](report/changed_rule_review.md) covers all 20 purposefully selected confidence-change cases. Dossiers record numerator/denominator churn, 40 deterministic group witnesses, active relationship UUIDs and local public-reference labels; linked sources were not fetched. Missing active links mean undocumented, not non-use. The final checks of source records, calculations and documentation passed.
