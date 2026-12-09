# Stable Patterns or Changing Documentation?

**Technique associations across Enterprise ATT&CK v15.1 and v18.0**

**Akhil Nishad**

SI 671: Data Mining | Fall 2026

December 7, 2026

## Abstract

Malicious Link and Spearphishing Link are documented together for 39 threat groups in both Enterprise ATT&CK v15.1 and v18.0, yet the two 39s are not the same groups: two newly catalogued groups offset two shared groups that lost the pairing. This project separates such catalog-membership effects from changes among the 148 groups present in both releases. Of each release's 100 most frequent technique pairs, 89 overlap, giving 111 pairs to compare. Under paired resampling of the shared groups, 84 pairs stay within prespecified support/lift margins and 27 are inconclusive; none clearly moves beyond a margin. That stability is concentrated in a few popular techniques: excluding the top-ten techniques of either release leaves only two of the 111 pairs, both inconclusive. Source inspection shows how documentation can masquerade as change: one confidence decline is fully explained by two relationship records that kept their identifiers but were retargeted to a different technique. The results describe how catalog documentation persists and changes; they do not establish unchanged or changed attacker behavior.

## Introduction and prior work

ATT&CK associations can help organize detection coverage: if documented groups that use technique A usually also use B, a defender who sees A has reason to look for B. These associations are mined from published reports, however, rather than from a census of attacks. A release can add groups, alter technique definitions or edit links, so a change in a mined association may reflect the catalog rather than the attackers. Comparing raw counts without accounting for these changes can conflate documentation coverage with a different pattern among the same groups.

Rahman and Williams [3] apply association-rule mining and network analysis to group and malware technique records. Al-Shaer, Spring and Christou [4] use hierarchical clustering to infer technique associations from APT and software records. Those studies establish useful analytical approaches; this project examines how selected associations compare across two pinned snapshots. It does not claim that cross-version analysis is absent from the literature. Its scope is Enterprise ATT&CK v15.1 (2024) and v18.0 (2025), direct group-to-technique documentation, and the specific selected cohort described below.

The research question is: **How do documented technique associations compare across these releases once catalog membership and shared-group link changes are separated?** Three complementary views answer different parts: exact count accounting, sensitivity to reweighting shared groups, and comparison with randomized graphs preserving profile sizes and technique popularity.

## Data and methods

### Data construction and selection

The sources are the versioned MITRE STIX JSON files [1,2], identified by SHA-256 in `data/validation.json`. Active means neither `revoked` nor `x_mitre_deprecated`; this filter applies to both nodes and relationships. Groups are active `intrusion-set` objects; techniques are active `attack-pattern` objects, including subtechniques. Only active, direct group-to-technique `uses` relationships survive UUID joins. External IDs use the exact `mitre-attack` source. Pairs are deduplicated; indirect software/campaign paths are excluded. Complete node tables retain isolates.

| Release | Groups | Techniques | Direct links | Isolated groups |
| ------- | -----: | ---------: | -----------: | --------------: |
| 15.1    |    149 |        637 |        3,387 |               6 |
| 18.0    |    172 |        691 |        4,362 |               4 |

The releases share 148 active group IDs and 636 active technique IDs. Stable IDs define correspondence, not necessarily stable descriptions or semantics. Each group is a transaction containing its documented techniques; an empty transaction still contributes to the denominator.

Within each release, unordered distinct-technique pairs are ranked by descending number of groups containing both, with ascending canonical ID tuples breaking ties. The first 100 per release yield a union of 111. Selection uses raw co-occurrence, not lift, and uses both observed releases. In v15.1 the cutoff is 25 groups: 97 pairs exceed it and three of nine tied pairs are selected. In v18.0 the cutoff is 30: 84 exceed it and all 16 tied pairs are included. No alternative tie-policy analysis was performed. Evidence: `results/pair_summary.json`.

### Exact count accounting and association metrics

For a pair, let $F_r$ count all active groups containing both techniques in release $r$. If both technique IDs are shared, let $M_r$ restrict this count to shared groups. Then

$$
F_{18}-F_{15}=\underbrace{(F_{18}-M_{18})-(F_{15}-M_{15})}_{\text{catalog contribution}}+\underbrace{M_{18}-M_{15}}_{\text{common-link contribution}}.
$$

For release-exclusive technique pairs, $M_r=0$ is bookkeeping and the matched comparison is ineligible, not a zero-valued matched support. This convention assigns simultaneous group/technique turnover once to the catalog residual. The identity is accounting, not causal attribution, and it is not applied to support ratios. All 40,234 pairs observed in either release passed the identity and matched-count bounds. All 111 selected pairs involve shared technique IDs, so their catalog residuals concern group membership turnover.

For $N$ group profiles, support is $n_{AB}/N$, directional confidence is $n_{AB}/n_A$, and symmetric lift is $Nn_{AB}/(n_A n_B)$. Zero joint count with positive marginals gives zero lift; a zero marginal makes lift undefined. Full metrics use $N=149$ or $172$; matched metrics use $N=148$.

### Paired group resampling and practical bands

For the fixed 111 pairs, 4,000 paired bootstrap draws reweight the same 148 shared group IDs in both releases and every pair. PCG64 seed 67120261202 and a recorded multiplicity-matrix hash make the draws reproducible. Each draw recomputes support and lift; linear-interpolation 2.5th and 97.5th percentiles of the new-minus-old differences form pointwise intervals. Lift intervals require defined observed values and at least 3,960 jointly defined draws; all real pairs had 4,000.

Before examining output, absolute practical bands were set to $\pm0.05$ support (five percentage points) and $\pm0.25$ lift units. A pair is **within both bands** only if both entire intervals lie in their respective closed bands; **beyond a band** if either entire interval lies strictly beyond its band; otherwise it is **inconclusive**. Undefined lift takes priority as unestimable. These are analyst-chosen sensitivity labels, not a calibrated joint equivalence test. Containing zero alone does not establish stability. The results concern 111 symmetric pairs, not 222 independent directional tests.

### Degree-preserving references and communities

For each full release, a simple bipartite group-technique graph preserves every node's degree, including isolates. Four seeded chains start from sorted observed edges. Each attempt independently samples two edge indices with replacement and swaps technique endpoints only when groups and techniques differ and neither cross edge exists; invalid proposals stay. Burn-in is 20 times the edge count in attempts, with one edge-count of attempts between 128 retained states per chain: 512 states per release. Every retained state is checked for exact degrees, node universes, edge count and uniqueness. Pair counts are compared with nearest-rank empirical null quantiles, using strict observed-count greater than the 95th percentile.

For technique graphs, an edge exists when at least one group documents both techniques. Its Jaccard weight is $c_{ij}/(d_i+d_j-c_{ij})$, where $d_i$ is technique i's group count. Binary overlap is edge intersection/union; weighted overlap is summed minimum/summed maximum weight, missing weights zero. Matched overlap restricts both groups and techniques before recomputing weights.

Louvain modularity optimization [5], implemented in NetworkX 3.4.2, fits positive-degree nodes with resolution 1, threshold $10^{-7}$ and seed 67120261202. Isolates are appended as singleton bookkeeping communities. Local community labels are not matched across releases. Adjusted Rand index (ARI) compares observed partitions only on shared techniques nonisolated in both graphs.

Observed global weighted modularity $Q$ is the sum of each community's contribution $q_c=w_c/W-(k_c/(2W))^2$, with internal weight $w_c$, weighted degree sum $k_c$ and total edge weight $W$. Community references replay states 8,16,...,128 from each prior chain, independently projecting and refitting all 64 graphs per release. Global $Q$ is compared with null $Q_{95}$; each nonisolated observed $q_c$ with the null maximum-community-$q$ 95th percentile. Isolates are untested. These size-sensitive, optimized-partition comparisons are exploratory.

## Findings

### Similar totals can conceal different contributions

Of the 111 selected pairs, 105 increase in full group count, four are unchanged and two decrease. Both contributions are nonzero for 75 pairs: 58 share a sign and 17 oppose. Another 32 are catalog-only, two common-link-only and two neither. Two unchanged totals conceal opposing contributions.

Scheduled Task/PowerShell (T1053.005/T1059.001) rises from 36 to 45: +6 catalog and +3 common links, with matched count 36 to 39. Malicious Link/Spearphishing Link (T1204.001/T1566.002) stays at 39: +2 catalog offsets -2 common links, with matched count 39 to 37. Thus equal totals do not identify an unchanged shared-group pattern. Evidence: `results/pair_decomposition.csv`.

### Operational stability is narrower than an unchanged number

Eighty-four pairs are within both chosen bands and 27 are inconclusive; none is beyond a band or unestimable. LSASS Memory/PowerShell (T1003.001/T1059.001) has matched count 28 to 30. Its support change is $2/148\approx0.01351$, with interval [0,0.03378]; lift change is -0.05345, with interval [-0.16445,0.02861]. Both intervals fit inside the chosen bands. This is an operational within-band example, not a proof of behavioral stability.

The 84 depends on the analyst-chosen margins, so it should always be quoted with them. Re-classifying the stored intervals (without new resampling) gives 48, 71, 84, 90 and 96 within-band pairs for support margins of 0.03, 0.04, 0.05, 0.06 and 0.10 (lift fixed at 0.25), and 50, 73, 84, 92 and 97 for lift margins of 0.15, 0.20, 0.25, 0.35 and 0.50 (support fixed at 0.05). No pair is beyond a band under any of these margins; the margin choice only moves pairs between "within" and "inconclusive."

Data from Local System/PowerShell (T1005/T1059.001) is inconclusive: its support interval [0.00676,0.05405] crosses the +0.05 boundary despite excluding zero. Figure 1 illustrates the first canonical pair in each nonempty estimable category, following the prespecified selection rule. Evidence: `results/rule_bootstrap.csv` and `results/rule_bootstrap_summary.json`.

![Paired-bootstrap differences with separate support and lift units. Shading marks the analyst-chosen practical bands; points are observed differences and bars are pointwise 95% percentile intervals. Illustrative category-based selection is not evidence of calibrated joint or postselection coverage.](figures/rule_bootstrap.png)

### Graph references add context, not significance claims

For each release separately, 45 of 111 observed counts exceed its empirical null 95th percentile. Malicious Link/Spearphishing Link has observed count 39 in each; null means are 16.8945 and 18.5859, with 95th percentiles 21 and 23. These are empirical graph-reference quantiles, not confidence intervals or simultaneous bands.

| Graph measure                  |   v15.1 |   v18.0 |
| ------------------------------ | ------: | ------: |
| Nonisolated fitted communities |       8 |       9 |
| Singleton projected isolates   |     216 |     203 |
| Observed modularity Q          | 0.30878 | 0.27420 |
| Empirical null Q95             | 0.25427 | 0.22638 |
| Null maximum-community-q95     | 0.06529 | 0.06078 |

One fitted community per release exceeds the null maximum-q reference; the other seven/eight do not. Full binary/weighted edge overlap is 0.68571/0.54563; matched overlap is 0.79516/0.67690. ARI is 0.56923 on 415 jointly nonisolated shared techniques; 221 shared IDs are excluded. The higher matched overlaps describe a restricted comparison, not a causal estimate of catalog-growth effects. Evidence: `results/pair_null.csv`, `results/community_summary.json` and `results/community_contributions.csv`.

Finite-chain diagnostics passed their prespecified checks. Pair-trace maximum split-Rhat values were 1.02064/1.02035 (threshold 1.10), with no constant signals; maximum early/late edge-retention differences were 0.00240/0.00187 (threshold 0.02). Community $Q$ and maximum-$q$ diagnostics separately remained below 1.20. Passing heuristic checks does not establish convergence, uniformity or independent samples. No escalation was used.

### Separate sensitivity checks change the eligible question

Parent collapse follows each release's active `subtechnique-of` relationships, not ID prefixes. Full profiles are collapsed and deduplicated before intersecting transformed universes. Among the 111 originals, 107 comparable aliases represent only 79 unique parent pairs; four become self-pairs. Fifty-one of 79 unique parent results are within both bands, corresponding to 76 of 107 original aliases. Duplicated aliases are not independent observations.

Removing the union of release-specific top-ten frequency lists excludes 11 technique IDs and leaves only two original pairs; both remain baseline-inconclusive. Support thresholds 0.05/0.10/0.20 require counts 8/15/30 in both releases and retain 111/111/56 originals. At the last cutoff, 49 are within bands and seven inconclusive. Filtering leaves survivor metrics unchanged by construction.

No original pair has a within-band baseline and comparable within-band parent result while also surviving frequency removal and all support cutoffs. This strict zero-retention result is driven by the fixed frequency-heavy cohort's eligibility, not proof that all associations are unstable. The checks were separate, not a factorial transformation, and did not rerun prior null/community conclusions. Evidence: `results/robustness_crosswalk.csv` and `results/robustness_summary.json`.

### A source-record edit explains an observed confidence change

Twenty purposefully selected confidence-change extremes were inspected in local STIX records: ten increases and ten decreases, one orientation per distinct selected pair. Exact rational confidence differences determine orientation and ranking; two deterministic group witnesses per case expose numerator and antecedent-denominator churn. These cases are not a representative sample.

In case R18, Web Protocols to System Information Discovery (T1071.001 to T1082) falls from $29/47$ to $27/47$. All 47 groups retained Web Protocols. For two of those groups, Chimera and Confucius, the same active relationship identifiers that pointed to T1082 in v15.1 point to Local Storage Discovery (T1680) in v18.0. Those edits account for both lost joint memberships. This is an observed confidence change explained by documented retargeting; it is not a beyond-band finding or evidence that the groups stopped using a technique. The complete identifiers and case-specific interpretations are in `results/changed_rule_dossiers.json` and `report/changed_rule_review.md`. The inspection read local source records and citation metadata, not the publications linked by those records.

## Limitations and conclusions

Three conclusions follow. First, the most frequent documented pairings are largely persistent between v15.1 and v18.0: 89 of 100 top pairs recur, and 84 of the 111 compared pairs stay within the chosen margins on shared groups. Second, that persistence is narrow: it rests on a small set of very common techniques, since frequency exclusion leaves only two pairs and the 0.20 support cutoff retains 56. Third, raw totals and confidence values are unreliable signals of change on their own: equal totals can conceal offsetting contributions, and a confidence decline can come from denominator growth or a retargeted source record rather than an operational change. For analysts using ATT&CK associations, the practical recommendation is to decompose a count by group membership and read the underlying relationship records before treating an association change as evidence about attackers. Neither the 84 within-band labels nor the 89/100 top-pair overlap establishes unchanged attacker behavior.

ATT&CK is a documentation catalog; missing links mean undocumented, not non-use. Groups are not established random population samples. Selection uses both full releases and favors frequent techniques and large profiles. Pointwise bootstrap intervals have no calibrated joint, equivalence, simultaneous or postselection guarantee. Null draws are finite and correlated; optimized community scores depend on resolution, seed and community size. ID correspondence does not ensure unchanged semantics. Sensitivity of null/community conclusions and alternate tie policies were not assessed. No campaign-recovery outcome is reported; that optional proposal objective was dropped under its stated time fallback.

Three follow-up studies would address these limits: select pairs in one release and evaluate an untouched later release; track relationship UUID retargeting separately from genuinely added/deleted records across several versions; and evaluate detection-oriented predictions on dated, independently sourced incidents or campaigns with group leakage controlled. Additional community seeds/resolutions and selection-aware uncertainty would test the current descriptive conclusions. Such studies require new validation rather than stronger wording about the present evidence.

## Reproducibility, software and attribution

Code, results and run instructions are at https://github.com/sorryshady/SI-671. To reproduce everything, install Python 3.12.3 and run `python3 scripts/clean_reproduce.py` from the repository root; the README also lists each step separately, and `notebooks/pair_inspection.ipynb` lets a reader inspect any technique pair. The repository includes an editable pair-inspection notebook, verified downloader, pinned dependencies, tests and scripts. The one command creates a fresh environment without system packages and an allowlisted temporary source tree, downloads both pinned releases, runs the complete pipeline, and executes the notebook in its own private kernel. The latest run, on December 9, passed 31 tests and 19 artifact comparisons against the committed results: 17 were byte-identical; two differed only in narrowly validated metadata, the actual validation date and temporary raw-directory argument. A separate recomputation from the raw STIX files, written without importing any project code, reproduced every headline figure in this paper: the node and link counts, the 89/111 pair overlap, the 39/39 and 39/37 counts, the R18 retargeting, and the two pairs surviving frequency exclusion. No numerical, version, figure or scientific fields were normalized. `data/delivery_validation.json` records the runtime, commands, source hashes, per-artifact comparisons and notebook semantics. The default notebook independently displays the 39/39 total, 39/37 matched counts, +2/-2 components and null references; other editable inputs recompute their own explanation, with unavailable/undefined values distinguished from zero.

The stdlib metric functions passed hand calculations and eight actual mlxtend comparisons (24 values, maximum error $4.44\times10^{-16}$ versus tolerance $10^{-12}$). NumPy supports paired resampling; NetworkX and scikit-learn provide Louvain and ARI; Matplotlib produces Figure 1. Exact versions and dependency pins accompany the code. File paths in this paper are relative to the repository root.

MITRE owns the source data and trademarks. Original source notices are Copyright 2015-2024 and Copyright 2015-2025, The MITRE Corporation. The applicable upstream license and these distinct release notices accompany downloads; `scripts/MITRE-LICENSE.txt` and `scripts/license_source.json` retain the retrieved license and its hash/origin. The license reference is given in [6]. Public data availability does not make the source public domain.

## AI use and contributions

Generative AI assisted this project, as the course permits with citation. Akhil Nishad chose the question and scope, made the analysis decisions, reviewed the generated code, results and text, found and fixed issues in them, and is responsible for the submitted work.

**OpenAI Codex** (GPT-family coding agents) set up the repository boilerplate and function skeletons and tests, which the student reviewed and revised. It was also used to check results against the data.

**Anthropic Claude** helped with background research for the proposal, and in the final week evaluated the project, designed the video slides, revised the narration, edited this report, and re-verified the pipeline with a fresh clean reproduction and an independent recomputation of the headline figures from the raw MITRE files.

Model-assisted checks are described as "independent" only in the sense that they did not reuse the production code; they are not human peer review.

## References

[1] The MITRE Corporation. 2024. _Enterprise ATT&CK v15.1 STIX dataset_. [Versioned JSON source](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-15.1.json). Exact content is pinned in `data/validation.json`.

[2] The MITRE Corporation. 2025. _Enterprise ATT&CK v18.0 STIX dataset_. [Versioned JSON source](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-18.0.json). This paper uses the v18.0 file, not a later v18.1 snapshot.

[3] Md Rayhanur Rahman and Laurie Williams. 2022. _Investigating co-occurrences of MITRE ATT&CK Techniques_. arXiv:2211.06495. [Primary preprint](https://arxiv.org/abs/2211.06495).

[4] Rawan Al-Shaer, Jonathan M. Spring and Eliana Christou. 2020. _Learning the Associations of MITRE ATT&CK Adversarial Techniques_. IEEE CNS expanded preprint, arXiv:2005.01654. [Primary preprint](https://arxiv.org/abs/2005.01654).

[5] Vincent D. Blondel, Jean-Loup Guillaume, Renaud Lambiotte and Etienne Lefebvre. 2008. _Fast unfolding of communities in large networks_. Journal of Statistical Mechanics: Theory and Experiment, P10008. [Primary paper](https://doi.org/10.1088/1742-5468/2008/10/P10008).

[6] The MITRE Corporation. _ATT&CK data license_. [Upstream license](https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt). The submission preserves its retrieved text and SHA-256 separately from the original release notices.
