# What changed when the count stayed at 39?

**Akhil Nishad · SI 671 Data Mining · Five-minute presentation**

Present [the slide deck](slides.html) in a browser (arrow keys to advance, F for fullscreen) or use [the PDF copy](SI671-video-visuals.pdf); the six slides follow the six cues below. Only the paragraphs under each cue are spoken. At about 620 spoken words, the narration takes roughly 4:45 at 130 words per minute, leaving about 15 seconds for pauses and slide changes. These are rehearsal targets. Hold each slide until the next cue.

## 1 · 0:00–0:30 · Open on the two counts

Thirty-nine threat groups in one release of MITRE's ATT&CK catalog. Thirty-nine in the next. Both numbers count the groups documented using the same two techniques, Malicious Link and Spearphishing Link. Same number, so the pattern looks stable. I'm Akhil Nishad, and for my data mining project I asked a simple question: is it the same thirty-nine groups?

## 2 · 0:30–1:12 · Show the two catalog releases

ATT&CK is public documentation linking threat groups to the techniques they've been seen using. I treated it like market-basket data: each group is a basket, and each documented technique is an item. A pair of techniques gets one count for every basket that contains both.

Between the 2024 and 2025 releases, the catalog grew from a hundred and forty-nine groups to a hundred and seventy-two. A hundred and forty-eight appear in both. I ranked technique pairs by their counts in each release. Eighty-nine pairs made both top-hundred lists, giving me a hundred and eleven pairs to follow.

## 3 · 1:12–2:05 · Trace the count across the shared groups

Back to the thirty-nine. In the older release, every one of those groups was among the shared hundred and forty-eight. In the newer release, only thirty-seven shared groups still documented both techniques. Two newly added groups brought the total back to thirty-nine. Two moves cancelled out. Across the hundred and eleven pairs, catalog growth and changes among the shared groups pulled in opposite directions seventeen times.

Is thirty-nine even unusual? I shuffled the links many times, keeping every group's basket size and every technique's popularity fixed. In the shuffled catalogs, the ninety-fifth percentile was twenty-one in the older release and twenty-three in the newer one. Thirty-nine is far above both, so this pairing is more than two popular techniques overlapping by chance.

## 4 · 2:05–3:03 · Point to the stability counts and the named example

To measure strength, I used support and lift. Support is the share of groups documenting both techniques. Lift asks how much more often they appear together than chance would predict, given how common each one is.

I resampled the shared groups four thousand times, weighting each group identically in both releases on every draw. Before looking at the results, I set two margins for a practically meaningful change: five percentage points of support and a quarter unit of lift. For eighty-four of the hundred and eleven pairs, the whole range of plausible change sat inside both margins. LSASS Memory and PowerShell, for example, went from twenty-eight to thirty shared groups and stayed inside. The other twenty-seven were inconclusive. None clearly moved beyond a margin.

## 5 · 3:03–4:00 · Show the two reassigned records

So what does a real change look like? Take the rule from Web Protocols to System Information Discovery. The same forty-seven groups documented Web Protocols in both releases. Twenty-nine of them also documented System Information Discovery in the older catalog; in the newer one, twenty-seven did.

I traced both losses to two groups, Chimera and Confucius. In each case the relationship record kept its identifier and its group, but its target was changed to a different technique, Local Storage Discovery. Those two edits explain the entire drop. An editor changed the record. Whether the attackers changed anything would need incident evidence the catalog doesn't contain.

## 6 · 4:00–5:00 · Close on what survives the frequency filter

One last check. How much did a few popular techniques drive all of this? When I removed every technique in either release's top ten, only two of the hundred and eleven pairs were left, and both were inconclusive. So the eighty-four stable pairs are mostly a story about a handful of very common techniques.

My takeaway: before reading a change in an ATT&CK association as a change in attacker behavior, check which groups make up the count and read the underlying records. The project notebook lets you pick any pair and see its counts, strength and shuffled benchmark side by side. A natural next study would choose pairs in one release and test them on a later one.

---

**Evidence and credits.** The [final report](../report/SI671-final-report-acm.pdf) documents the MITRE release sources, the limits of the exploratory comparisons, and AI assistance. OpenAI Codex set up the repository boilerplate and function skeletons and tests, which the student reviewed and revised, and was used to check results against the data. Anthropic Claude helped with background research for the proposal and, in the final week, evaluated the project, designed the video slides, revised the narration, edited the report, and re-verified the pipeline with a fresh clean reproduction and an independent recomputation of the headline figures. The two retargeted records appear in [source-review case R18](../report/changed_rule_review.md). The default pair is available in the [executed notebook](../notebooks/pair_inspection.ipynb).
