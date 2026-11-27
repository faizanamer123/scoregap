# ScoreGap data experiments: more data, recency, retrieval, CWE mix (validation only)

Generated 2026-11-25. CPU only, single process, TF-IDF + logistic regression as a cheap proxy for what the fine-tune can learn from each training-data change. **The 2026 test set was not opened**: `test_2026.jsonl` / `test_similarity.jsonl` were never read, and every record published on or after 2026-01-01 was skipped while streaming `nvd_records.jsonl.gz` (102,477 records).

## Bottom line for run 3

**Recency beats size, and validation needs fixing first.** The numbers below are weighted exact-vector accuracy (0.27 × cwe slice + 0.73 × nocwe slice). Differences are paired with 95% CIs.

| Lever | Plain validation (2025 rows may share the evaluation period) | **Forward-valid**: training rows before 2025-07-01, scored on H2-2025 rows |
|---|---|---|
| More 2019–2024 data, A pool 20k → 89k | +3.2 [1.6, 5.0] (≈ +1.5 points per doubling) | +4.0 [1.8, 6.2] |
| Recency at equal size (36.8k): 2022–24 vs 2019–21 | +10.9 [9.1, 12.8] (both precede 2025, so already forward-valid) | — |
| Newest 40k rows vs a random 40k | +4.7 [2.8, 6.6] (A+B+C+D, uniform 40k) | **+4.2 [1.7, 6.7]**; vs run-2's 20k rows +5.4 [2.7, 7.9] |
| Newest 40k vs the whole pool | +1.2 [−0.3, 2.8] vs all 120,751 rows | +0.8 [−1.2, 2.9] vs all 114k earlier rows |
| Add 2025 rows to the full pool | +6.9 [5.1, 8.8] (A+B+C+D vs A) | **+0.5 [−1.1, 2.1]** (A + 2025-H1 rows vs A) |
| Add B (2019–24, no NIST CWE) | −0.3 [−1.8, 1.2] (A+B vs A) | +0.0 [−1.4, 1.5] |
| Retrieval: copy the nearest neighbour / top-8 vote / gated hybrid, vs TF-IDF LR | −20.0 / −12.4 / −0.4 [−1.1, 0.3] | 2025 neighbours inflate retrieval (H2 1-NN 49.0 → 34.4 without them) |
| *Calibration:* run-2 fine-tune minus TF-IDF on the same 20k rows | +6.3 [4.4, 8.3] (run 2: 57.3 [54.8, 59.7]) | +6.2 [3.6, 8.7]; minus TF-IDF on the newest 40k: **+0.9 [−1.9, 3.5]** |

### Conclusions (TF-IDF + LR as a proxy for the fine-tune)

1. **Fix the validation protocol before choosing data.** valid_cwe (the current `valid.jsonl`) is 48% Linux-kernel CVEs. One vector, `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H`, covers 35% of it. valid_nocwe has no kernel rows and resembles the 73% of the 2026 test that has no NIST CWE. Models trained on the broad pool score 12–17 points higher exact on cwe than on nocwe (A full pool: 65.6 vs 50.0). Models with no kernel training rows score far lower on cwe (single years 2019–2023: 26–39). Data choices also rank differently on the two slices: at equal size, D-2025 vs C-2025 is −42.8 on cwe but +13.8 on nocwe. Pick checkpoints on the 0.27/0.73 weighted metric over both slices. If run 3 trains on 2025 rows, the 2025 slices become same-period and optimistic by about 7 points (point 4), so they cannot show that the 2025 rows helped.
2. **Select the newest rows instead of sampling uniformly.** At equal size (36.8k), 2022–24 data beats 2019–21 by +10.9 [9.1, 12.8]. On cwe the gain is +28.1, from the kernel CNA that first appears in 2024; on nocwe it is +4.6 [2.4, 6.9]. Forward-valid at a fixed 40k budget, the newest 40k rows beat a random 40k by +4.2 [1.7, 6.7] on H2-2025 rows; the gain is mostly PR (+2.8) and I (+2.2). They also beat the run-2 data (random 20k) by +5.4 [2.7, 7.9]. Uniform sampling from all four sources does nothing at a 20k budget (−0.8 [−3.3, 1.5]). **Recommended run-3 set: the newest ≈40k rows of `run3/train_all.jsonl`**, that is all of 2025 C+D (13.7k), all of 2024 A+B (21.9k) and the latest ≈4.4k of 2023. Run 2 took 67 min per 20k rows, so this is ≈2.2 h on a T4.
3. **More uniform data is a weak lever: about +1.5 exact points per doubling.** The A-only curve is 48.0 / 50.0 / 51.0 / 52.0 / 54.2 at 6k / 12k / 20k / 40k / 89k. Going from 20k to 89k adds +3.2 [1.6, 5.0] exact and +1.7 [0.0, 3.5] severity. Forward-valid, the newest 40k (56.3 on H2) matches or beats the 89k–114k pools (54.9–55.4) at under half the training time. Spending T4 hours on all 120k rows is not supported.
4. **Include the 2025 rows, but expect much less than validation suggests.** On plain validation, A+B+C+D beats A by +6.9 [5.1, 8.8], and D (2025, no NIST CWE) is the best single-year set for nocwe (56.3 vs ≤46). The time-forward check shows most of this is same-period overlap:
   - At equal size, 2025-H1 rows vs 2024 rows gain +7.5 [4.3, 10.6] on H1 validation rows but only +1.8 [−0.8, 4.4] on H2 rows.
   - Appending the 7k H1 rows to the full pool gains +0.5 [−1.1, 2.1] on H2.
   - Training on the H2 rows themselves adds +7.1 [5.0, 9.2]; the 2026 test cannot get that.

   The 2025 rows help going forward when they are a large share of a recency-selected set (point 2), not when diluted in a pool of more than 100k rows.
5. **B (2019–2024 without a NIST CWE) adds nothing to the vector.** A+B vs A is −0.3 [−1.8, 1.2]; with 2025 rows present B adds −0.2 [−1.2, 0.8]; forward-valid it adds +0.0 [−1.4, 1.5]. Its 2024 part still enters through the newest-N rule. Its CWE targets come from the CNA (17,053 B rows; 6,214 D rows), and the effect on NIST-CWE accuracy is untested here. If CWE matters, consider keeping only NIST CWE targets, or masking the CWE target on those rows.
6. **Don't make retrieval the run-3 change.** On the 2019–2024 index:
   - Copying the nearest neighbour's vector scores 34.2 weighted exact, against 54.2 for TF-IDF LR. A top-8 per-metric vote scores 41.8.
   - A hybrid that copies the 1-NN vector when cosine ≥ 0.8 (τ chosen on valid_gen) and otherwise uses LR scores −0.4 [−1.1, 0.3] vs LR.
   - Near-duplicates (cosine ≥ 0.9) are 2% of validation rows (11 + 29); that is the only bucket where copying beats LR.
   - Restricting retrieval to the same CNA changes nothing (51.4 vs 50.8 exact on cwe; 27.9 vs 28.4 on nocwe).
   - The copy-from-neighbours ceiling (exact NIST vector among the top-8 neighbours) is 70.3% weighted (84.0 cwe, 65.3 nocwe; 82.3% at top-32). RAG could only exploit it if the model learns to choose among neighbours, which needs retrieval-augmented training prompts with roughly 4–5× more tokens per example.
   - If RAG is tried later, the 12k index loses only 2–3 points of ceiling vs the full pool. Score it forward-valid: same-period neighbours inflate everything.
7. **Label drift follows the CNA mix.**
   - **NIST-CWE population:** the kernel CNA (from 2024) pushes it toward AV:L / PR:L / A:H. From 2023 to 2025, AV:L rose 26% → 56%, PR:L 35% → 64% and A:H 58% → 82%.
   - **No-CWE population:** from 2023 to 2025, UI:R fell 54% → 30% and S:C 37% → 25% as VulDB replaced WordPress-plugin advisories (Patchstack, WPScan).

   Old rows teach outdated label priors, which is why recency beats size.
8. **Recent data is needed to keep the fine-tune's lead, and the baseline should be TF-IDF on the same rows.** On the same 2,000 validation rows, the run-2 fine-tune scores 57.3 [54.8, 59.7] weighted exact:
   - +6.3 [4.4, 8.3] over TF-IDF on the same 20k rows, mostly on PR, I and C, and largest on unfamiliar descriptions (+8.7 where max cosine < 0.3);
   - +3.0 [1.0, 5.0] over TF-IDF on all 89k A rows.

   A TF-IDF trained forward-valid on the newest 40k rows comes within +0.9 [−1.9, 3.5] on H2 rows. On plain validation, TF-IDF on all run-3 rows (61.1) or the newest 40k (62.4) beats run 2, but those numbers are same-period inflated. If the fine-tune keeps its ≈6-point lead over same-data TF-IDF, a newest-40k run 3 would land near 62 weighted exact on H2 rows, against 57.1 for run 2 (an extrapolation, not a measurement). Report run 3 against TF-IDF trained on the same rows, not against TF-IDF-12k.

**Uncertainty.**
- A single system's weighted exact accuracy has a 95% CI of about ±2.4 points (±3 on one slice).
- Paired differences between two LR models are ±1–2 points on full slices and ±2–3.5 on the H2-only forward checks (410 cwe + 601 nocwe rows).
- These are TF-IDF + LR effects. The fine-tune is more sample-efficient (run 2 on 20k rows beats TF-IDF on 89k rows by +3.0 [1.0, 5.0]), so treat effect sizes as directional and the ranking of options as the main result.

## Protocol

* **Validation slices (both 2025, n = 1,000 each).** `valid_cwe` = the original `valid.jsonl` rows (ids recovered by replaying the seed-42 split RNG; the replay reproduces all 300 `valid_gen` ids and all 1,000 `valid.jsonl` rows exactly). `valid_nocwe` = `run3/valid_nocwe_records.jsonl` (NIST vector, no NIST CWE). **wtd** = 0.27 × cwe + 0.73 × nocwe, the 2026 test mix.
* **Training rows.** A = 2019–2024 NIST-CWE pool minus 7 rows that duplicate validation text (88,940); B = 2019–2024 without NIST CWE (18,131); C = 2025 with NIST CWE (7,271); D = 2025 without NIST CWE (6,409); all from `run3/train_all.jsonl` (B/C/D already purged at cosine ≥ 0.90 against all validation slices). Checked here: 0 training rows share an id or a normalised description with any validation row. Learning-curve prefixes follow the original seed-42 pool order, so `lc_12k` and `lc_20k` are exactly `train_records` and `train20k` (the run-2 data). `mix_*_40k` use the run-3 seed-42 order.
* **Model.** The `scoregap.baselines.classical` features (word 1–2 grams, min_df 2, ≤300k features, sublinear tf), refit on each training set; one lbfgs logistic regression per CVSS metric; C ∈ {1, 4, 16} chosen per metric on the 300 `valid_gen` rows only (ties → 4, 16, 1). Robustness columns repeat key differences with C fixed at 4 and at 16. Exact vector = all 8 metrics right; severity band from `cvss_calculator`.
* **Retrieval.** `scoregap.data.deduplicate` similarity (digit-masked normalised text, word 1–2 grams, cosine), vectorizer fit on the index only.
* **Uncertainty.** 95% CIs are percentile bootstraps (2,000 resamples, paired by row for differences; the weighted average resamples the two slices independently). For a single system, exact-vector accuracy near 45% has a 95% half-width of about ±3.1 points on one slice and about ±2.3 points on the weighted average; paired differences between two LR models are much tighter (typically ±1–2) because most rows agree.

## How well does TF-IDF stand in for the fine-tune? (run-2 predictions on the same validation rows)

The run-2 predictions (`results/predictions_valid/run2_valid_{cwe,nocwe}.jsonl`, Q4_K_M GGUF, greedy, trained on the same 20k rows as `lc_20k`) are scored here with the same code. Run 2 saw only 2019–2024 rows, so its H2-2025 numbers are forward-valid too.

| System | Exact cwe | Exact nocwe | **Exact wtd** [95% CI] | Sev wtd | MAE wtd | AV | AC | PR | UI | S | C | I | A (wtd) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **run-2 fine-tune (20k)** | 67.7 | 53.4 | **57.3** [54.8–59.7] | 72.4 | 0.73 | 94.7 | 98.0 | 77.1 | 95.8 | 96.7 | 88.0 | 87.9 | 88.4 |
| TF-IDF `lc_20k` (20,000) | 61.8 | 47.0 | **51.0** [48.6–53.4] | 69.7 | 0.82 | 94.7 | 97.7 | 74.7 | 95.7 | 96.5 | 86.1 | 85.1 | 89.7 |
| TF-IDF `lc_full` (88,940) | 65.6 | 50.0 | **54.2** [51.7–56.6] | 71.4 | 0.75 | 95.4 | 98.2 | 75.2 | 96.1 | 96.9 | 87.8 | 87.1 | 90.8 |
| TF-IDF `mix_ABCD_full` (120,751) | 69.6 | 58.0 | **61.1** [58.7–63.5] | 75.4 | 0.65 | 95.6 | 98.1 | 81.4 | 96.6 | 97.5 | 89.1 | 88.8 | 91.6 |
| TF-IDF `newest_40k` (40,000) | 72.5 | 58.6 | **62.4** [60.0–64.7] | 76.5 | 0.65 | 96.1 | 98.1 | 82.4 | 96.4 | 97.5 | 88.5 | 88.0 | 91.2 |

| Run-2 fine-tune minus … | Rows | **Δ exact wtd** | Δ severity wtd |
|---|---|---:|---:|
| TF-IDF `lc_20k` | all 2,000 | **+6.3 [+4.4, +8.3]** | +2.7 [+0.9, +4.5] |
| TF-IDF `lc_full` | all 2,000 | **+3.0 [+1.0, +5.0]** | +1.0 [-1.0, +2.9] |
| TF-IDF `mix_ABCD_full` (same-period rows in TF-IDF training) | all 2,000 | **-3.9 [-5.9, -1.9]** | -3.0 [-5.0, -1.1] |
| TF-IDF `newest_40k` (same-period rows in TF-IDF training) | all 2,000 | **-5.1 [-7.3, -2.8]** | -4.1 [-6.1, -2.0] |
| TF-IDF `lc_20k` | H2 only (forward-valid) | **+6.2 [+3.6, +8.7]** | +3.1 [+0.7, +5.6] |
| TF-IDF `lc_full` | H2 only (forward-valid) | **+2.3 [-0.3, +4.8]** | +1.3 [-1.2, +3.9] |
| TF-IDF `fwd_newest40k` | H2 only (forward-valid) | **+0.9 [-1.9, +3.5]** | +1.4 [-1.3, +3.9] |
| TF-IDF `fwdfull_ABCDH1` | H2 only (forward-valid) | **+1.7 [-0.8, +4.2]** | +1.9 [-0.5, +4.2] |

Per-metric gap, run-2 fine-tune minus TF-IDF on the same 20k rows (weighted, points): AV +0.0, AC +0.2, PR +2.4, UI +0.2, S +0.2, C +1.9, I +2.8, A -1.2.

Exact-vector accuracy by max cosine to the 2019–2024 pool (n / run-2 / TF-IDF 20k / TF-IDF 89k):

| Slice | <0.3 | 0.3-0.5 | 0.5-0.7 | 0.7-0.9 | >=0.9 |
|---|---|---|---|---|---|
| cwe | 392: 70.7 / 62.0 / 68.1 | 257: 68.5 / 63.0 / 67.7 | 205: 59.0 / 57.1 / 58.0 | 135: 70.4 / 64.4 / 65.2 | 11: 72.7 / 81.8 / 72.7 |
| nocwe | 323: 50.5 / 41.8 / 45.2 | 251: 51.4 / 44.2 / 44.6 | 211: 45.0 / 42.2 / 46.9 | 186: 67.2 / 62.4 / 66.1 | 29: 75.9 / 65.5 / 69.0 |

## (a) Learning curve: more 2019–2024 NIST-CWE data (A)

| Config | What | n train | Exact cwe | Exact nocwe | **Exact wtd** [95% CI] | Sev cwe | Sev nocwe | **Sev wtd** | Mean wtd |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| lc_6k | A prefix 6k | 6,000 | 59.2 | 43.8 | **48.0** [45.6–50.4] | 71.6 | 63.8 | **65.9** | 88.9 |
| lc_12k | A prefix 12k (= train_records) | 12,000 | 62.0 | 45.6 | **50.0** [47.7–52.4] | 75.2 | 65.0 | **67.8** | 89.5 |
| lc_20k | A prefix 20k (= train20k, run-2 data) | 20,000 | 61.8 | 47.0 | **51.0** [48.6–53.4] | 75.9 | 67.4 | **69.7** | 90.0 |
| lc_40k | A prefix 40k | 39,998 | 63.2 | 47.9 | **52.0** [49.6–54.5] | 75.3 | 67.8 | **69.8** | 90.2 |
| lc_full | A full pool | 88,940 | 65.6 | 50.0 | **54.2** [51.7–56.6] | 77.1 | 69.3 | **71.4** | 90.9 |

| First minus second | Δ exact cwe | Δ exact nocwe | **Δ exact wtd** | Δ sev wtd | Δ mean wtd | Δ exact wtd, fixed C=4 / C=16 |
|---|---:|---:|---:|---:|---:|---:|
| lc_20k − lc_12k | -0.2 [-1.9, +1.4] | +1.4 [-0.4, +3.2] | **+1.0 [-0.4, +2.4]** | +1.9 [+0.5, +3.4] | +0.5 [+0.2, +0.8] | +1.1 / +1.9 |
| lc_40k − lc_20k | +1.4 [-0.5, +3.4] | +0.9 [-1.3, +3.2] | **+1.0 [-0.7, +2.8]** | +0.1 [-1.6, +1.8] | +0.2 [-0.1, +0.6] | +1.5 / +1.4 |
| lc_full − lc_40k | +2.4 [+0.6, +4.2] | +2.1 [+0.2, +4.0] | **+2.2 [+0.7, +3.6]** | +1.6 [+0.2, +3.0] | +0.7 [+0.4, +1.0] | +1.9 / +1.4 |
| lc_full − lc_20k | +3.8 [+1.7, +6.0] | +3.0 [+0.9, +5.3] | **+3.2 [+1.6, +5.0]** | +1.7 [+0.0, +3.5] | +0.9 [+0.6, +1.3] | +3.4 / +2.8 |
| lc_full − lc_12k | +3.6 [+1.6, +5.6] | +4.4 [+2.1, +6.8] | **+4.2 [+2.5, +6.0]** | +3.7 [+1.8, +5.4] | +1.4 [+1.0, +1.8] | +4.5 / +4.6 |

Log-linear fit `accuracy = a + b·log2(n)` over the five prefixes (points per doubling of training data):

| View | Exact | Severity | Mean per-metric | Exact, 20k → full only | Exact extrapolated to 121k / 178k |
|---|---:|---:|---:|---:|---:|
| cwe | +1.49 | +1.16 | +0.35 | +1.77 | 66.0 / 66.9 |
| nocwe | +1.54 | +1.43 | +0.56 | +1.39 | 50.7 / 51.5 |
| wtd | +1.53 | +1.36 | +0.50 | +1.49 | 54.8 / 55.7 |

## (b) Recency

### Equal-size older vs newer (A only)

| Config | What | n train | Exact cwe | Exact nocwe | **Exact wtd** [95% CI] | Sev cwe | Sev nocwe | **Sev wtd** | Mean wtd |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| rec_1921 | A 2019-2021 (all) | 36,812 | 37.7 | 43.9 | **42.2** [39.9–44.7] | 59.5 | 65.0 | **63.5** | 87.4 |
| rec_2224 | A 2022-2024 (same size) | 36,812 | 65.8 | 48.5 | **53.2** [50.7–55.5] | 76.4 | 67.5 | **69.9** | 90.4 |

### Single-year training sets, 6,400 rows each

B 2023/2024 and D 2025 are NIST-scored CVEs *without* a NIST CWE, the population that makes up 73% of the 2026 test set.

| Config | What | n train | Exact cwe | Exact nocwe | **Exact wtd** [95% CI] | Sev cwe | Sev nocwe | **Sev wtd** | Mean wtd |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| yr_A2019 | A 2019, 6.4k | 6,400 | 26.2 | 39.1 | **35.6** [33.4–37.8] | 46.2 | 58.7 | **55.3** | 84.7 |
| yr_A2020 | A 2020, 6.4k | 6,400 | 38.8 | 37.9 | **38.1** [35.8–40.5] | 58.7 | 57.8 | **58.0** | 86.4 |
| yr_A2021 | A 2021, 6.4k | 6,400 | 32.6 | 41.9 | **39.4** [37.0–41.8] | 55.0 | 64.3 | **61.8** | 86.2 |
| yr_A2022 | A 2022, 6.4k | 6,400 | 31.1 | 42.3 | **39.3** [36.9–41.6] | 51.5 | 62.6 | **59.6** | 86.2 |
| yr_A2023 | A 2023, 6.4k | 6,400 | 35.8 | 45.6 | **43.0** [40.5–45.4] | 57.8 | 65.2 | **63.2** | 87.2 |
| yr_A2024 | A 2024, 6.4k | 6,400 | 63.6 | 42.8 | **48.4** [46.0–50.8] | 74.8 | 63.1 | **66.3** | 89.0 |
| yr_B2023 | B 2023 (no NIST CWE), 6.4k | 6,400 | 25.1 | 42.6 | **37.9** [35.5–40.2] | 48.7 | 62.2 | **58.6** | 85.5 |
| yr_B2024 | B 2024 (no NIST CWE), 6.4k | 6,400 | 30.2 | 44.0 | **40.3** [38.0–42.6] | 49.6 | 64.1 | **60.2** | 86.3 |
| yr_C2025 | C 2025 (NIST CWE), 6.4k | 6,400 | 71.2 | 42.5 | **50.2** [47.8–52.6] | 80.7 | 60.3 | **65.8** | 88.5 |
| yr_D2025 | D 2025 (no NIST CWE), 6.4k | 6,400 | 28.4 | 56.3 | **48.8** [46.3–51.1] | 49.7 | 73.6 | **67.1** | 88.0 |

### Full pool with vs without the 2025 NIST-CWE rows (C)

| Config | What | n train | Exact cwe | Exact nocwe | **Exact wtd** [95% CI] | Sev cwe | Sev nocwe | **Sev wtd** | Mean wtd |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| lc_full | A full pool | 88,940 | 65.6 | 50.0 | **54.2** [51.7–56.6] | 77.1 | 69.3 | **71.4** | 90.9 |
| plus_C | A + C (2025 with NIST CWE) | 96,211 | 70.0 | 52.4 | **57.2** [54.7–59.4] | 80.3 | 69.9 | **72.7** | 91.4 |

| First minus second | Δ exact cwe | Δ exact nocwe | **Δ exact wtd** | Δ sev wtd | Δ mean wtd | Δ exact wtd, fixed C=4 / C=16 |
|---|---:|---:|---:|---:|---:|---:|
| rec_2224 − rec_1921 | +28.1 [+24.9, +31.5] | +4.6 [+2.4, +6.9] | **+10.9 [+9.1, +12.8]** | +6.4 [+4.6, +8.2] | +3.0 [+2.6, +3.5] | +10.9 / +11.3 |
| yr_A2024 − yr_A2019 | +37.4 [+33.9, +40.7] | +3.7 [+1.2, +6.2] | **+12.8 [+10.8, +14.8]** | +10.9 [+8.6, +13.2] | +4.3 [+3.7, +4.8] | +12.1 / +11.7 |
| yr_C2025 − yr_A2024 | +7.6 [+5.2, +9.9] | -0.3 [-3.0, +2.3] | **+1.8 [-0.3, +3.8]** | -0.5 [-2.6, +1.6] | -0.5 [-1.0, +0.1] | +1.8 / +3.0 |
| yr_D2025 − yr_C2025 | -42.8 [-46.2, -39.1] | +13.8 [+10.9, +16.9] | **-1.5 [-3.8, +1.1]** | +1.3 [-1.1, +3.8] | -0.5 [-1.2, +0.1] | -0.8 / -1.7 |
| yr_B2024 − yr_A2024 | -33.4 [-36.9, -29.9] | +1.2 [-1.4, +4.0] | **-8.1 [-10.2, -6.0]** | -6.1 [-8.4, -3.7] | -2.6 [-3.1, -2.1] | -9.2 / -7.7 |
| plus_C − lc_full | +4.4 [+2.6, +6.2] | +2.4 [+0.6, +4.1] | **+2.9 [+1.5, +4.3]** | +1.3 [-0.1, +2.6] | +0.5 [+0.3, +0.8] | +3.1 / +4.0 |

### Time-forward check: does the same-year 2025 advantage carry forward?

The 2025 training rows (C, D) share their year with the validation slices, so part of their gain can be same-period template overlap that 2025 rows would not give the 2026 test. Check: train on 2025 **H1** rows (Jan–Jun) or an equal-size random sample of **2024** rows, then score separately on H1 validation rows (same period as training) and **H2** rows (Jul–Dec, 0–12 months after the training rows; the run-3 → 2026 situation). Exact-vector accuracy (%), first − second difference with 95% paired-bootstrap CI.

| First vs second (n each) | Eval rows | cwe: first / second (Δ) | nocwe: first / second (Δ) | **wtd Δ exact** [CI] | wtd Δ severity [CI] |
|---|---|---:|---:|---:|---:|
| fwd_C25H1 - fwd_A24n (4,365) | H1 (n 590/399) | 69.5 / 63.1 (+6.4) | 40.1 / 45.4 (-5.3) | **-2.1** [-5.1, +0.9] | -1.8 [-5.3, +1.7] |
| fwd_C25H1 - fwd_A24n (4,365) | H2 (n 410/601) | 64.4 / 63.2 (+1.2) | 38.8 / 43.4 (-4.7) | **-3.1** [-5.9, -0.0] | -2.6 [-5.6, +0.5] |
| fwd_D25H1 - fwd_B24n (2,696) | H1 (n 590/399) | 24.6 / 24.7 (-0.2) | 55.4 / 40.6 (+14.8) | **+10.8** [+6.9, +14.4] | +9.0 [+5.0, +12.8] |
| fwd_D25H1 - fwd_B24n (2,696) | H2 (n 410/601) | 23.4 / 22.2 (+1.2) | 45.1 / 43.6 (+1.5) | **+1.4** [-1.6, +4.4] | -0.4 [-3.4, +2.8] |
| fwd_CD25H1 - fwd_AB24n (7,061) | H1 (n 590/399) | 71.4 / 63.4 (+8.0) | 52.6 / 45.4 (+7.3) | **+7.5** [+4.3, +10.6] | +5.8 [+2.5, +9.1] |
| fwd_CD25H1 - fwd_AB24n (7,061) | H2 (n 410/601) | 65.4 / 62.0 (+3.4) | 47.3 / 46.1 (+1.2) | **+1.8** [-0.8, +4.4] | -0.2 [-2.3, +2.1] |

### Forward-valid version of the run-3 decisions (scored on H2-2025 rows only)

Every training row in the `fwd*` / `lc_*` configs was published before the evaluation rows (A is 2019–2024; `fwd*` add only 2025 rows published before 2025-07-01). This mimics run 3 trained through 2025 and tested on 2026. Rows marked *same-period* include 2025-H2 training rows and are shown only for contrast. H2 subsets: 410 cwe + 601 nocwe rows, so CIs are wider.

| Config | n train | same-period rows? | Exact cwe | Exact nocwe | **Exact wtd** | Sev wtd | Mean wtd |
|---|---:|---|---:|---:|---:|---:|---:|
| lc_20k | 20,000 | no | 61.7 | 46.9 | **50.9** | 69.3 | 90.2 |
| fwd_uniform20k | 20,000 | no | 63.7 | 45.1 | **50.1** | 66.8 | 89.8 |
| fwd_newest20k | 20,000 | no | 68.8 | 48.9 | **54.3** | 69.3 | 90.4 |
| lc_40k | 39,998 | no | 64.1 | 47.6 | **52.1** | 68.9 | 90.2 |
| fwd_newest40k | 40,000 | no | 67.6 | 52.1 | **56.3** | 71.0 | 91.0 |
| lc_full | 88,940 | no | 65.6 | 50.9 | **54.9** | 71.0 | 90.9 |
| fwdfull_ACDH1 | 96,001 | no | 66.1 | 51.4 | **55.4** | 70.3 | 91.0 |
| fwdfull_ABCDH1 | 114,132 | no | 65.4 | 51.7 | **55.4** | 70.5 | 91.1 |
| mix_ACD_full | 102,620 | yes | 71.2 | 59.2 | **62.5** | 75.5 | 92.5 |
| mix_ABCD_full | 120,751 | yes | 70.2 | 59.2 | **62.2** | 75.9 | 92.6 |
| newest_20k | 20,000 | yes | 71.7 | 57.9 | **61.6** | 75.2 | 91.9 |
| newest_40k | 40,000 | yes | 72.7 | 59.2 | **62.9** | 76.6 | 92.3 |

| First minus second (H2 rows) | Δ exact cwe | Δ exact nocwe | **Δ exact wtd** | Δ sev wtd | Δ mean wtd |
|---|---:|---:|---:|---:|---:|
| fwd_uniform20k - lc_20k | +2.0 [-1.0, +5.1] | -1.8 [-5.0, +1.3] | **-0.8 [-3.3, +1.5]** | -2.5 [-4.8, -0.2] | -0.3 [-0.8, +0.2] |
| fwd_newest20k - lc_20k | +7.1 [+3.2, +11.0] | +2.0 [-1.3, +5.3] | **+3.4 [+0.7, +6.1]** | -0.0 [-2.5, +2.4] | +0.3 [-0.3, +0.8] |
| fwd_newest20k - fwd_uniform20k | +5.1 [+1.5, +8.5] | +3.8 [+0.2, +7.3] | **+4.2 [+1.4, +6.9]** | +2.5 [+0.0, +4.8] | +0.6 [+0.1, +1.1] |
| fwd_newest40k - lc_20k | +5.9 [+2.2, +9.5] | +5.2 [+2.0, +8.5] | **+5.4 [+2.7, +7.9]** | +1.7 [-0.7, +4.0] | +0.8 [+0.4, +1.4] |
| fwd_newest40k - lc_40k | +3.4 [+0.5, +6.3] | +4.5 [+1.2, +7.7] | **+4.2 [+1.7, +6.7]** | +2.0 [-0.4, +4.3] | +0.8 [+0.4, +1.3] |
| fwdfull_ACDH1 - lc_full | +0.5 [-1.5, +2.4] | +0.5 [-1.5, +2.7] | **+0.5 [-1.1, +2.1]** | -0.7 [-2.0, +0.8] | +0.1 [-0.2, +0.4] |
| fwdfull_ABCDH1 - lc_full | -0.2 [-2.4, +2.2] | +0.8 [-1.3, +3.0] | **+0.5 [-1.1, +2.3]** | -0.6 [-2.2, +1.0] | +0.2 [-0.1, +0.5] |
| fwdfull_ABCDH1 - fwdfull_ACDH1 | -0.7 [-2.9, +1.2] | +0.3 [-1.5, +2.2] | **+0.0 [-1.4, +1.5]** | +0.1 [-0.9, +1.2] | +0.1 [-0.1, +0.4] |
| fwdfull_ACDH1 - lc_20k | +4.4 [+1.2, +7.6] | +4.5 [+1.8, +7.2] | **+4.5 [+2.3, +6.7]** | +1.1 [-1.0, +3.1] | +0.8 [+0.4, +1.2] |
| mix_ACD_full - lc_full | +5.6 [+2.7, +8.8] | +8.3 [+5.3, +11.3] | **+7.6 [+5.4, +10.0]** | +4.5 [+2.5, +6.5] | +1.7 [+1.2, +2.1] |
| mix_ACD_full - fwdfull_ACDH1 | +5.1 [+2.4, +8.0] | +7.8 [+5.2, +10.6] | **+7.1 [+5.0, +9.2]** | +5.2 [+3.3, +7.0] | +1.6 [+1.2, +1.9] |
| newest_20k - fwd_newest20k | +2.9 [-0.2, +6.3] | +9.0 [+5.7, +12.3] | **+7.4 [+4.8, +10.0]** | +6.0 [+3.7, +8.3] | +1.5 [+1.0, +2.0] |
| lc_full - lc_20k | +3.9 [+0.7, +6.8] | +4.0 [+1.2, +6.8] | **+4.0 [+1.8, +6.2]** | +1.7 [-0.4, +3.9] | +0.7 [+0.3, +1.2] |
| fwd_newest40k - fwd_newest20k | -1.2 [-3.7, +1.2] | +3.2 [+0.2, +6.2] | **+2.0 [-0.4, +4.2]** | +1.7 [-0.1, +3.6] | +0.6 [+0.2, +1.0] |
| fwd_newest40k - lc_full | +2.0 [-1.0, +5.1] | +1.2 [-2.0, +4.5] | **+1.4 [-1.0, +3.9]** | -0.0 [-2.3, +2.3] | +0.2 [-0.3, +0.7] |
| fwd_newest40k - fwdfull_ABCDH1 | +2.2 [-0.5, +5.1] | +0.3 [-2.2, +2.8] | **+0.8 [-1.2, +2.9]** | +0.5 [-1.3, +2.4] | -0.0 [-0.4, +0.4] |

## (e) CWE-mix: A only vs A+B vs A+B+C+D

### Equal size (40,000 rows sampled from each mix)

| Config | What | n train | Exact cwe | Exact nocwe | **Exact wtd** [95% CI] | Sev cwe | Sev nocwe | **Sev wtd** | Mean wtd |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| lc_40k | A prefix 40k | 39,998 | 63.2 | 47.9 | **52.0** [49.6–54.5] | 75.3 | 67.8 | **69.8** | 90.2 |
| mix_A_40k | A, 40k (run-3 order) | 40,000 | 62.7 | 48.1 | **52.0** [49.6–54.5] | 74.9 | 68.3 | **70.1** | 90.3 |
| mix_AB_40k | A+B, 40k | 40,000 | 64.2 | 49.6 | **53.5** [51.1–56.0] | 76.1 | 68.1 | **70.3** | 90.6 |
| mix_ABCD_40k | A+B+C+D, 40k | 40,000 | 67.6 | 54.0 | **57.7** [55.3–60.1] | 78.9 | 71.5 | **73.5** | 91.4 |

`lc_40k` and `mix_A_40k` are two different random 40k samples of A, so their gap shows the sampling noise of a training draw.

### Full size

| Config | What | n train | Exact cwe | Exact nocwe | **Exact wtd** [95% CI] | Sev cwe | Sev nocwe | **Sev wtd** | Mean wtd |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| lc_full | A full pool | 88,940 | 65.6 | 50.0 | **54.2** [51.7–56.6] | 77.1 | 69.3 | **71.4** | 90.9 |
| plus_C | A + C (2025 with NIST CWE) | 96,211 | 70.0 | 52.4 | **57.2** [54.7–59.4] | 80.3 | 69.9 | **72.7** | 91.4 |
| mix_AB_full | A+B full | 107,071 | 64.4 | 50.1 | **54.0** [51.5–56.4] | 76.7 | 68.6 | **70.8** | 90.9 |
| mix_ACD_full | A+C+D full | 102,620 | 70.4 | 58.0 | **61.3** [59.0–63.7] | 79.8 | 73.5 | **75.2** | 92.3 |
| mix_ABCD_full | A+B+C+D full (= run3/train_all) | 120,751 | 69.6 | 58.0 | **61.1** [58.7–63.5] | 79.3 | 74.0 | **75.4** | 92.3 |

| First minus second | Δ exact cwe | Δ exact nocwe | **Δ exact wtd** | Δ sev wtd | Δ mean wtd | Δ exact wtd, fixed C=4 / C=16 |
|---|---:|---:|---:|---:|---:|---:|
| mix_A_40k − lc_40k | -0.5 [-2.3, +1.3] | +0.2 [-2.1, +2.3] | **+0.0 [-1.7, +1.7]** | +0.3 [-1.3, +1.9] | +0.1 [-0.3, +0.4] | -0.5 / +0.0 |
| mix_AB_40k − mix_A_40k | +1.5 [-0.3, +3.4] | +1.5 [-0.5, +3.3] | **+1.5 [-0.0, +3.0]** | +0.2 [-1.3, +1.5] | +0.3 [-0.0, +0.5] | +1.9 / +1.6 |
| mix_ABCD_40k − mix_A_40k | +4.9 [+3.0, +6.9] | +5.9 [+3.6, +8.1] | **+5.6 [+3.9, +7.3]** | +3.4 [+1.9, +4.9] | +1.1 [+0.8, +1.5] | +6.7 / +6.9 |
| mix_ABCD_40k − mix_AB_40k | +3.4 [+1.6, +5.1] | +4.4 [+2.4, +6.5] | **+4.1 [+2.6, +5.8]** | +3.2 [+1.8, +4.7] | +0.9 [+0.6, +1.2] | +4.9 / +5.3 |
| mix_AB_full − lc_full | -1.2 [-2.9, +0.6] | +0.1 [-1.9, +2.0] | **-0.3 [-1.8, +1.2]** | -0.6 [-2.1, +0.8] | -0.0 [-0.3, +0.2] | -0.3 / +0.6 |
| mix_ABCD_full − lc_full | +4.0 [+2.1, +5.9] | +8.0 [+5.6, +10.4] | **+6.9 [+5.1, +8.8]** | +4.0 [+2.4, +5.8] | +1.4 [+1.0, +1.8] | +7.1 / +8.6 |
| mix_ABCD_full − mix_AB_full | +5.2 [+3.2, +7.2] | +7.9 [+5.7, +10.3] | **+7.2 [+5.5, +9.0]** | +4.6 [+3.0, +6.2] | +1.4 [+1.1, +1.7] | +7.5 / +8.0 |
| mix_ACD_full − plus_C | +0.4 [-1.1, +1.9] | +5.6 [+3.7, +7.5] | **+4.2 [+2.7, +5.7]** | +2.5 [+1.3, +3.8] | +0.9 [+0.6, +1.1] | +4.3 / +4.6 |
| mix_ABCD_full − mix_ACD_full | -0.8 [-2.0, +0.4] | +0.0 [-1.3, +1.3] | **-0.2 [-1.2, +0.8]** | +0.2 [-0.7, +1.2] | +0.0 [-0.2, +0.2] | -0.3 / +0.0 |
| mix_ABCD_full − plus_C | -0.4 [-1.9, +1.1] | +5.6 [+3.4, +7.8] | **+4.0 [+2.4, +5.6]** | +2.7 [+1.3, +4.1] | +0.9 [+0.6, +1.2] | +4.0 / +4.6 |

Size-only expectation from the A learning curve (weighted exact): 54.5 at 107k rows (A+B size) and 54.8 at 121k rows (A+B+C+D size); compare with the observed full-size rows above.

## Fixed training budget: which rows? (run 2 used 20k rows ≈ 67 min on a T4; 40k ≈ 2.2 h)

`newest_*` = the most recently published rows of A+B+C+D (all of 2025 first, then late 2024).

| Config | What | n train | Exact cwe | Exact nocwe | **Exact wtd** [95% CI] | Sev cwe | Sev nocwe | **Sev wtd** | Mean wtd |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| lc_20k | A prefix 20k (= train20k, run-2 data) | 20,000 | 61.8 | 47.0 | **51.0** [48.6–53.4] | 75.9 | 67.4 | **69.7** | 90.0 |
| mix_ABCD_20k | A+B+C+D, 20k uniform sample | 20,000 | 65.4 | 52.5 | **56.0** [53.6–58.3] | 77.6 | 70.2 | **72.2** | 91.0 |
| newest_20k | newest 20k rows of A+B+C+D | 20,000 | 72.2 | 57.5 | **61.5** [59.1–63.8] | 81.5 | 73.0 | **75.3** | 92.0 |
| lc_40k | A prefix 40k | 39,998 | 63.2 | 47.9 | **52.0** [49.6–54.5] | 75.3 | 67.8 | **69.8** | 90.2 |
| mix_ABCD_40k | A+B+C+D, 40k | 40,000 | 67.6 | 54.0 | **57.7** [55.3–60.1] | 78.9 | 71.5 | **73.5** | 91.4 |
| newest_40k | newest 40k rows of A+B+C+D | 40,000 | 72.5 | 58.6 | **62.4** [60.0–64.7] | 81.3 | 74.7 | **76.5** | 92.3 |
| mix_ABCD_full | A+B+C+D full (= run3/train_all) | 120,751 | 69.6 | 58.0 | **61.1** [58.7–63.5] | 79.3 | 74.0 | **75.4** | 92.3 |

| First minus second | Δ exact cwe | Δ exact nocwe | **Δ exact wtd** | Δ sev wtd | Δ mean wtd | Δ exact wtd, fixed C=4 / C=16 |
|---|---:|---:|---:|---:|---:|---:|
| mix_ABCD_20k − lc_20k | +3.6 [+1.3, +5.9] | +5.5 [+3.1, +7.8] | **+5.0 [+3.1, +6.8]** | +2.5 [+0.7, +4.3] | +1.0 [+0.6, +1.4] | +5.0 / +4.5 |
| newest_20k − lc_20k | +10.4 [+7.8, +12.9] | +10.5 [+7.6, +13.3] | **+10.5 [+8.3, +12.7]** | +5.6 [+3.6, +7.6] | +2.0 [+1.5, +2.4] | +10.5 / +11.0 |
| newest_20k − mix_ABCD_20k | +6.8 [+4.4, +9.1] | +5.0 [+2.5, +7.4] | **+5.5 [+3.6, +7.4]** | +3.1 [+1.4, +4.8] | +1.0 [+0.6, +1.4] | +5.5 / +6.5 |
| newest_40k − mix_ABCD_40k | +4.9 [+2.8, +7.0] | +4.6 [+2.2, +7.1] | **+4.7 [+2.8, +6.6]** | +3.0 [+1.2, +4.8] | +0.8 [+0.5, +1.2] | +3.9 / +3.7 |
| newest_40k − newest_20k | +0.3 [-1.1, +1.7] | +1.1 [-0.7, +3.0] | **+0.9 [-0.5, +2.3]** | +1.2 [-0.1, +2.6] | +0.3 [+0.0, +0.6] | +1.2 / +1.0 |
| mix_ABCD_full − newest_40k | -2.9 [-4.6, -1.1] | -0.6 [-2.6, +1.2] | **-1.2 [-2.8, +0.3]** | -1.1 [-2.5, +0.5] | +0.0 [-0.3, +0.3] | -1.1 / -0.6 |

## (c) Retrieval of similar past CVEs

### Index A (88,940 rows); LR reference = `lc_full`; hybrid = copy the 1-NN vector when max cosine ≥ τ, else LR (τ = 0.8 chosen on valid_gen)

| System | Exact cwe | Exact nocwe | **Exact wtd** | Sev cwe | Sev nocwe | **Sev wtd** | Mean wtd | AV | AC | PR | UI | S | C | I | A (wtd) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| TF-IDF LR (reference) | 65.6 | 50.0 | **54.2** | 77.1 | 69.3 | **71.4** | 90.9 | 95.4 | 98.2 | 75.2 | 96.1 | 96.9 | 87.8 | 87.1 | 90.8 |
| 1-NN copy | 50.6 | 28.2 | **34.2** | 65.6 | 55.6 | **58.3** | 80.6 | 90.4 | 95.9 | 61.0 | 86.1 | 89.2 | 72.2 | 71.3 | 78.4 |
| top-3 vote | 55.2 | 33.3 | **39.2** | 67.7 | 56.2 | **59.3** | 83.3 | 92.3 | 97.0 | 65.6 | 89.2 | 92.0 | 75.1 | 74.8 | 80.7 |
| top-5 vote | 57.2 | 33.7 | **40.0** | 70.2 | 56.9 | **60.5** | 83.7 | 92.6 | 97.0 | 65.3 | 90.1 | 91.7 | 76.1 | 75.3 | 81.6 |
| **top-8 per-metric majority** | 58.3 | 35.7 | **41.8** | 70.1 | 56.1 | **59.9** | 84.9 | 92.6 | 97.4 | 66.9 | 90.9 | 92.8 | 77.7 | 77.4 | 83.4 |
| top-16 vote | 60.3 | 38.4 | **44.3** | 71.5 | 59.1 | **62.4** | 85.7 | 92.2 | 97.4 | 68.8 | 90.7 | 92.5 | 79.9 | 79.1 | 85.0 |
| top-32 vote | 60.9 | 38.4 | **44.5** | 71.9 | 59.3 | **62.7** | 85.8 | 92.3 | 97.2 | 69.5 | 91.0 | 92.4 | 79.9 | 79.3 | 84.9 |
| hybrid | 65.4 | 49.5 | **53.8** | 77.2 | 69.0 | **71.2** | 90.8 | 95.4 | 98.2 | 75.0 | 96.0 | 96.8 | 87.3 | 87.0 | 90.4 |

Paired differences vs the LR reference (weighted, points, 95% CI): nn1: exact -20.0 [-22.6, -17.4], severity -13.1 [-15.9, -10.2]; vote8: exact -12.4 [-14.5, -10.1], severity -11.5 [-13.9, -9.0]; hybrid: exact -0.4 [-1.1, +0.3], severity -0.2 [-0.8, +0.5].

**Ceiling for copy-from-neighbours RAG**: share of rows whose exact NIST vector appears among the top-k neighbours' vectors.

| k | cwe | nocwe | wtd |
|---:|---:|---:|---:|
| 1 | 50.6 | 28.2 | 34.2 |
| 3 | 71.6 | 50.2 | 56.0 |
| 5 | 78.9 | 59.0 | 64.4 |
| 8 | 84.0 | 65.3 | 70.3 |
| 16 | 87.5 | 73.2 | 77.1 |
| 32 | 90.4 | 79.3 | 82.3 |

* LR right **or** exact vector in top-8: cwe 86.5, nocwe 72.2, wtd 76.1
* 12k-sample index (what the `base_retrieval` prompt draws from), exact vector in top-8: cwe 81.1, nocwe 63.4; 1-NN copy exact: cwe 47.8, nocwe 27.3; median max cosine 0.299 / 0.36
* max cosine to index (cwe): p10 0.179, p25 0.23, median 0.373, p75 0.598, p90 0.738
* true value of each metric among the top-8 (cwe): AV 98.4, AC 98.7, PR 97.1, UI 99.3, S 99.4, C 97.7, I 97.8, A 98.8
* max cosine to index (nocwe): p10 0.175, p25 0.251, median 0.451, p75 0.66, p90 0.795
* true value of each metric among the top-8 (nocwe): AV 98.0, AC 99.3, PR 93.6, UI 98.8, S 99.2, C 95.0, I 95.9, A 95.5

Accuracy by max-cosine bucket (exact vector / severity band, %):

| Slice | Bucket | n | LR exact | 1-NN exact | top-8 vote exact | exact in top-8 | LR sev | 1-NN sev |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| cwe | <0.3 | 392 | 68.1 | 53.8 | 63.0 | 86.7 | 79.1 | 67.9 |
| cwe | 0.3-0.5 | 257 | 67.7 | 48.2 | 56.4 | 82.9 | 75.5 | 61.5 |
| cwe | 0.5-0.7 | 205 | 58.0 | 44.4 | 48.3 | 77.6 | 71.2 | 62.4 |
| cwe | 0.7-0.9 | 135 | 65.2 | 54.1 | 62.2 | 87.4 | 83.0 | 70.4 |
| cwe | >=0.9 | 11 | 72.7 | 63.6 | 72.7 | 90.9 | 81.8 | 81.8 |
| nocwe | <0.3 | 323 | 45.2 | 19.5 | 30.3 | 57.3 | 67.2 | 54.5 |
| nocwe | 0.3-0.5 | 251 | 44.6 | 19.1 | 26.3 | 55.8 | 66.1 | 48.2 |
| nocwe | 0.5-0.7 | 211 | 46.9 | 25.6 | 31.3 | 65.4 | 69.2 | 52.1 |
| nocwe | 0.7-0.9 | 186 | 66.1 | 51.1 | 57.5 | 88.7 | 75.8 | 67.7 |
| nocwe | >=0.9 | 29 | 69.0 | 75.9 | 69.0 | 86.2 | 79.3 | 79.3 |

**Same-CNA effect** (CNA joined for both slices via the recovered ids):

| Slice | CNA seen in index | 1-NN has same CNA | 1-NN exact: same / diff CNA | median max cos: same / diff | nearest same-CNA row, exact | global 1-NN on same rows | LR exact: CNA seen / unseen (n unseen) |
|---|---:|---:|---:|---:|---:|---:|---:|
| cwe | 99.6 | 92.8 | 52.9 / 20.8 | 0.40 / 0.20 | 51.4 | 50.8 | 65.9 / 0.0 (4) |
| nocwe | 97.9 | 71.7 | 30.5 / 22.3 | 0.54 / 0.22 | 27.9 | 28.4 | 49.9 / 52.4 (21) |

1-NN exact accuracy by bucket, split by whether the 1-NN shares the query's CNA (n same / n diff: exact same / exact diff):

| Slice | <0.3 | 0.3-0.5 | 0.5-0.7 | 0.7-0.9 | >=0.9 |
|---|---|---|---|---|---|
| cwe | 333/59: 59.5 / 22.0 | 248/9: 50.0 / 0.0 | 201/4: 44.3 / 50.0 | 135/0: 54.1 / – | 11/0: 63.6 / – |
| nocwe | 112/211: 16.1 / 21.3 | 208/43: 18.8 / 20.9 | 191/20: 26.2 / 20.0 | 182/4: 51.1 / 50.0 | 24/5: 79.2 / 60.0 |

### Index ABCD (120,751 rows); LR reference = `mix_ABCD_full`; hybrid = copy the 1-NN vector when max cosine ≥ τ, else LR (τ = never (no threshold beat LR on valid_gen) chosen on valid_gen)

| System | Exact cwe | Exact nocwe | **Exact wtd** | Sev cwe | Sev nocwe | **Sev wtd** | Mean wtd | AV | AC | PR | UI | S | C | I | A (wtd) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| TF-IDF LR (reference) | 69.6 | 58.0 | **61.1** | 79.3 | 74.0 | **75.4** | 92.3 | 95.6 | 98.1 | 81.4 | 96.6 | 97.5 | 89.1 | 88.8 | 91.6 |
| 1-NN copy | 59.6 | 45.4 | **49.2** | 72.2 | 65.2 | **67.1** | 85.0 | 92.9 | 96.8 | 73.6 | 88.0 | 91.0 | 77.6 | 76.5 | 83.2 |
| top-3 vote | 62.4 | 43.5 | **48.6** | 74.0 | 63.4 | **66.3** | 86.2 | 93.6 | 97.3 | 72.3 | 90.6 | 93.2 | 79.6 | 78.9 | 84.2 |
| top-5 vote | 62.0 | 43.7 | **48.6** | 73.7 | 63.8 | **66.5** | 86.5 | 94.0 | 97.1 | 72.9 | 90.7 | 93.6 | 79.5 | 79.3 | 84.8 |
| **top-8 per-metric majority** | 63.5 | 44.1 | **49.3** | 73.6 | 62.6 | **65.6** | 86.7 | 94.3 | 97.3 | 72.4 | 91.3 | 93.7 | 80.9 | 79.7 | 84.3 |
| top-16 vote | 63.5 | 42.7 | **48.3** | 73.4 | 62.5 | **65.4** | 87.0 | 93.4 | 97.6 | 72.1 | 91.8 | 93.6 | 81.6 | 80.5 | 85.7 |
| top-32 vote | 63.8 | 41.5 | **47.5** | 73.0 | 61.9 | **64.9** | 86.8 | 92.7 | 97.5 | 71.6 | 91.8 | 93.1 | 81.4 | 80.7 | 85.4 |
| hybrid | 69.6 | 58.0 | **61.1** | 79.3 | 74.0 | **75.4** | 92.3 | 95.6 | 98.1 | 81.4 | 96.6 | 97.5 | 89.1 | 88.8 | 91.6 |

Paired differences vs the LR reference (weighted, points, 95% CI): nn1: exact -11.9 [-14.4, -9.4], severity -8.3 [-10.9, -5.8]; vote8: exact -11.8 [-13.9, -9.6], severity -9.9 [-12.0, -7.6]; hybrid: exact +0.0 [+0.0, +0.0], severity +0.0 [+0.0, +0.0].

**Ceiling for copy-from-neighbours RAG**: share of rows whose exact NIST vector appears among the top-k neighbours' vectors.

| k | cwe | nocwe | wtd |
|---:|---:|---:|---:|
| 1 | 59.6 | 45.4 | 49.2 |
| 3 | 75.5 | 60.3 | 64.4 |
| 5 | 81.0 | 66.9 | 70.7 |
| 8 | 85.5 | 72.8 | 76.2 |
| 16 | 89.9 | 79.7 | 82.5 |
| 32 | 92.4 | 84.4 | 86.6 |

* LR right **or** exact vector in top-8: cwe 88.3, nocwe 78.4, wtd 81.1
* max cosine to index (cwe): p10 0.183, p25 0.257, median 0.493, p75 0.702, p90 0.836
* true value of each metric among the top-8 (cwe): AV 99.4, AC 98.9, PR 97.6, UI 99.7, S 99.8, C 97.6, I 97.9, A 98.7
* max cosine to index (nocwe): p10 0.255, p25 0.421, median 0.648, p75 0.789, p90 0.871
* true value of each metric among the top-8 (nocwe): AV 98.7, AC 99.3, PR 96.0, UI 99.0, S 99.0, C 96.5, I 96.5, A 96.1
* top-8 neighbours by source (cwe): A 38.3%, B 5.7%, C 43.4%, D 12.6%
* top-8 neighbours by source (nocwe): A 30.8%, B 13.0%, C 13.7%, D 42.5%
* forward-valid view, H2-2025 rows only (wtd): 1-NN exact 49.0 → 34.4, top-8 vote exact 49.5 → 40.5, exact-in-top-8 75.3 → 61.1 when neighbours published on/after 2025-07-01 are removed (left of the arrow = all neighbours, right = only neighbours that precede the query period)

Accuracy by max-cosine bucket (exact vector / severity band, %):

| Slice | Bucket | n | LR exact | 1-NN exact | top-8 vote exact | exact in top-8 | LR sev | 1-NN sev |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| cwe | <0.3 | 314 | 71.7 | 61.5 | 67.8 | 89.2 | 79.0 | 73.2 |
| cwe | 0.3-0.5 | 193 | 69.9 | 59.1 | 63.7 | 82.4 | 79.3 | 72.5 |
| cwe | 0.5-0.7 | 238 | 66.4 | 46.6 | 52.9 | 78.2 | 80.7 | 62.6 |
| cwe | 0.7-0.9 | 229 | 69.4 | 69.4 | 67.2 | 90.8 | 79.0 | 79.0 |
| cwe | >=0.9 | 26 | 73.1 | 73.1 | 73.1 | 84.6 | 73.1 | 84.6 |
| nocwe | <0.3 | 140 | 42.1 | 20.7 | 24.3 | 51.4 | 64.3 | 52.9 |
| nocwe | 0.3-0.5 | 180 | 45.6 | 22.8 | 21.1 | 50.6 | 68.3 | 53.9 |
| nocwe | 0.5-0.7 | 261 | 52.9 | 44.1 | 41.0 | 74.3 | 71.6 | 62.1 |
| nocwe | 0.7-0.9 | 372 | 70.4 | 62.4 | 60.5 | 87.9 | 80.1 | 74.7 |
| nocwe | >=0.9 | 47 | 83.0 | 78.7 | 78.7 | 93.6 | 89.4 | 87.2 |

## (d) Label drift by published year (NIST v3.1 labels, all NIST-scored CVEs 2019–2025, before de-duplication)

Share of each metric value (%). `cwe` = NIST also gave a CWE (the population behind A/C and valid_cwe); `nocwe` = no NIST CWE (B/D and valid_nocwe). The two validation slices are added as reference rows.

| Population | Year | n | AV:N | AV:A | AV:L | AV:P | AC:L | AC:H | PR:N | PR:L | PR:H | UI:N | UI:R | S:U | S:C |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| cwe | 2019 | 7,591 | 73.4 | 1.9 | 23.2 | 1.6 | 94.6 | 5.4 | 62.3 | 30.2 | 7.5 | 68.0 | 32.0 | 86.8 | 13.2 |
| cwe | 2020 | 16,072 | 70.0 | 2.9 | 25.5 | 1.5 | 94.3 | 5.7 | 58.7 | 31.8 | 9.5 | 69.1 | 30.9 | 82.5 | 17.4 |
| cwe | 2021 | 16,824 | 70.0 | 2.9 | 26.1 | 1.0 | 95.7 | 4.3 | 59.2 | 31.3 | 9.5 | 66.9 | 33.1 | 83.4 | 16.6 |
| cwe | 2022 | 20,022 | 72.2 | 1.7 | 25.1 | 1.0 | 96.6 | 3.4 | 59.8 | 30.4 | 9.9 | 70.6 | 29.4 | 85.0 | 15.0 |
| cwe | 2023 | 19,249 | 71.2 | 1.8 | 26.1 | 1.0 | 96.3 | 3.7 | 55.9 | 34.8 | 9.3 | 72.4 | 27.6 | 85.3 | 14.7 |
| cwe | 2024 | 16,073 | 55.1 | 2.8 | 41.1 | 0.9 | 96.0 | 4.0 | 40.7 | 52.8 | 6.5 | 73.8 | 26.2 | 83.7 | 16.3 |
| cwe | 2025 | 8,807 | 43.2 | 0.6 | 55.7 | 0.5 | 96.2 | 3.8 | 32.0 | 64.3 | 3.7 | 90.0 | 10.0 | 92.5 | 7.5 |
| nocwe | 2020 | 394 | 68.3 | 6.6 | 24.1 | 1.0 | 93.2 | 6.9 | 65.5 | 28.9 | 5.6 | 67.0 | 33.0 | 78.7 | 21.3 |
| nocwe | 2021 | 2,056 | 68.6 | 2.0 | 28.4 | 1.0 | 96.3 | 3.7 | 49.8 | 34.9 | 15.3 | 56.8 | 43.2 | 73.1 | 26.9 |
| nocwe | 2022 | 3,145 | 83.9 | 1.1 | 14.7 | 0.4 | 97.4 | 2.6 | 61.1 | 26.1 | 12.7 | 49.1 | 50.9 | 67.6 | 32.4 |
| nocwe | 2023 | 7,041 | 89.4 | 1.1 | 9.2 | 0.3 | 98.1 | 1.9 | 55.5 | 30.8 | 13.7 | 45.6 | 54.4 | 63.3 | 36.7 |
| nocwe | 2024 | 7,081 | 87.5 | 1.5 | 10.8 | 0.2 | 97.2 | 2.8 | 52.0 | 38.5 | 9.5 | 61.6 | 38.4 | 71.2 | 28.7 |
| nocwe | 2025 | 7,889 | 86.2 | 1.7 | 11.5 | 0.6 | 96.2 | 3.9 | 50.4 | 40.7 | 8.9 | 70.2 | 29.8 | 75.3 | 24.7 |
| valid_cwe sample | 2025 | 1,000 | 42.9 | 0.7 | 55.7 | 0.7 | 95.9 | 4.1 | 31.2 | 65.2 | 3.6 | 90.7 | 9.3 | 93.6 | 6.4 |
| valid_nocwe sample | 2025 | 1,000 | 88.8 | 1.6 | 8.8 | 0.8 | 97.2 | 2.8 | 51.5 | 39.5 | 9.0 | 69.0 | 31.0 | 72.7 | 27.3 |

| Population | Year | n | C:H | C:L | C:N | I:H | I:L | I:N | A:H | A:L | A:N |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| cwe | 2019 | 7,591 | 58.2 | 17.5 | 24.3 | 49.1 | 14.8 | 36.0 | 58.7 | 2.0 | 39.4 |
| cwe | 2020 | 16,072 | 59.6 | 20.3 | 20.0 | 49.9 | 18.9 | 31.2 | 55.1 | 3.4 | 41.5 |
| cwe | 2021 | 16,824 | 58.8 | 19.5 | 21.7 | 49.9 | 18.0 | 32.1 | 58.6 | 1.9 | 39.5 |
| cwe | 2022 | 20,022 | 59.8 | 17.6 | 22.7 | 51.1 | 15.9 | 33.1 | 62.0 | 1.7 | 36.3 |
| cwe | 2023 | 19,249 | 59.5 | 18.4 | 22.1 | 48.7 | 18.2 | 33.1 | 57.6 | 1.7 | 40.6 |
| cwe | 2024 | 16,073 | 48.6 | 19.0 | 32.4 | 40.6 | 19.0 | 40.4 | 63.0 | 1.6 | 35.4 |
| cwe | 2025 | 8,807 | 47.4 | 8.3 | 44.3 | 39.6 | 8.7 | 51.6 | 81.8 | 0.8 | 17.4 |
| nocwe | 2020 | 394 | 62.9 | 19.0 | 18.0 | 51.3 | 15.2 | 33.5 | 53.8 | 5.8 | 40.4 |
| nocwe | 2021 | 2,056 | 51.0 | 29.0 | 20.0 | 44.8 | 27.1 | 28.1 | 53.5 | 2.4 | 44.1 |
| nocwe | 2022 | 3,145 | 43.7 | 34.8 | 21.5 | 40.6 | 36.4 | 23.0 | 46.9 | 1.3 | 51.7 |
| nocwe | 2023 | 7,041 | 49.8 | 39.4 | 10.8 | 44.4 | 40.5 | 15.1 | 44.7 | 1.1 | 54.2 |
| nocwe | 2024 | 7,081 | 57.9 | 31.6 | 10.5 | 49.1 | 32.9 | 18.0 | 50.6 | 2.2 | 47.3 |
| nocwe | 2025 | 7,889 | 55.8 | 28.7 | 15.5 | 48.5 | 28.3 | 23.1 | 52.3 | 2.4 | 45.2 |
| valid_cwe sample | 2025 | 1,000 | 48.3 | 7.6 | 44.1 | 40.4 | 8.0 | 51.6 | 83.3 | 0.9 | 15.8 |
| valid_nocwe sample | 2025 | 1,000 | 54.6 | 31.2 | 14.2 | 47.4 | 30.8 | 21.8 | 51.6 | 3.3 | 45.1 |

Total-variation distance of each metric's distribution from the same population's 2025 distribution (0 = identical), plus the most common vector's share and the top CNAs:

| Population | Year | AV | AC | PR | UI | S | C | I | A | top vector share | top CNAs (share) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| cwe | 2019 | 0.326 | 0.015 | 0.341 | 0.221 | 0.056 | 0.200 | 0.156 | 0.232 | 11.9 | cve@mitre.org 37%, psirt@cisco.com 5%, security@android.c 4% |
| cwe | 2020 | 0.302 | 0.018 | 0.325 | 0.209 | 0.099 | 0.242 | 0.204 | 0.267 | 12.1 | cve@mitre.org 37%, secure@microsoft.c 8%, secalert_us@oracle 4% |
| cwe | 2021 | 0.296 | 0.004 | 0.330 | 0.232 | 0.091 | 0.226 | 0.195 | 0.232 | 11.6 | cve@mitre.org 38%, secure@microsoft.c 5%, psirt@us.ibm.com 4% |
| cwe | 2022 | 0.306 | 0.004 | 0.339 | 0.194 | 0.075 | 0.216 | 0.186 | 0.198 | 16.0 | cve@mitre.org 38%, security-advisorie 4%, security@android.c 4% |
| cwe | 2023 | 0.296 | 0.002 | 0.295 | 0.176 | 0.071 | 0.222 | 0.186 | 0.242 | 14.8 | cve@mitre.org 32%, security-advisorie 4%, security@android.c 3% |
| cwe | 2024 | 0.146 | 0.001 | 0.115 | 0.162 | 0.087 | 0.119 | 0.113 | 0.188 | 17.6 | Linux kernel (416b 24%, cve@mitre.org 12%, security@wordfence 7% |
| cwe | 2025 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 35.8 | Linux kernel (416b 48%, cna@vuldb.com 28%, cve@mitre.org 4% |
| nocwe | 2020 | 0.180 | 0.030 | 0.151 | 0.032 | 0.034 | 0.097 | 0.131 | 0.049 | 13.7 | security-advisorie 31%, zdi-disclosures@tr 23%, cybersecurity@se.c 14% |
| nocwe | 2021 | 0.176 | 0.001 | 0.064 | 0.134 | 0.022 | 0.048 | 0.050 | 0.012 | 9.0 | contact@wpscan.com 21%, security-advisorie 21%, secalert@redhat.co 9% |
| nocwe | 2022 | 0.032 | 0.012 | 0.146 | 0.211 | 0.077 | 0.121 | 0.081 | 0.065 | 13.0 | contact@wpscan.com 26%, security-advisorie 17%, security@huntr.dev 10% |
| nocwe | 2023 | 0.032 | 0.020 | 0.099 | 0.246 | 0.120 | 0.107 | 0.122 | 0.089 | 13.5 | audit@patchstack.c 26%, cna@vuldb.com 17%, security-advisorie 14% |
| nocwe | 2024 | 0.012 | 0.010 | 0.022 | 0.086 | 0.041 | 0.050 | 0.051 | 0.020 | 17.6 | cna@vuldb.com 27%, audit@patchstack.c 23%, security-advisorie 8% |
| nocwe | 2025 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 19.0 | cna@vuldb.com 24%, security-advisorie 16%, disclosure@vulnche 5% |

## Where the errors are: biggest CNAs in each validation slice

**valid_cwe**

| CNA | n | lc_full_exact | mix_ABCD_full_exact | lc_full_severity | mix_ABCD_full_severity |
|---|---:|---:|---:|---:|---:|
| Linux kernel (416baaa9…) | 481 | 77.3 | 80.9 | 84.0 | 86.5 |
| cna@vuldb.com | 280 | 57.5 | 65.4 | 71.8 | 76.1 |
| cve@mitre.org | 48 | 68.8 | 70.8 | 75.0 | 77.1 |
| security-advisories@github.com | 29 | 44.8 | 34.5 | 65.5 | 51.7 |
| security@wordfence.com | 19 | 78.9 | 73.7 | 94.7 | 89.5 |
| mobile.security@samsung.com | 15 | 40.0 | 33.3 | 46.7 | 46.7 |
| product-security@apple.com | 14 | 21.4 | 50.0 | 71.4 | 85.7 |
| psirt@huawei.com | 13 | 23.1 | 15.4 | 46.2 | 30.8 |

**valid_nocwe**

| CNA | n | lc_full_exact | mix_ABCD_full_exact | lc_full_severity | mix_ABCD_full_severity |
|---|---:|---:|---:|---:|---:|
| cna@vuldb.com | 258 | 52.7 | 65.1 | 65.5 | 73.3 |
| security-advisories@github.com | 130 | 50.8 | 53.8 | 73.8 | 74.6 |
| security@wordfence.com | 67 | 82.1 | 85.1 | 92.5 | 91.0 |
| disclosure@vulncheck.com | 59 | 59.3 | 67.8 | 86.4 | 84.7 |
| audit@patchstack.com | 37 | 54.1 | 62.2 | 75.7 | 83.8 |
| cve@mitre.org | 31 | 12.9 | 29.0 | 35.5 | 45.2 |
| cve-coordination@incibe.es | 31 | 54.8 | 67.7 | 74.2 | 87.1 |
| security@liferay.com | 25 | 40.0 | 52.0 | 88.0 | 96.0 |

## Appendix: per-metric accuracy for every LR configuration (C chosen on valid_gen)

| Config | n train | Slice | AV | AC | PR | UI | S | C | I | A | Mean | Exact | Severity | MAE |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| lc_6k | 6,000 | cwe | 94.5 | 95.9 | 84.6 | 96.6 | 98.2 | 84.7 | 84.9 | 95.1 | 91.8 | 59.2 | 71.6 | 0.67 |
| lc_6k | 6,000 | nocwe | 92.5 | 97.6 | 68.8 | 94.9 | 94.2 | 85.1 | 82.4 | 86.8 | 87.8 | 43.8 | 63.8 | 0.97 |
| lc_6k | 6,000 | **wtd** | 93.0 | 97.1 | 73.1 | 95.4 | 95.3 | 85.0 | 83.1 | 89.0 | 88.9 | 48.0 | 65.9 | 0.89 |
| lc_12k | 12,000 | cwe | 96.0 | 96.2 | 85.1 | 96.2 | 99.0 | 85.7 | 86.8 | 94.8 | 92.5 | 62.0 | 75.2 | 0.61 |
| lc_12k | 12,000 | nocwe | 93.1 | 98.2 | 68.8 | 95.1 | 95.5 | 85.4 | 84.6 | 86.9 | 88.4 | 45.6 | 65.0 | 0.96 |
| lc_12k | 12,000 | **wtd** | 93.9 | 97.7 | 73.2 | 95.4 | 96.4 | 85.5 | 85.2 | 89.0 | 89.5 | 50.0 | 67.8 | 0.87 |
| lc_20k | 20,000 | cwe | 96.7 | 96.2 | 86.1 | 96.9 | 99.0 | 84.6 | 86.6 | 95.3 | 92.7 | 61.8 | 75.9 | 0.61 |
| lc_20k | 20,000 | nocwe | 93.9 | 98.3 | 70.5 | 95.2 | 95.6 | 86.6 | 84.6 | 87.6 | 89.0 | 47.0 | 67.4 | 0.90 |
| lc_20k | 20,000 | **wtd** | 94.7 | 97.7 | 74.7 | 95.7 | 96.5 | 86.1 | 85.1 | 89.7 | 90.0 | 51.0 | 69.7 | 0.82 |
| lc_40k | 39,998 | cwe | 97.0 | 96.2 | 86.0 | 96.8 | 99.1 | 85.3 | 87.3 | 95.0 | 92.8 | 63.2 | 75.3 | 0.62 |
| lc_40k | 39,998 | nocwe | 93.6 | 98.3 | 70.9 | 95.6 | 96.0 | 86.9 | 85.3 | 87.7 | 89.3 | 47.9 | 67.8 | 0.88 |
| lc_40k | 39,998 | **wtd** | 94.5 | 97.7 | 75.0 | 95.9 | 96.8 | 86.5 | 85.8 | 89.7 | 90.2 | 52.0 | 69.8 | 0.81 |
| lc_full | 88,940 | cwe | 97.5 | 96.9 | 85.4 | 97.2 | 99.0 | 86.3 | 88.6 | 95.5 | 93.3 | 65.6 | 77.1 | 0.57 |
| lc_full | 88,940 | nocwe | 94.6 | 98.7 | 71.4 | 95.7 | 96.1 | 88.3 | 86.6 | 89.0 | 90.0 | 50.0 | 69.3 | 0.81 |
| lc_full | 88,940 | **wtd** | 95.4 | 98.2 | 75.2 | 96.1 | 96.9 | 87.8 | 87.1 | 90.8 | 90.9 | 54.2 | 71.4 | 0.75 |
| rec_1921 | 36,812 | cwe | 79.5 | 96.2 | 72.4 | 97.2 | 96.9 | 76.6 | 80.2 | 90.1 | 86.1 | 37.7 | 59.5 | 1.10 |
| rec_1921 | 36,812 | nocwe | 93.0 | 98.4 | 67.1 | 94.7 | 93.2 | 85.7 | 83.5 | 87.6 | 87.9 | 43.9 | 65.0 | 0.94 |
| rec_1921 | 36,812 | **wtd** | 89.4 | 97.8 | 68.5 | 95.4 | 94.2 | 83.2 | 82.6 | 88.3 | 87.4 | 42.2 | 63.5 | 0.98 |
| rec_2224 | 36,812 | cwe | 97.1 | 96.4 | 86.1 | 97.2 | 98.9 | 86.3 | 88.3 | 95.7 | 93.2 | 65.8 | 76.4 | 0.58 |
| rec_2224 | 36,812 | nocwe | 93.9 | 98.5 | 71.7 | 95.1 | 95.7 | 85.9 | 85.3 | 89.1 | 89.4 | 48.5 | 67.5 | 0.88 |
| rec_2224 | 36,812 | **wtd** | 94.8 | 97.9 | 75.6 | 95.7 | 96.6 | 86.0 | 86.1 | 90.9 | 90.4 | 53.2 | 69.9 | 0.80 |
| yr_A2019 | 6,400 | cwe | 68.1 | 96.0 | 47.4 | 96.7 | 97.0 | 71.3 | 74.9 | 92.2 | 80.5 | 26.2 | 46.2 | 1.52 |
| yr_A2019 | 6,400 | nocwe | 91.7 | 98.1 | 66.6 | 93.3 | 92.0 | 83.2 | 79.4 | 85.7 | 86.2 | 39.1 | 58.7 | 1.11 |
| yr_A2019 | 6,400 | **wtd** | 85.3 | 97.5 | 61.4 | 94.2 | 93.3 | 80.0 | 78.2 | 87.5 | 84.7 | 35.6 | 55.3 | 1.22 |
| yr_A2020 | 6,400 | cwe | 87.5 | 96.2 | 72.6 | 97.0 | 97.6 | 72.7 | 78.2 | 88.5 | 86.3 | 38.8 | 58.7 | 1.07 |
| yr_A2020 | 6,400 | nocwe | 91.9 | 98.1 | 66.0 | 94.4 | 93.2 | 80.2 | 82.1 | 85.5 | 86.4 | 37.9 | 57.8 | 1.10 |
| yr_A2020 | 6,400 | **wtd** | 90.7 | 97.6 | 67.8 | 95.1 | 94.4 | 78.2 | 81.0 | 86.3 | 86.4 | 38.1 | 58.0 | 1.09 |
| yr_A2021 | 6,400 | cwe | 75.6 | 96.0 | 68.4 | 96.3 | 98.1 | 72.5 | 70.3 | 93.1 | 83.8 | 32.6 | 55.0 | 1.30 |
| yr_A2021 | 6,400 | nocwe | 92.2 | 98.2 | 68.8 | 94.9 | 93.8 | 82.9 | 80.4 | 85.9 | 87.1 | 41.9 | 64.3 | 1.02 |
| yr_A2021 | 6,400 | **wtd** | 87.7 | 97.6 | 68.7 | 95.3 | 95.0 | 80.1 | 77.7 | 87.8 | 86.2 | 39.4 | 61.8 | 1.10 |
| yr_A2022 | 6,400 | cwe | 69.1 | 95.9 | 64.0 | 96.5 | 98.8 | 73.0 | 76.8 | 93.2 | 83.4 | 31.1 | 51.5 | 1.37 |
| yr_A2022 | 6,400 | nocwe | 92.8 | 97.6 | 67.1 | 93.7 | 94.1 | 83.7 | 83.2 | 85.5 | 87.2 | 42.3 | 62.6 | 1.06 |
| yr_A2022 | 6,400 | **wtd** | 86.4 | 97.1 | 66.3 | 94.5 | 95.4 | 80.8 | 81.5 | 87.6 | 86.2 | 39.3 | 59.6 | 1.14 |
| yr_A2023 | 6,400 | cwe | 76.0 | 96.2 | 66.6 | 97.1 | 99.1 | 73.3 | 78.1 | 92.6 | 84.9 | 35.8 | 57.8 | 1.17 |
| yr_A2023 | 6,400 | nocwe | 93.0 | 98.2 | 70.2 | 94.4 | 95.0 | 83.3 | 83.7 | 86.7 | 88.1 | 45.6 | 65.2 | 0.95 |
| yr_A2023 | 6,400 | **wtd** | 88.4 | 97.7 | 69.2 | 95.1 | 96.1 | 80.6 | 82.2 | 88.3 | 87.2 | 43.0 | 63.2 | 1.01 |
| yr_A2024 | 6,400 | cwe | 96.3 | 96.0 | 84.3 | 96.6 | 98.9 | 85.3 | 87.4 | 94.9 | 92.5 | 63.6 | 74.8 | 0.61 |
| yr_A2024 | 6,400 | nocwe | 93.5 | 97.5 | 68.5 | 94.4 | 95.8 | 83.7 | 83.4 | 84.5 | 87.7 | 42.8 | 63.1 | 1.00 |
| yr_A2024 | 6,400 | **wtd** | 94.3 | 97.1 | 72.8 | 95.0 | 96.6 | 84.1 | 84.5 | 87.3 | 89.0 | 48.4 | 66.3 | 0.90 |
| yr_B2023 | 6,400 | cwe | 50.9 | 96.1 | 64.7 | 96.9 | 98.8 | 73.3 | 71.4 | 89.0 | 80.1 | 25.1 | 48.7 | 1.49 |
| yr_B2023 | 6,400 | nocwe | 92.6 | 97.2 | 67.6 | 94.1 | 95.2 | 83.9 | 82.5 | 86.5 | 87.5 | 42.6 | 62.2 | 1.01 |
| yr_B2023 | 6,400 | **wtd** | 81.3 | 96.9 | 66.8 | 94.9 | 96.2 | 81.0 | 79.5 | 87.2 | 85.5 | 37.9 | 58.6 | 1.14 |
| yr_B2024 | 6,400 | cwe | 67.1 | 96.4 | 71.6 | 97.4 | 98.9 | 64.6 | 75.0 | 91.3 | 82.8 | 30.2 | 49.6 | 1.41 |
| yr_B2024 | 6,400 | nocwe | 92.3 | 98.3 | 69.3 | 94.7 | 95.3 | 83.4 | 82.5 | 85.5 | 87.7 | 44.0 | 64.1 | 0.97 |
| yr_B2024 | 6,400 | **wtd** | 85.5 | 97.8 | 69.9 | 95.4 | 96.3 | 78.3 | 80.5 | 87.1 | 86.3 | 40.3 | 60.2 | 1.09 |
| yr_C2025 | 6,400 | cwe | 97.4 | 96.8 | 88.3 | 97.0 | 99.0 | 88.9 | 89.6 | 94.5 | 93.9 | 71.2 | 80.7 | 0.48 |
| yr_C2025 | 6,400 | nocwe | 92.5 | 98.0 | 67.0 | 92.8 | 93.8 | 82.0 | 82.1 | 83.7 | 86.5 | 42.5 | 60.3 | 1.04 |
| yr_C2025 | 6,400 | **wtd** | 93.8 | 97.7 | 72.8 | 93.9 | 95.2 | 83.9 | 84.1 | 86.6 | 88.5 | 50.2 | 65.8 | 0.89 |
| yr_D2025 | 6,400 | cwe | 56.6 | 96.6 | 52.6 | 97.5 | 99.2 | 74.5 | 78.2 | 89.6 | 80.6 | 28.4 | 49.7 | 1.47 |
| yr_D2025 | 6,400 | nocwe | 95.1 | 97.6 | 80.0 | 95.4 | 96.5 | 86.3 | 85.6 | 89.1 | 90.7 | 56.3 | 73.6 | 0.79 |
| yr_D2025 | 6,400 | **wtd** | 84.7 | 97.3 | 72.6 | 96.0 | 97.2 | 83.1 | 83.6 | 89.2 | 88.0 | 48.8 | 67.1 | 0.97 |
| plus_C | 96,211 | cwe | 98.1 | 97.0 | 88.3 | 97.4 | 99.3 | 87.8 | 89.3 | 95.4 | 94.1 | 70.0 | 80.3 | 0.50 |
| plus_C | 96,211 | nocwe | 94.7 | 98.6 | 73.0 | 95.8 | 96.6 | 88.6 | 86.8 | 89.7 | 90.5 | 52.4 | 69.9 | 0.80 |
| plus_C | 96,211 | **wtd** | 95.6 | 98.2 | 77.1 | 96.2 | 97.3 | 88.4 | 87.5 | 91.2 | 91.4 | 57.2 | 72.7 | 0.72 |
| mix_A_40k | 40,000 | cwe | 97.3 | 96.4 | 84.3 | 97.1 | 98.9 | 86.0 | 86.9 | 95.4 | 92.8 | 62.7 | 74.9 | 0.62 |
| mix_A_40k | 40,000 | nocwe | 94.2 | 98.5 | 70.1 | 95.4 | 96.1 | 86.4 | 85.8 | 88.6 | 89.4 | 48.1 | 68.3 | 0.87 |
| mix_A_40k | 40,000 | **wtd** | 95.0 | 97.9 | 73.9 | 95.9 | 96.9 | 86.3 | 86.1 | 90.4 | 90.3 | 52.0 | 70.1 | 0.80 |
| mix_AB_40k | 40,000 | cwe | 97.5 | 96.5 | 85.5 | 97.2 | 99.0 | 86.5 | 87.5 | 95.0 | 93.1 | 64.2 | 76.1 | 0.59 |
| mix_AB_40k | 40,000 | nocwe | 94.3 | 98.6 | 72.3 | 94.7 | 96.3 | 86.3 | 86.3 | 88.5 | 89.7 | 49.6 | 68.1 | 0.87 |
| mix_AB_40k | 40,000 | **wtd** | 95.2 | 98.0 | 75.9 | 95.4 | 97.0 | 86.4 | 86.6 | 90.3 | 90.6 | 53.5 | 70.3 | 0.79 |
| mix_ABCD_40k | 40,000 | cwe | 97.6 | 97.0 | 88.3 | 97.3 | 99.2 | 87.2 | 88.2 | 95.4 | 93.8 | 67.6 | 78.9 | 0.53 |
| mix_ABCD_40k | 40,000 | nocwe | 95.0 | 98.6 | 75.6 | 95.3 | 96.4 | 87.2 | 86.5 | 90.1 | 90.6 | 54.0 | 71.5 | 0.78 |
| mix_ABCD_40k | 40,000 | **wtd** | 95.7 | 98.2 | 79.0 | 95.8 | 97.2 | 87.2 | 87.0 | 91.5 | 91.4 | 57.7 | 73.5 | 0.71 |
| mix_AB_full | 107,071 | cwe | 97.6 | 96.7 | 85.0 | 97.3 | 98.9 | 86.8 | 88.1 | 95.4 | 93.2 | 64.4 | 76.7 | 0.58 |
| mix_AB_full | 107,071 | nocwe | 94.3 | 98.6 | 71.0 | 95.9 | 96.4 | 88.0 | 86.6 | 89.5 | 90.0 | 50.1 | 68.6 | 0.84 |
| mix_AB_full | 107,071 | **wtd** | 95.2 | 98.1 | 74.8 | 96.3 | 97.1 | 87.7 | 87.0 | 91.1 | 90.9 | 54.0 | 70.8 | 0.77 |
| mix_ACD_full | 102,620 | cwe | 97.6 | 97.3 | 88.1 | 97.6 | 99.3 | 87.9 | 90.0 | 95.5 | 94.2 | 70.4 | 79.8 | 0.50 |
| mix_ACD_full | 102,620 | nocwe | 95.1 | 98.6 | 79.6 | 96.1 | 96.7 | 88.7 | 88.2 | 89.9 | 91.6 | 58.0 | 73.5 | 0.73 |
| mix_ACD_full | 102,620 | **wtd** | 95.8 | 98.2 | 81.9 | 96.5 | 97.4 | 88.5 | 88.7 | 91.4 | 92.3 | 61.3 | 75.2 | 0.67 |
| mix_ABCD_full | 120,751 | cwe | 97.3 | 97.2 | 88.6 | 97.7 | 99.3 | 88.5 | 89.3 | 95.5 | 94.2 | 69.6 | 79.3 | 0.50 |
| mix_ABCD_full | 120,751 | nocwe | 95.0 | 98.5 | 78.7 | 96.2 | 96.8 | 89.3 | 88.6 | 90.1 | 91.6 | 58.0 | 74.0 | 0.70 |
| mix_ABCD_full | 120,751 | **wtd** | 95.6 | 98.1 | 81.4 | 96.6 | 97.5 | 89.1 | 88.8 | 91.6 | 92.3 | 61.1 | 75.4 | 0.65 |
| mix_ABCD_20k | 20,000 | cwe | 97.2 | 96.4 | 87.5 | 97.6 | 99.1 | 85.8 | 86.8 | 94.9 | 93.2 | 65.4 | 77.6 | 0.57 |
| mix_ABCD_20k | 20,000 | nocwe | 94.6 | 98.5 | 76.2 | 94.9 | 96.4 | 85.8 | 86.6 | 88.6 | 90.2 | 52.5 | 70.2 | 0.84 |
| mix_ABCD_20k | 20,000 | **wtd** | 95.3 | 97.9 | 79.3 | 95.6 | 97.1 | 85.8 | 86.7 | 90.3 | 91.0 | 56.0 | 72.2 | 0.76 |
| newest_20k | 20,000 | cwe | 97.7 | 97.4 | 88.7 | 98.3 | 99.3 | 89.0 | 89.6 | 95.3 | 94.4 | 72.2 | 81.5 | 0.45 |
| newest_20k | 20,000 | nocwe | 95.7 | 98.3 | 80.2 | 95.3 | 96.3 | 85.9 | 87.4 | 89.5 | 91.1 | 57.5 | 73.0 | 0.75 |
| newest_20k | 20,000 | **wtd** | 96.2 | 98.1 | 82.5 | 96.1 | 97.1 | 86.7 | 88.0 | 91.1 | 92.0 | 61.5 | 75.3 | 0.67 |
| newest_40k | 40,000 | cwe | 97.8 | 97.2 | 88.5 | 97.9 | 99.3 | 89.2 | 89.5 | 95.7 | 94.4 | 72.5 | 81.3 | 0.45 |
| newest_40k | 40,000 | nocwe | 95.5 | 98.5 | 80.1 | 95.9 | 96.8 | 88.3 | 87.5 | 89.6 | 91.5 | 58.6 | 74.7 | 0.72 |
| newest_40k | 40,000 | **wtd** | 96.1 | 98.1 | 82.4 | 96.4 | 97.5 | 88.5 | 88.0 | 91.2 | 92.3 | 62.4 | 76.5 | 0.65 |
| fwd_C25H1 | 4,365 | cwe | 96.5 | 96.5 | 86.8 | 96.8 | 99.1 | 87.3 | 88.0 | 94.7 | 93.2 | 67.4 | 78.5 | 0.56 |
| fwd_C25H1 | 4,365 | nocwe | 91.7 | 97.6 | 66.9 | 92.1 | 93.6 | 80.8 | 81.7 | 82.0 | 85.8 | 39.3 | 59.6 | 1.10 |
| fwd_C25H1 | 4,365 | **wtd** | 93.0 | 97.3 | 72.3 | 93.4 | 95.1 | 82.6 | 83.4 | 85.4 | 87.8 | 46.9 | 64.7 | 0.95 |
| fwd_A24n | 4,365 | cwe | 95.7 | 96.4 | 84.3 | 97.3 | 98.9 | 86.5 | 87.2 | 94.5 | 92.6 | 63.1 | 74.9 | 0.61 |
| fwd_A24n | 4,365 | nocwe | 93.2 | 98.3 | 69.9 | 94.7 | 94.6 | 82.5 | 82.4 | 84.9 | 87.6 | 44.2 | 63.9 | 0.97 |
| fwd_A24n | 4,365 | **wtd** | 93.9 | 97.8 | 73.8 | 95.4 | 95.8 | 83.6 | 83.7 | 87.5 | 88.9 | 49.3 | 66.9 | 0.88 |
| fwd_D25H1 | 2,696 | cwe | 52.6 | 96.1 | 64.4 | 96.8 | 99.0 | 64.9 | 65.0 | 84.4 | 77.9 | 24.1 | 44.5 | 1.73 |
| fwd_D25H1 | 2,696 | nocwe | 94.0 | 97.8 | 74.9 | 94.3 | 95.5 | 84.1 | 83.1 | 85.9 | 88.7 | 49.2 | 67.1 | 0.91 |
| fwd_D25H1 | 2,696 | **wtd** | 82.8 | 97.3 | 72.1 | 95.0 | 96.4 | 78.9 | 78.2 | 85.5 | 85.8 | 42.4 | 61.0 | 1.13 |
| fwd_B24n | 2,696 | cwe | 47.7 | 96.0 | 72.3 | 97.0 | 98.9 | 61.4 | 73.5 | 87.6 | 79.3 | 23.7 | 46.1 | 1.67 |
| fwd_B24n | 2,696 | nocwe | 91.6 | 97.2 | 68.9 | 94.2 | 93.7 | 81.7 | 80.5 | 83.8 | 86.5 | 42.4 | 61.7 | 1.08 |
| fwd_B24n | 2,696 | **wtd** | 79.7 | 96.9 | 69.8 | 95.0 | 95.1 | 76.2 | 78.6 | 84.8 | 84.5 | 37.4 | 57.5 | 1.24 |
| fwd_CD25H1 | 7,061 | cwe | 97.1 | 96.6 | 87.2 | 97.2 | 99.3 | 87.9 | 88.4 | 94.6 | 93.5 | 68.9 | 79.4 | 0.53 |
| fwd_CD25H1 | 7,061 | nocwe | 94.0 | 97.9 | 74.2 | 94.2 | 95.4 | 84.7 | 84.9 | 86.3 | 88.9 | 49.4 | 65.7 | 0.91 |
| fwd_CD25H1 | 7,061 | **wtd** | 94.8 | 97.5 | 77.7 | 95.0 | 96.5 | 85.6 | 85.8 | 88.5 | 90.2 | 54.7 | 69.4 | 0.81 |
| fwd_AB24n | 7,061 | cwe | 94.2 | 96.3 | 85.1 | 96.9 | 98.8 | 85.5 | 87.3 | 94.8 | 92.4 | 62.8 | 74.8 | 0.62 |
| fwd_AB24n | 7,061 | nocwe | 93.0 | 97.8 | 70.2 | 95.1 | 95.0 | 84.2 | 84.1 | 85.3 | 88.1 | 45.8 | 64.2 | 0.96 |
| fwd_AB24n | 7,061 | **wtd** | 93.3 | 97.4 | 74.2 | 95.6 | 96.0 | 84.6 | 85.0 | 87.9 | 89.2 | 50.4 | 67.1 | 0.87 |
| fwdfull_ACDH1 | 96,001 | cwe | 98.0 | 96.8 | 88.1 | 97.3 | 99.3 | 86.3 | 89.3 | 95.8 | 93.9 | 67.9 | 78.4 | 0.54 |
| fwdfull_ACDH1 | 96,001 | nocwe | 95.1 | 98.6 | 73.9 | 95.5 | 96.4 | 88.6 | 86.9 | 89.2 | 90.5 | 52.8 | 69.6 | 0.79 |
| fwdfull_ACDH1 | 96,001 | **wtd** | 95.9 | 98.1 | 77.7 | 96.0 | 97.2 | 88.0 | 87.5 | 91.0 | 91.4 | 56.9 | 72.0 | 0.73 |
| fwdfull_ABCDH1 | 114,132 | cwe | 98.3 | 96.9 | 87.6 | 97.7 | 99.3 | 86.5 | 88.7 | 95.5 | 93.8 | 67.9 | 78.3 | 0.54 |
| fwdfull_ABCDH1 | 114,132 | nocwe | 94.8 | 98.6 | 74.1 | 95.7 | 96.7 | 88.8 | 87.2 | 89.3 | 90.6 | 53.3 | 70.6 | 0.80 |
| fwdfull_ABCDH1 | 114,132 | **wtd** | 95.7 | 98.1 | 77.7 | 96.2 | 97.4 | 88.2 | 87.6 | 91.0 | 91.5 | 57.2 | 72.7 | 0.73 |
| fwd_uniform20k | 20,000 | cwe | 97.1 | 96.5 | 87.1 | 97.3 | 99.2 | 85.5 | 86.7 | 94.7 | 93.0 | 64.6 | 75.8 | 0.60 |
| fwd_uniform20k | 20,000 | nocwe | 94.7 | 98.5 | 70.9 | 94.3 | 96.3 | 85.0 | 86.3 | 88.1 | 89.3 | 47.4 | 66.3 | 0.91 |
| fwd_uniform20k | 20,000 | **wtd** | 95.3 | 98.0 | 75.3 | 95.1 | 97.1 | 85.1 | 86.4 | 89.9 | 90.3 | 52.0 | 68.9 | 0.83 |
| fwd_newest20k | 20,000 | cwe | 97.1 | 97.0 | 87.8 | 97.5 | 99.3 | 88.6 | 88.8 | 95.5 | 94.0 | 70.1 | 80.3 | 0.49 |
| fwd_newest20k | 20,000 | nocwe | 95.4 | 98.4 | 75.5 | 95.7 | 95.4 | 85.6 | 86.4 | 87.0 | 89.9 | 52.0 | 68.3 | 0.87 |
| fwd_newest20k | 20,000 | **wtd** | 95.9 | 98.0 | 78.8 | 96.2 | 96.5 | 86.4 | 87.0 | 89.3 | 91.0 | 56.9 | 71.5 | 0.77 |
| fwd_newest40k | 40,000 | cwe | 97.3 | 96.8 | 87.6 | 97.9 | 99.3 | 88.3 | 89.1 | 95.6 | 94.0 | 69.9 | 79.6 | 0.51 |
| fwd_newest40k | 40,000 | nocwe | 95.1 | 98.5 | 75.4 | 95.7 | 96.3 | 87.4 | 86.7 | 88.6 | 90.5 | 53.3 | 70.1 | 0.81 |
| fwd_newest40k | 40,000 | **wtd** | 95.7 | 98.0 | 78.7 | 96.3 | 97.1 | 87.6 | 87.3 | 90.5 | 91.4 | 57.8 | 72.7 | 0.73 |

C chosen on valid_gen per metric (AV AC PR UI S C I A):

* `lc_6k`: 4 4 4 16 4 4 16 1 (fit time 8 s, peak RSS 420 MB, max lbfgs iterations 66)
* `lc_12k`: 16 4 1 4 16 4 4 1 (fit time 20 s, peak RSS 479 MB, max lbfgs iterations 77)
* `lc_20k`: 16 4 1 4 16 16 16 1 (fit time 36 s, peak RSS 492 MB, max lbfgs iterations 80)
* `lc_40k`: 4 4 4 4 4 1 1 4 (fit time 55 s, peak RSS 687 MB, max lbfgs iterations 99)
* `lc_full`: 4 4 4 1 4 1 4 4 (fit time 160 s, peak RSS 871 MB, max lbfgs iterations 127)
* `rec_1921`: 4 4 4 4 4 4 1 1 (fit time 60 s, peak RSS 580 MB, max lbfgs iterations 112)
* `rec_2224`: 4 4 1 4 4 1 4 1 (fit time 54 s, peak RSS 665 MB, max lbfgs iterations 89)
* `yr_A2019`: 16 4 16 1 16 16 16 1 (fit time 10 s, peak RSS 450 MB, max lbfgs iterations 66)
* `yr_A2020`: 16 4 4 16 4 16 1 1 (fit time 10 s, peak RSS 450 MB, max lbfgs iterations 64)
* `yr_A2021`: 16 4 16 16 16 16 1 1 (fit time 9 s, peak RSS 450 MB, max lbfgs iterations 62)
* `yr_A2022`: 16 4 1 4 4 4 1 4 (fit time 8 s, peak RSS 450 MB, max lbfgs iterations 57)
* `yr_A2023`: 16 4 16 16 16 16 4 1 (fit time 9 s, peak RSS 450 MB, max lbfgs iterations 71)
* `yr_A2024`: 16 4 1 4 16 4 4 1 (fit time 12 s, peak RSS 450 MB, max lbfgs iterations 59)
* `yr_B2023`: 16 4 4 4 4 16 16 1 (fit time 8 s, peak RSS 450 MB, max lbfgs iterations 55)
* `yr_B2024`: 16 16 4 16 16 16 16 1 (fit time 9 s, peak RSS 450 MB, max lbfgs iterations 59)
* `yr_C2025`: 16 16 4 16 16 16 4 4 (fit time 14 s, peak RSS 450 MB, max lbfgs iterations 63)
* `yr_D2025`: 16 4 16 4 4 16 16 1 (fit time 10 s, peak RSS 450 MB, max lbfgs iterations 67)
* `plus_C`: 4 4 4 1 4 4 4 4 (fit time 186 s, peak RSS 987 MB, max lbfgs iterations 140)
* `mix_A_40k`: 4 4 4 4 4 1 4 1 (fit time 57 s, peak RSS 597 MB, max lbfgs iterations 98)
* `mix_AB_40k`: 4 4 4 1 4 1 4 4 (fit time 64 s, peak RSS 634 MB, max lbfgs iterations 114)
* `mix_ABCD_40k`: 4 4 1 1 4 1 4 4 (fit time 57 s, peak RSS 792 MB, max lbfgs iterations 101)
* `mix_AB_full`: 16 4 4 1 4 4 1 4 (fit time 177 s, peak RSS 1141 MB, max lbfgs iterations 137)
* `mix_ACD_full`: 4 4 4 1 4 1 4 4 (fit time 194 s, peak RSS 1226 MB, max lbfgs iterations 152)
* `mix_ABCD_full`: 4 4 4 1 4 4 4 4 (fit time 212 s, peak RSS 1219 MB, max lbfgs iterations 170)
* `mix_ABCD_20k`: 16 4 4 4 16 1 4 1 (fit time 38 s, peak RSS 607 MB, max lbfgs iterations 119)
* `newest_20k`: 4 4 4 16 4 1 4 1 (fit time 36 s, peak RSS 793 MB, max lbfgs iterations 76)
* `newest_40k`: 4 4 4 4 4 4 4 1 (fit time 85 s, peak RSS 894 MB, max lbfgs iterations 109)
* `fwd_C25H1`: 16 4 16 16 16 4 4 16 (fit time 8 s, peak RSS 489 MB, max lbfgs iterations 50)
* `fwd_A24n`: 4 16 4 16 4 16 4 1 (fit time 7 s, peak RSS 498 MB, max lbfgs iterations 47)
* `fwd_D25H1`: 16 16 16 4 16 16 4 1 (fit time 4 s, peak RSS 498 MB, max lbfgs iterations 50)
* `fwd_B24n`: 16 4 4 16 4 16 16 1 (fit time 4 s, peak RSS 498 MB, max lbfgs iterations 67)
* `fwd_CD25H1`: 4 4 4 4 16 4 4 1 (fit time 13 s, peak RSS 557 MB, max lbfgs iterations 64)
* `fwd_AB24n`: 1 4 1 16 4 4 4 1 (fit time 12 s, peak RSS 567 MB, max lbfgs iterations 56)
* `fwdfull_ACDH1`: 4 4 4 1 4 1 4 4 (fit time 171 s, peak RSS 1140 MB, max lbfgs iterations 135)
* `fwdfull_ABCDH1`: 4 16 1 4 4 1 4 4 (fit time 196 s, peak RSS 1199 MB, max lbfgs iterations 123)
* `fwd_uniform20k`: 16 4 4 1 16 1 4 4 (fit time 37 s, peak RSS 602 MB, max lbfgs iterations 91)
* `fwd_newest20k`: 4 16 4 16 4 4 4 4 (fit time 40 s, peak RSS 777 MB, max lbfgs iterations 96)
* `fwd_newest40k`: 4 4 4 4 4 4 4 1 (fit time 67 s, peak RSS 877 MB, max lbfgs iterations 110)

## Files

* Numbers: `results/analysis/data_experiments.json` (every table above, plus fixed-C variants and CIs).
* Inputs read: `data/processed/{train_pool_records.jsonl.gz, valid.jsonl, valid_gen_records.jsonl, nvd_records.jsonl.gz (pre-2026 only)}`, `data/processed/run3/{train_all.jsonl, valid_cwe_records.jsonl, valid_nocwe_records.jsonl}`, `results/predictions_valid/run2_valid_{cwe,nocwe}.jsonl`. Never read: `test_2026.jsonl`, `test_similarity.jsonl`.

