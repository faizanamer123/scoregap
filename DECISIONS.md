# Decisions

Each entry: what was decided, why, and what evidence it rests on. Newest last.

## D-01 · Keep a dated record (2026-11-25)
Every decision goes here with its evidence; every run and measurement goes in `EXPERIMENT_LOG.md`, including what did not work.

## D-02 · Chronological split by `published` date
Train 2019-01-01 – 2024-12-31, validate 2025, test 2026-01-01 onward. The CVE id year is ignored (a CVE-2025 id published in 2026 is test). Simulates scoring vulnerabilities that did not exist when the model was trained.

## D-03 · NIST labels are identified by `source == "nvd@nist.gov"`, never by `type`
Measured on the 2026 feed (snapshot 2026-11-24): 798 v3.1 entries typed "Primary" come from other organisations and 75 NIST entries are typed "Secondary". Filtering on `type == "Primary"` would mislabel ~6% of "NIST" scores. Vendor scores = entries whose `source` equals the CVE's `sourceIdentifier` (the CNA). CISA's ADP entries (`134c704f-…`) are kept separately and never treated as vendor or NIST.

## D-04 · Descriptions are cleaned identically everywhere (`scoregap.data.textprep`)
Embedded CVSS scores/vectors are stripped (Oracle appends its own vector to every description: 4,725 descriptions in 2026 alone), otherwise the model could copy the answer. Descriptions are cut at 2,000 characters (≈1–3% of records, mostly Linux kernel commit messages). The same function is used for training, every baseline, evaluation and the app.

## D-05 · The test set is drawn first and frozen
2,000 CVEs sampled uniformly (seed 42) from the 14,730 NIST-scored CVEs published in 2026, sorted by id, SHA-256 recorded in `data/processed/split_manifest.json` before any training data was chosen. Weakness type (CWE) is scored only on the 572 test CVEs where NIST assigned one.

## D-06 · Leakage controls on the training pool
Exact duplicates (normalised text) collapsed: 95,831 → 88,962. Any training description with TF-IDF cosine ≥ 0.90 to any test description removed: 15 purged. After purging, the closest training text to a test text has cosine 0.88 (median 0.17).

## D-07 · Training targets
Training requires both a NIST v3.1 vector and a NIST CWE. Target CWE = first real CWE NIST listed (pseudo-values `NVD-CWE-noinfo` / `NVD-CWE-Other` kept when they are all NIST gave). Evaluation counts a CWE as correct if it matches any CWE NIST listed (also reported: first-listed only).

## D-08 · One prompt for every language-model condition (`scoregap.prompts`)
Base zero-shot, base few-shot and fine-tuned models all get the same system prompt (it states the output format and the allowed letters), so differences come from the weights. Thinking mode is off for all of them.

## D-09 · Train on the Mac with MLX first; Colab notebook kept as the documented alternative (superseded by D-10)
The connected Colab runtime has no GPU, Kaggle is not authenticated, and there is no Hugging Face/GitHub credential to move data or models between Colab and the laptop. The starter repo ships an Apple Silicon (MLX) path, so training locally on the M1 Pro removes every external dependency. Final decision after a throughput benchmark — see EXPERIMENT_LOG.

## D-10 · The shipped model is Colab run 2 (Unsloth QLoRA, T4), not the MLX checkpoint (2026-11-25)
A Colab T4 became available. One epoch over 20,000 training examples with LoRA on all 28 layers and all seven projection matrices took 67 minutes there, compared with an estimated >10 h on the M1 Pro for 12k examples. The MLX step-500 checkpoint (6,400 examples seen with 16 layers) is kept only as a fallback. The 20k training file is the first 20,000 rows of the shuffled training pool, which is a superset of the 12k sample used by the TF-IDF baseline. The test set, validation set, prompt and template are unchanged. Unsloth dropped 134 of the 20,000 rows (19,866 used); `run.json` records the count. Details are in EXPERIMENT_LOG E-09.

## D-11 · Merge in full precision on the laptop; accept the tied-embedding GGUF layout
The adapter was trained against a 4-bit base on Colab, but it is merged into the pinned bf16 base on the Mac (`scripts/merge_peft_adapter.py`) and converted with the same llama.cpp build as the base control. The base checkpoint carries an explicit `lm_head` tensor, and the merged checkpoint does not (`tie_word_embeddings: true`). So the base GGUF has `token_embd` Q4_K plus `output` Q6_K, while the tuned GGUF has a single Q6_K `token_embd` that serves both roles. Both are Q4_K_M files with the same template and tokenizer. We did not re-run the base baselines to equalize this layout difference, because the output projection is Q6_K in both files.


## D-12 · Run 3 trains on every NIST-scored CVE, not only those with a NIST CWE (2026-11-25)
`splits.py` required a NIST CWE for training and validation rows. Since 2023 NIST often scores a CVE but leaves the CWE to the CNA. NIST-scored CVEs without a NIST CWE number 7,041 in 2023, 7,081 in 2024 and 7,889 in 2025, and they make up 73% of the 2026 test population (10,733 of 14,730). So runs 1–2 trained on a subset that does not look like the test set.

Run 3 uses `data/processed/run3/train_all.jsonl` (`python -m scoregap.data.build_run3`): 120,751 rows.
- A: the old pool, 88,940 rows.
- B: 2019–2024 without NIST CWE, 18,131 rows.
- C: 2025 with NIST CWE, minus validation, 7,271 rows.
- D: 2025 without NIST CWE, minus the new slice, 6,409 rows.

The vector label is always NIST's own. The CWE target for B/D rows is the CNA's CWE when it gave one (what NVD displays; 23,267 rows), else `NVD-CWE-noinfo` (1,273 rows). CWE is still scored only against NIST's CWE.

The new rows went through the same leakage controls as before:
- No test or validation ids.
- No exact duplicates.
- Cosine ≥ 0.90 purge against test **and** all validation slices; validation is also purged, so it stays an honest proxy.
- In total, 1,910 exact duplicates and 366 near-duplicates were removed.

New validation slice `valid_nocwe` (1,000 2025 CVEs with no NIST CWE, seed 42). Runs are compared on both slices and on the test-mix weighting 0.27 × cwe + 0.73 × nocwe. The test set is not used to choose between runs.

## D-13 · Run 3: two recipes in parallel on Kaggle T4 x2, chosen on validation (2026-11-25)
Config: `configs/run3.json`. Notebook: `notebooks/train_scoregap_run3_kaggle.ipynb`, generated by `scripts/make_kaggle_notebook.py` from `scripts/train_unsloth.py`.

**R3-A, GPU 0 (primary):** Qwen3-1.7B (same revision) with 16-bit LoRA instead of QLoRA, on all 120,751 rows.
- r16/alpha 32 on all 7 projections, lr 2e-4 cosine, 1 epoch, batch 8, max_seq 1536, 10.5 h budget.
- 16-bit LoRA is reported as slightly more accurate than QLoRA, and it removes the mismatch of training against a 4-bit base and merging into bf16.
- Fallback if it crashes within 90 min: the run-2 recipe (4-bit) on the same data.

**R3-B, GPU 1 (challenger):** Qwen3-4B @ `1cfa9a7208912126459214e8b04321603b3df60c` (hybrid thinking template, not gated; checked), QLoRA, 50k rows.
- The 50k rows are sources B, C and D first (31,811), then 18,189 of A, because the newer and no-NIST-CWE rows look most like the test population.
- Fallback: batch 4 × accum 2, max_seq 1024.

**Why max_seq 1536:** 1,218 rows (539 of them 2025 kernel CVEs) are longer than 1,024 tokens and were silently dropped at 1024. Only 68 rows are longer than 1,536, and none are longer than 2,048.

**Unchanged on purpose:**
- 1 epoch. Two epochs over 120k rows would not fit a 12 h session.
- Rank, alpha and learning rate. The evidence says the LoRA lr is insensitive to rank, and all-layer LoRA is already used.
- No retrieval-augmented fine-tuning. Prompts would be 4–6× longer, inference 4.3× slower, and test CVEs have few close neighbours (median nearest-neighbour cosine 0.17).
- Unsloth is pinned to 2026.11.11, the version run 2 used.

**Selection:**
- Score each candidate GGUF on valid_cwe + valid_nocwe and compare test-mix-weighted exact-vector accuracy against run 2's 57.4%.
- Adopt 4B only if it beats the best 1.7B by ≥ 2 points, because of its 2.3× slower inference and 2.5 GB file.
- Run the winner on the frozen test set once.
- Run 2 stays shipped if nothing beats it.

**Safety:**
- A wall-clock budget stops a run cleanly before Kaggle's 12 h limit.
- The adapter is exported at every checkpoint.
- The answer-masking assertion runs before training.
- Data sha256s are verified in the notebook.
- The launcher and fallback logic were simulated locally with a failing dummy run, and the data selection of both configs was checked locally.

## D-14 · Run 3 revised after E-14: newest data first, three candidates, selection rule fixed before training (2026-11-25 20:40 PKT)
This replaces D-13's data choices. Model, LoRA and safety settings are unchanged. `configs/run3.json`:
- **GPU 0 · R3-A:** Qwen3-1.7B, 16-bit LoRA, newest 80k rows (2022–2025: 2025 13,680 · 2024 21,943 · 2023 24,436 · 2022 19,941).
  - Fallback if it crashes in its first 90 min: the same with 4-bit (R3-C).
  - Then on the same GPU: **R3-D**, newest 40k (2025 + 2024 + 4,377 of 2023), the top recommendation of the data experiments (E-14).
- **GPU 1 · R3-B:** Qwen3-4B QLoRA, newest 50k (2025 + 2024 + 14,377 of 2023). Fallback: batch 4 × accum 2, max_seq 1024.
- **Shared settings:** budgets of 10 h per GPU; the session ends at most about 10.5 h after start, against Kaggle's 12 h limit. CNA CWE targets are kept for rows without a NIST CWE; CWE accuracy against NIST is watched on valid_cwe.

**Selection rule, written before any run-3 result exists:**
1. The metric is test-mix-weighted exact-vector accuracy on valid_cwe + valid_nocwe, from each candidate's Q4_K_M GGUF on the Mac.
2. **1.7B runs:** take the better of R3-A (or R3-C) and R3-D. If they are within 1.5 points, prefer the one trained on more data, because a 2025-heavy training set inflates 2025 validation (E-14).
3. **4B:** R3-B replaces it only if it is at least 2.0 points better. It is 2.3× slower on the laptop, and its file is 2.5 GB instead of 1.1 GB.
4. **Run 2:** the choice must beat run 2's 57.4% on validation; otherwise run 2 stays shipped.
5. **Test:** the chosen run is scored on the frozen test set once. Run 2's and run 3's test numbers are both reported, against TF-IDF trained on the same rows as the shipped run.

## D-15 · Run 3 relaunched as a committed version, trimmed to finish the same evening (2026-11-26 15:00 PKT)
After E-16 the plan keeps the two candidates that test different things. Both should end about 5 h after launch, using the measured throughput:
- **R3-A:** unchanged. 1.7B, 16-bit LoRA, newest 80k rows.
- **R3-B:** Qwen3-4B QLoRA on the newest **30k** rows (2025 13,680 + 2024 16,320), down from 50k.
- **R3-D** (1.7B, newest 40k) is **dropped**. It would add about 2.4 h, and it is the least distinct candidate, because R3-A already trains on newest-first data.

The selection rule in D-14 is otherwise unchanged:
- The 4B must beat R3-A by at least 2.0 points (test-mix-weighted exact vector on validation).
- The winner must beat run 2's 57.4%.
- The test set is used once.

The notebook header now says to start it only with **Save Version → Save & Run All (Commit)**. The first config is kept as `configs/run3_v1_lost_session.json`.

## D-16 · R3-A is the shipped model, chosen by the D-14/D-15 rule (2026-11-26 23:30 PKT)
Validation results (E-19), test-mix-weighted exact vector: **R3-A 64.0%**, R3-B 64.1%, run 2 57.4%.
- **4B vs 1.7B:** R3-B is +0.1 points (paired 95% CI −1.4 to +1.6), short of the 2.0-point bar. It also runs 2.1× slower on the M1 Pro (1.17 vs 2.48 rows/s on valid_nocwe), and its file is 2.5 GB instead of 1.1 GB.
- **R3-A vs run 2:** +6.7 points (95% CI +5.0 to +8.4). This clears the bar, so R3-A replaces run 2.
- **Next:** R3-A is scored once on the frozen 2026 test set (`scripts/run_r3a_test.sh`), with greedy and grammar-constrained decoding as for run 2. Run 2's test numbers stay in the report.
- **Caveat:** the 4B saw 30k rows against R3-A's 80k, so this does not show that a 4B trained on 80k rows would not win. That run would take about 13 h on a T4, so it was out of reach before the deadline.
- **File names (2026-11-27):** the shipped R3-A GGUF is now also `models/gguf/scoregap-1.7b-q4_k_m.gguf` (a hard link to `scoregap-1.7b-r3a-q4_k_m.gguf`). That is the app's default path and the published file name. Run 2's file was renamed to `scoregap-1.7b-run2-q4_k_m.gguf` (sha256 `bd3a0226f78005fd…`); earlier `.meta.json` files still show its old path, but its hash identifies it.
