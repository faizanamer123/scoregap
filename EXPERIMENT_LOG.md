# Experiment log

Times are PKT. Every number here comes from a command whose output is saved in `results/` or `data/processed/`.

## E-01 · Data snapshot (2026-11-25 01:00)
- NVD JSON 2.0 yearly feeds 2019–2026 downloaded; SHA-256 of each uncompressed feed verified against NIST's `.meta` file. Feed modification dates 2026-11-20 … 2026-11-24. Manifest: `data/raw/manifest.json`.
- `python -m scoregap.data.preprocess` → 292,695 non-rejected CVE records with English descriptions (`data/processed/preprocess_stats.json`).
- CVSS text stripped from descriptions: 4,907 in the 2026 feed (4,725 Oracle), 300–800 per earlier year.

## E-02 · Label provenance check (2026 feed)
- v3.1 entries by source: NIST 12,999 (12,924 typed Primary, 75 typed Secondary); CNA/other 64,708 (798 typed Primary); CISA ADP 14,877.
- No CVE has more than one NIST v3.1 entry.
- NIST-assigned CWE on 5,835 of the 12,999 NIST-scored 2026 CVEs; 1,885 of those are `NVD-CWE-noinfo`.

## E-03 · Splits (2026-11-25 01:55, `python -m scoregap.data.splits`, seed 42)
- Pools: train 95,831 · valid 8,807 · test 14,730.
- Frozen test: 2,000 CVEs (sha256 `92727f6b5358302f…`, full hash in `split_manifest.json`); 923 also have a vendor (CNA) vector; 572 have a NIST CWE; 1 WordPress.
- Train pool after exact de-duplication 88,962; after purging near-duplicates of test (cosine ≥ 0.90) 88,947 (15 purged).
- Test-to-train max cosine similarity: median 0.17, p90 0.43, p99 0.73, max 0.88.
- Samples: train 12,000 · valid 1,000 (loss) · valid_gen 300 (prompt selection).

## E-04 · CVSS calculator verification
- 398 unit tests pass (re-run: 398 passed).
- All 2,592 possible base vectors: score and severity identical to Red Hat `cvss` 3.6.
- 352,610 NVD v3.1 entries (2019–2026): 0 mismatches in score, severity, impact, exploitability. NVD reports negative raw Impact as 0.0; the calculator does the same. Output: `results/calculator_verification.json`.

## E-05 · Base model files
- `Qwen/Qwen3-1.7B` @ `70d244cc86ccca08cf5af4e1e306ecf908b1ad5e`; non-thinking prefix added to the chat template (same edit as the starter repo's `configure_chat.py`).
- GGUF: llama.cpp build 12359 (commit b1b770d90), `convert_hf_to_gguf.py` → F16 → `llama-quantize Q4_K_M` → `models/gguf/base-1.7b-q4_k_m.gguf` (1,282,439,584 bytes). Embedded chat template starts with `{% set enable_thinking = false %}`.
- MLX 4-bit base for training: 4.501 bits per weight, 934 MB.

## E-06 · MLX throughput benchmark (M1 Pro 16 GB)
- batch 8, all 28 layers, no gradient checkpointing → Metal out-of-memory.
- batch 8, all 28 layers, gradient checkpointing: 30 steps in 758 s (~25 s/step; a CPU-heavy baseline was running at the same time). Validation loss 1.526 → 0.182 after 30 steps (240 examples).
- Conclusion: a full epoch over 12k examples would take >10 h; run 1 uses 16 LoRA layers and 800 steps.

## E-07 · Training run 1
- Attempt 1 (02:24): LoRA r16, scale 2.0, last 16 layers, batch 8, 800 steps, lr 2e-4 cosine to 1e-5 with 40 warm-up steps, prompt masked, seed 42. ~19 s/step. Train loss 0.887 (step 10) → 0.168 (step 50). Crashed at step 54 with a Metal out-of-memory error (a batch of long descriptions; a llama-server test was also on the GPU). Log: `results/train_1.7b_r1_attempt1_oom.log`.
- Attempt 2 (02:45, running): same recipe with micro-batch 4 × 2 gradient-accumulation steps (effective batch 8), 1,600 micro-batches = 800 updates = 6,400 examples. Config `configs/run_1.7b_r1.yaml`, log `results/train_1.7b_r1.log`.

## E-08 · Classical baselines on the frozen test set (2026-11-25 03:10, `scoregap.baselines.classical`, `scoregap.evaluation.evaluate`)
Validation (2025) accuracy chosen C per classifier; 12k-sample TF-IDF valid accuracy: AV .960, AC .964, PR .852, UI .967, S .990, C .853, I .869, A .948, CWE .723.

| System (n=2,000 unless noted) | Severity band | Exact vector | Mean per-metric | Score MAE | CWE (n=572) |
| --- | --- | --- | --- | --- | --- |
| majority (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`, `NVD-CWE-noinfo`) | 14.5% | 9.9% | 65.9% | 2.77 | 31.5% |
| TF-IDF + LR, 12k training sample | 60.9% | 41.0% | 86.2% | 1.04 | 64.5% |
| vendor (CNA) vector, n=923 | 43.3% | 6.7% | 77.9% | 1.53 | 9.8% |

On the 923 rows the vendor also scored: TF-IDF severity 57.5% vs vendor 43.3%. Linux kernel CVEs (n=319) are very formulaic (TF-IDF severity 85.3%).
The first TF-IDF "pool" run (89k rows) was stopped after 55 min (single-threaded multi-class CWE model); re-run with parallel fits, rare CWEs (<20 examples) folded into one bucket, max_iter 500.
- Attempt 2 stopped at step ~500 of 1,600 (09:31) after Colab T4 run 2 (20k examples, all layers) started; checkpoint models/mlx/run_1.7b_r1/0000500_adapters.safetensors kept as fallback. Train loss ~0.10–0.11 at steps 300–500. Overnight it ran at ~68 s/step for ~5.5 h because a parallel TF-IDF job exhausted RAM (26.9 GB swap); speed returned to ~6 s/step after that job was stopped.

## E-09 · Training run 2: Colab T4, Unsloth QLoRA (2026-11-25, finished 13:07 UTC)
- Notebook `notebooks/train_scoregap.ipynb`; data `data/processed/colab/train.jsonl` (20,000 rows, sha256 `12fcb0cec13650aa…`) and `valid.jsonl` (1,000 rows, `94c35b9c3da8411d…`). The hashes were verified in the notebook and recorded in `run.json`.
- `Qwen/Qwen3-1.7B` @ `70d244cc…` loaded in 4-bit (`use_exact_model_name=True`). LoRA r16, alpha 32, dropout 0 on q/k/v/o/gate/up/down in all layers. lr 2e-4 cosine with 3% warm-up, batch 8, 1 epoch, max_seq 1024, adamw_8bit, seed 42. Loss only on the assistant answer (`train_on_responses_only`, checked by assertion).
- Unsloth 2026.11.11, torch 2.14.1+cu130, transformers 4.57.6, trl 0.22.2, peft 0.21.2. Tesla T4, peak VRAM 4.74 GB.
- 19,866 rows used (134 dropped by the trainer); 2,484 steps; 4,019 s (67 min); 4.9 samples/s.
- Train loss 0.436 (step 25) → 0.104 (275) → 0.071 (1,025) → 0.057 (2,475). Epoch mean 0.084.
- Validation loss (2025 set, 1,000 rows): 0.0681 (step 500) → 0.0552 (1,000) → 0.0534 (1,500) → 0.0484 (2,000). It was still falling, with no sign of overfitting.
- Adapter: `models/adapters/colab_run2/` (68.5 MB zip in ~/Downloads; not committed).

## E-10 · Tuned GGUF export (2026-11-25 18:11 PKT, `scripts/export_gguf.sh --peft models/adapters/colab_run2 scoregap-1.7b`)
- bf16 merge on CPU, then llama.cpp b12359 convert → F16 → Q4_K_M, 73 s in total.
- `models/gguf/scoregap-1.7b-q4_k_m.gguf`: 1,107,408,832 bytes, sha256 `bd3a0226f78005fdccdd261e1ac38cea15a00e0140a0fbc521fab431a97c8ab3`. It has 310 tensors; the base has 311 because of the separate `output.weight` (see D-11). The embedded template starts with `{% set enable_thinking = false %}`.
- Smoke test: `scoregap --cve CVE-2026-24883 --json` gave `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`, against NVD's `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H`. Six of eight metrics are correct, and the lowest confidence was on AV (0.69).


## E-11 · Fine-tuned model on the frozen test set (2026-11-25 18:35 PKT, `scripts/run_tuned_eval.sh`, `scoregap.evaluation.evaluate`)
Same prompt, template, greedy decoding, parser and llama.cpp build as the base conditions. No grammar (`tuned`). It ran at 2.4 rows/s with 8 parallel slots on the M1 Pro (835 s for 2,000 rows).

| System (n=2,000) | Valid | Mean per-metric | Exact vector | Severity band | Score MAE | CWE (n=572) |
| --- | --- | --- | --- | --- | --- | --- |
| base zero-shot | 63.7% | 39.0% | 2.4% | 23.6% | 1.55 | 1.9% |
| base static few-shot k=4 | 100% | 70.8% | 9.9% | 29.6% | 1.75 | 18.9% |
| TF-IDF + LR, 12k | 100% | 86.2% | 41.0% | 60.9% | 1.04 | 64.5% |
| vendor (CNA), n=923 | 100% | 77.9% | 6.7% | 43.3% | 1.53 | 9.8% |
| **ScoreGap (tuned)** | **100%** | **87.4%** [86.7–88.1] | **49.4%** [47.1–51.5] | **66.4%** [64.2–68.4] | **0.90** | 57.9% |

Paired bootstrap, tuned minus TF-IDF-12k: exact vector +8.4 pts (95% CI 6.5–10.3), severity +5.5 (3.4–7.7), mean per-metric +1.2 (0.7–1.8). Tuned minus base few-shot: exact +39.5 (37.2–41.8), severity +36.8 (34.0–39.5). On the 923 rows the vendor also scored, the tuned severity band matches NIST 63.8% of the time, against 43.3% for the vendor's own vector.
Per metric, tuned vs TF-IDF: better on AV, AC, PR, UI, C and I; worse on S (92.2 vs 93.0) and A (81.3 vs 84.8). On Linux kernel CVEs (n=319) the two tie on severity (85.0 vs 85.3).
CWE: the tuned model is better when NIST named a real CWE (67.4% vs 60.3%, n=380) and much worse when NIST used `NVD-CWE-noinfo`/`Other` (39.1% vs 72.9%, n=192). TF-IDF predicts `NVD-CWE-noinfo` 241 times; the tuned model predicts it 106 times and names a concrete CWE on 114 pseudo-labelled rows.
Fairness caveat: the tuned model saw 20k training rows and TF-IDF-12k saw 12k. A TF-IDF trained on the same 20k is queued (`tfidf_train20k`).

## E-12 · Remaining baselines on the frozen test set (2026-11-25 19:50 PKT)
| System (n=2,000) | Valid | Mean per-metric | Exact vector | Severity band | Rows/s (M1 Pro, 8 slots) |
| --- | --- | --- | --- | --- | --- |
| base + retrieval few-shot (8 most similar training CVEs with their NIST vectors) | 97.9% | 77.6% | 27.0% | 49.2% | 0.52 |
| TF-IDF + LR on the same 20k rows as the fine-tune | 100% | 86.7% | 42.4% | 61.8% | — |
| tuned, grammar-constrained decoding (the app/CLI default) | 100% | 87.4% | 49.4% | 66.5% | 2.4 |
| tuned, unconstrained | 100% | 87.4% | 49.4% | 66.4% | 2.4 |

Paired bootstrap, tuned minus each baseline:
- vs base retrieval few-shot: exact vector +22.4 pts (95% CI 20.1–24.7), severity +17.2 (14.7–19.9). The tuned model is also 4.6x faster, because it needs no examples in the prompt.
- vs TF-IDF on the same 20k rows: exact vector +7.0 (5.0–8.9), severity +4.6 (2.5–6.7), mean per-metric +0.8 (0.2–1.3).

The grammar changes nothing measurable (+0.0 pts exact), because the tuned model already produces valid JSON 100% of the time.

## E-13 · Run 2 on the two 2025 validation slices (2026-11-25 ~20:30 PKT, `scripts/run_valid_eval.sh`, `scripts/score_valid.py`)
| Slice | n | Exact vector | Severity band | Mean per-metric | Valid |
| --- | --- | --- | --- | --- | --- |
| valid_cwe (NIST also gave a CWE; the only kind runs 1–2 trained on) | 1,027 | 68.1% | 77.2% | 93.2% | 100% |
| valid_nocwe (no NIST CWE; 73% of the 2026 test population) | 1,000 | 53.4% | 70.7% | 90.0% | 100% |
| test-mix weighting (0.27 / 0.73) | — | 57.4% | 72.5% | 90.9% | — |

- Run 2 is 14.7 points worse (exact vector) on the kind of CVE it never saw in training. That kind dominates the test set, which supports D-12.
- Validation (2025) accuracy is well above test (2026) accuracy (57.4% mix vs 49.4%). This suggests drift over time, which adding 2025 training rows (sources C and D) should reduce.
- These numbers are the bar run 3 must clear on validation before it touches the test set.

## E-14 · Data experiments with a TF-IDF + LR proxy on 2025 validation (2026-11-25 evening)
Full tables: `results/analysis/data_experiments.md` / `.json`. The test set was never read. Numbers are test-mix-weighted exact-vector accuracy over valid_cwe + valid_nocwe, with paired-bootstrap 95% CIs. "Forward-valid" means training on rows published before 2025-07-01 and scoring only the H2-2025 validation rows, which mimics training through 2025 and testing on 2026.

| Lever | Plain validation | Forward-valid |
| --- | --- | --- |
| More uniform 2019–24 data (6k→89k) | about +1.5 pts per doubling; 89k vs 20k +3.2 [1.6, 5.0] | +4.0 [1.8, 6.2] |
| Recency at equal size (36.8k): 2022–24 vs 2019–21 | +10.9 [9.1, 12.8] | — |
| Newest 40k vs a random 40k | +4.7 [2.8, 6.6] | +4.2 [1.7, 6.7]; vs run 2's 20k rows +5.4 [2.7, 7.9] |
| Adding the 2025 rows to the full pool | +6.9 [5.1, 8.8] | +0.5 [−1.1, 2.1] |
| Adding B (2019–24 rows without a NIST CWE) | −0.3 [−1.8, 1.2] | +0.0 [−1.4, 1.5] |
| Retrieval: 1-NN copy / top-8 vote / gated hybrid, vs LR | −20.0 / −12.4 / −0.4 | — |
| Run 2 minus TF-IDF on the same 20k rows | +6.3 [4.4, 8.3] | +6.2; vs TF-IDF on the newest 40k +0.9 [−1.9, 3.5] |

Takeaways:
- Recency is the strongest lever. More old data adds little: forward-valid, the newest 40k (56.3) matches or beats the 89k–114k pools (54.9–55.4).
- 2025 training rows make 2025 validation optimistic by about 7 points, through same-period overlap. Validation can compare runs, but it cannot prove gains; only the 2026 test can.
- valid_cwe is 48% Linux kernel, and one vector covers 35% of it. valid_nocwe has no kernel rows. Always use the weighted metric.
- Label drift from 2023 to 2025 follows the CNA mix. For example, in the no-CWE population UI:R fell from 54% to 30% and S:C from 37% to 25%, as VulDB replaced WordPress-plugin advisories.
- The fine-tune is far more sample-efficient than TF-IDF. Run 3 must be reported against TF-IDF trained on the same rows.

## E-15 · Confidence calibration of run 2 on 2025 validation (2026-11-26 ~11:00 PKT, `scripts/calibration.py`)
This is the app's exact path: `ScoreGap.predict(constrained=True, confidence=True)` on valid_cwe + valid_nocwe (2,027 CVEs, 16,216 metric predictions). Confidence is the probability of the chosen letter, renormalised over that metric's allowed letters. Report: `results/calibration/run2.md` / `.json`.

- Expected calibration error, pooled over metrics: **0.025**. Per metric: AV 0.012, AC 0.015, C 0.011, S 0.027, PR 0.030, UI 0.037, I 0.055, A 0.066.
- Reliability bins (pooled):

| Stated confidence | 0.50–0.70 | 0.80–0.90 | 0.90–0.95 | 0.95–0.99 | 0.99–1.00 |
| --- | --- | --- | --- | --- | --- |
| Observed accuracy | 0.611 | 0.780 | 0.900 | 0.962 | 0.974 |

  The 0.80–0.90 bin is overconfident by about 8 points; the top bin by about 2.

- Selective use, accepting a draft only when its *lowest* metric confidence is ≥ t (test-mix weighted):

| t | Coverage | Exact vector | Severity |
| --- | --- | --- | --- |
| all | 100% | 57.5% | 72.6% |
| 0.70 | 49.3% | 70.5% | 82.8% |
| 0.80 | 31.9% | 78.1% | 89.2% |
| 0.90 | 16.8% | 89.2% | 95.8% |
| 0.95 | 9.1% | 95.1% | 98.0% |

- Caveat: 2025 validation is easier than the 2026 test (57.5% vs 49.4% exact for this model). Re-run on the shipped run-3 model; a test-set calibration table may be reported, but it is never used to choose anything.

## E-16 · Run 3, first attempt lost (2026-11-26)
- Attempt 1 failed at import: `OSError: Could not load this library: …/mslk/mslk.so`. The mslk GenAI kernels did not match the installed torch build. Fixed by the notebook's import smoke test (step 1b), which removes the unused mslk package and retries.
- Attempt 2 trained normally from about 09:13 PKT. It was launched as an **interactive editor session**, not a committed version, and Kaggle cancelled that session; the editor showed "Interactive Session with GPU T4 x2 — Cancelled", with 0 active events. Last progress seen (11:45 PKT):
  - R3-A: step 5,750/9,996, train loss about 0.06.
  - R3-B (4B): step 2,000/6,246, train loss about 0.06.
  - Healthy throughput: 1.7B 16-bit at 36 steps/min (about 4.8 examples/s); 4B QLoRA at 12.8 steps/min (about 1.7 examples/s) on a T4.
- No adapter was recovered: files in an interactive session's /kaggle/working are not kept.

## E-17 · Base Qwen3-4B (un-tuned) on the frozen test set (2026-11-26, `scripts/run_base4b_baselines.sh`)
Same prompt, decoding and parser. The GGUF is `models/gguf/base-4b-q4_k_m.gguf` (Qwen3-4B @ `1cfa9a72…`, non-thinking template, llama.cpp b12359, Q4_K_M, 2,497,280,960 bytes). The few-shot condition reuses the static 4-shot prompt that won the 1.7B selection on valid_gen.

| System (n=2,000) | Valid | Mean per-metric | Exact vector | Severity band |
| --- | --- | --- | --- | --- |
| base 4B zero-shot | 99.2% | 63.8% | 6.8% | 43.1% |
| base 4B 4-shot | 94.2% | 72.1% | 19.1% | 35.5% |
| fine-tuned 1.7B (run 2) | 100% | 87.4% | 49.4% | 66.4% |

Paired bootstrap, fine-tuned 1.7B minus base 4B 4-shot: exact +30.3 pts (95% CI 28.0–32.5), severity +30.9 (28.2–33.3). Against base 4B zero-shot: exact +42.6 (40.2–44.8).

The 4B 4-shot ran at 0.24 rows/s on the M1 Pro (8,418 s), about 10× slower than the fine-tuned 1.7B.

## E-18 · Run 3 training (Kaggle T4 x2, committed version #5, finished 2026-11-26 ~22:00 PKT)
Unsloth 2026.11.11, torch 2.11.0+cu130, transformers 4.57.6, trl 0.22.2, peft 0.21.2. Data hashes match the laptop build (`train_all.jsonl` `eee6ece17492…`). Neither run hit its time budget. The eval set is the same 500 rows for both (250 valid_cwe + 250 valid_nocwe).

| | R3-A | R3-B |
| --- | --- | --- |
| Model | Qwen3-1.7B, 16-bit LoRA r16 | Qwen3-4B, QLoRA r16 |
| Rows (newest first) | 79,966 used of 80,000 (2022–2025) | 29,972 used of 30,000 (2024–2025) |
| Steps, time | 9,996 steps, 4.43 h | 3,747 steps, 4.99 h |
| Peak VRAM | 3.9 GB | 3.7 GB |
| Eval loss | 0.0755 (1k) → 0.0690 → 0.0626 → 0.0580 → 0.0591 → 0.0552 → 0.0531 → 0.0515 → 0.0501 (9k) → **0.0501** | 0.0644 (1k) → 0.0561 → 0.0506 → **0.0492** |
| Train loss (epoch mean) | 0.0646 | 0.0657 |

Adapters: `models/adapters/r3a_1p7b_16bit_new80k/`, `models/adapters/r3b_4b_qlora_new30k/` (zips in ~/Downloads; not committed). The candidates are selected on 2025 validation by the D-14/D-15 rule (`scripts/run3_eval_chain.sh`).

The TF-IDF same-rows baselines (80k/30k) stalled twice on this Mac (multi-class CWE logistic regression at 0% CPU after 5 h) and were stopped. They will be redone with a faster solver after run-3 selection.

## E-19 · Run-3 candidates on 2025 validation (2026-11-26, `scripts/run3_eval_chain.sh`)
Both adapters were merged and quantised the same way as run 2 (llama.cpp b12359, Q4_K_M), then scored on the Mac with the same prompt and decoding (`run_llm`, parallel 8).
- `scoregap-1.7b-r3a-q4_k_m.gguf`: 1,107,408,864 bytes, sha256 `2e4739cf7363…a80a02b2`.
- `scoregap-4b-r3b-q4_k_m.gguf`: 2,497,280,576 bytes, sha256 `003368acb5ea…0d066514d47c447`.

| Run | Slice | n | Exact vector | Severity band | Mean per-metric | Valid |
| --- | --- | --- | --- | --- | --- | --- |
| run 2 (1.7B, 20k rows) | valid_cwe | 1,027 | 68.1% | 77.2% | 93.2% | 100% |
| | valid_nocwe | 1,000 | 53.4% | 70.7% | 90.0% | 100% |
| | **test mix** | | **57.4%** | 72.5% | 90.9% | |
| R3-A (1.7B, newest 80k) | valid_cwe | 1,027 | 74.6% | 81.6% | 94.6% | 100% |
| | valid_nocwe | 1,000 | 60.1% | 74.7% | 91.8% | 99.9% |
| | **test mix** | | **64.0%** | 76.6% | 92.6% | |
| R3-B (4B, newest 30k) | valid_cwe | 1,027 | 74.5% | 81.7% | 94.5% | 100% |
| | valid_nocwe | 1,000 | 60.3% | 74.7% | 91.8% | 99.8% |
| | **test mix** | | **64.1%** | 76.6% | 92.5% | |

Paired bootstrap (10,000 resamples within each slice, test-mix weighted):
- R3-A minus run 2: exact **+6.7** (95% CI +5.0 to +8.4); severity +4.1 (+2.5 to +5.7).
- R3-B minus R3-A: exact +0.1 (−1.4 to +1.6); severity +0.0 (−1.3 to +1.4).

Speed on the M1 Pro, parallel 8:
- R3-A: 1.45 rows/s on valid_cwe, 2.48 rows/s on valid_nocwe.
- R3-B: 0.68 and 1.17 rows/s.

Decision: D-16, R3-A is shipped.

## E-20 · Swap thrash during the R3-A test run, and the fix (2026-11-27 ~00:00–02:00 PKT)
- **Symptom.** The R3-A test run slowed from 2.5 to 0.6 rows/s. Load average reached 85, swap use reached 36.9 of 37.9 GB, and shell commands took minutes.
- **Cause 1: orphaned workers.** Three joblib/loky worker processes from the TF-IDF attempt stopped at about 17:10 were still alive (parent PID 1), holding about 13 GB of swap. Killing the parent had not stopped them. They have now been killed with SIGKILL.
- **Cause 2: llama.cpp's host prompt cache.** llama-server build 12359 keeps a host-memory prompt cache of up to 8,192 MiB by default (`--cache-ram`, llama.cpp PR 16391). The test server reached 11 GB (8 GB of it compressed) for a 1.1 GB model.
  - Fix: `LocalServer` now starts llama-server with `--cache-ram 0` whenever the binary supports the flag. The per-slot KV cache still reuses the shared system prompt.
  - Greedy outputs do not depend on this setting. The app gets the same fix.
- **TF-IDF same-rows baseline.** Killed again so the test run could finish. The eight CVSS heads and the first CWE fit (SAGA, 89 s) had completed. It will be rerun with nothing else running.
- **Test run.** Stopped at 1,038 of 2,000 rows; all saved rows were complete JSON. Resumed with `run_llm`'s resume, so every CVE is still predicted exactly once.
- **Resolution (2026-11-27 ~05:58–11:54 PKT).** The Mac was on battery at 21% and kept entering maintenance sleep (`pmset -g log`), so the run was paused at 1,372 rows. A watcher (`scripts/resume_on_ac.sh`) would resume it on AC power. The Mac was later restarted and put on the charger. The chain resumed at 11:38 at 2.7 rows/s and both test runs finished at 11:54.

## E-21 · R3-A on the frozen 2026 test set, used once (2026-11-27 11:54 PKT, `scripts/run_r3a_test.sh`)
GGUF `scoregap-1.7b-r3a-q4_k_m.gguf` (sha256 `2e4739cf…a80a02b2`), same prompt and decoding as every LLM condition, parallel 8.

| System (n=2,000) | Valid | Mean per-metric | Exact vector | Severity band | MAE | CWE (n=572) |
| --- | --- | --- | --- | --- | --- | --- |
| R3-A (`tuned_r3a`) | 100% | 89.6% | **55.5%** [53.2–57.5] | **69.9%** [68.0–71.9] | 0.77 | 69.2% |
| R3-A with grammar (`tuned_r3a_grammar`) | 100% | 89.6% | 55.5% | 69.8% | 0.77 | 69.2% |
| run 2 (`tuned`) | 100% | 87.4% | 49.4% | 66.4% | 0.90 | 57.9% |

- **Paired, R3-A minus run 2:** exact +6.0 (95% CI +4.4 to +7.8), severity +3.5 (+1.6 to +5.3). Validation had predicted +6.7.
- **Paired, R3-A minus base 1.7B zero-shot:** exact +53.1 (+51.0 to +55.0). Minus base 4B 4-shot: +36.4 (+34.1 to +38.5). Minus TF-IDF on 20k rows: +13.0 (+11.0 to +15.0).
- **Grammar.** It changed the vector of 1 CVE out of 2,000 and no CWE.
- **Agreement with NIST.** Severity is within one band on 95.7% of CVEs, and the score within 1.0 point on 72.5%. When the band is wrong, R3-A is higher than NIST on 20.9% of CVEs and lower on 9.2%.
- **Against the vendor score.** On the 923 CVEs where the vendor (CNA) also scored, R3-A's severity matches NIST on 66.5%, against the vendor's 43.3%. The vendor's band was lower than NIST's on 44.9%.
- **Examples.** Five drawn at random with seed 0 (`scripts/pick_examples.py`, `results/examples_tuned_r3a.md`): 2 exact, 3 with 7/8 metrics.

## E-22 · TF-IDF + LR on R3-A's exact 80k training rows (2026-11-27 12:06 PKT, `scoregap.baselines.classical --variants tfidf_r3_new80k --jobs 2`)
- **Model.** The same recipe as the other TF-IDF baselines: word 1–2-grams (275,271 features), one logistic regression per metric plus one for CWE, C ∈ {1, 4, 16} chosen on 2025 validation.
- **CWE head.** Fitted with SAGA, one C at a time. This is the low-memory fix after E-20, using the same objective. Chosen C=4, valid accuracy 0.785. Total time 716 s, nothing else running.

| On the 2026 test set | Exact vector | Severity | Mean per-metric | MAE | CWE (n=572) |
| --- | --- | --- | --- | --- | --- |
| TF-IDF, same 80k rows | 46.2% [44.0–48.4] | 66.1% | 87.8% | 0.93 | 70.5% |
| TF-IDF, run 2's 20k rows | 42.4% | 61.8% | 86.7% | 1.01 | 64.7% |
| R3-A | 55.5% | 69.9% | 89.6% | 0.77 | 69.2% |

- **Paired, R3-A minus TF-IDF on the same rows:** exact **+9.2** (95% CI +7.5 to +11.2), severity +3.7 (+1.8 to +5.6), mean per-metric +1.8 (+1.3 to +2.3).
- **Where the gain comes from.** It is largest on PR, C and I (+3.6 to +4.3 points). The models tie on availability.
- **Where TF-IDF wins.**
  - It is slightly better on CWE (+1.3 points; no paired interval computed).
  - It matches on severity for short descriptions (61.3% vs 60.6%, n=155).
- **The gap widened.** Run 2 minus TF-IDF on its 20k rows was +7.0 exact; R3-A minus TF-IDF on its 80k rows is +9.2. The fine-tune makes better use of the extra, newer data than the classical model does.

## E-23 · R3-A speed and memory on the M1 Pro (2026-11-27 12:11 PKT, `scripts/benchmark_speed.py --name r3a_q4km`)
Conditions: on AC power, nothing else running, llama-server with `--cache-ram 0`, 2025 validation CVEs.

| Measurement | Result |
| --- | --- |
| Cold start (Metal) | 1.55 s |
| Plain decoding, one request on the GPU | median 0.94 s; prompt 785 tok/s, generation 70 tok/s |
| App path (grammar + confidence) | median 0.76 s, p90 1.02 s |
| CPU only | median 2.56 s; generation 44 tok/s |
| 8 requests in flight | 1.97 CVEs/s |
| Memory, 1 slot | RSS 1.6 GB, footprint 0.5 GB |
| Memory, 8 slots | RSS 4.8 GB, peak footprint 3.7 GB (run 2 before the E-20 fix: 6.8 GB) |

The model has the same architecture and size as run 2, and the speed matches run 2's benchmark.

## E-24 · Fact-check of the write-up, and test similarity against R3-A's own training rows (2026-11-27 ~12:40 PKT)
Every number in README, MODEL_CARD and the showcase entry was re-checked against the result files.
- **Corrections made:**
  - The C-metric gain is +3.6, not +3.7.
  - "Hardest for every system" now reads "for every trained system".
  - The confounds list adds 16-bit vs 4-bit training and max length 1,536 vs 1,024.
  - The vendor comparison is now on the same 923 CVEs (66.5% vs 43.3%).
  - The selection-rule wording now says "before any run-3 result existed".
  - The 2023 CWE-coverage claim is fixed: 27% of NIST-scored CVEs lacked a NIST CWE in 2023, 73% in 2026.
  - The missing `tfidf_train20k:tuned_r3a` pair was added to `run_final_eval.sh` and the report regenerated.
- **Similarity (`scripts/test_similarity_r3a.py`).** `results/test_similarity.jsonl` (median 0.17, max 0.88) was measured against run 1's 12k sample. Against R3-A's exact 80k training rows (same TF-IDF method, vectorizer re-fitted on those rows + test):

| Statistic | Value |
| --- | --- |
| Median | 0.257 |
| p90 | 0.642 |
| p99 | 0.855 |
| Max | 0.908 |

- **Near-threshold test CVEs.** Four test CVEs reach ≥ 0.90: CVE-2025-47205 (QNAP), and CVE-2024-43178, CVE-2025-36084 and CVE-2025-36253 (IBM Concert template advisories). The build-time purge used a vectorizer fitted on a different corpus. R3-A got all four exactly right; counting them as wrong gives 55.4% instead of 55.5%.
- **By similarity band** (R3-A / TF-IDF same rows / run 2, exact vector):

| Band | n | R3-A | TF-IDF, same rows | Run 2 |
| --- | --- | --- | --- | --- |
| < 0.2 | 718 | 50.8 | 43.0 | 43.2 |
| 0.2–0.5 | 859 | 56.8 | 45.1 | 50.9 |
| ≥ 0.5 | 423 | 60.5 | 54.1 | 57.0 |

## E-25 · R3-A confidence calibration on 2025 validation (2026-11-27 12:35 PKT, `scripts/calibration.py --name r3a`)
App path (grammar + confidence), 2,027 validation CVEs, test set untouched. Full table: `results/calibration/r3a.md`.
- **Expected calibration error:** pooled 0.023 (run 2: 0.025). Per metric: AV 0.006, AC 0.007, PR 0.027, UI 0.031, S 0.019, C 0.015, I 0.051, A 0.053.
- **Slightly overconfident at the top:** the 0.90–0.95 bin is right 85.5% of the time, and the 0.99+ bin 98.2%.
- **Auto-accept when every metric is at least t** (test-mix weighted):

| t | Coverage | Exact vector | Severity |
| --- | --- | --- | --- |
| 0.8 | 44.2% | 83.9% | 90.7% |
| 0.9 | 25.5% | 90.7% | 95.1% |
| 0.95 | 14.9% | 93.5% | 96.9% |

With all CVEs accepted, the app path scores 64.1% exact and 76.6% severity.
