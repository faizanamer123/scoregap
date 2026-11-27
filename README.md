# ScoreGap

**A 1.1 GB fine-tuned Qwen3-1.7B that reads a vulnerability description and drafts the CVSS v3.1 vector NIST's analysts would most likely assign, plus a CWE. It runs offline on a laptop.**

On 2,000 CVEs published in 2026, after its training data ends, it matches NIST's full vector exactly on **55.5%** and NIST's severity band on **69.9%**. That compares with 2.4% / 23.6% for the same model before fine-tuning. On the 923 test CVEs where the vendor published its own score, ScoreGap's severity matches NIST's on 66.5%, the vendor's on 43.3%.

Model: [huggingface.co/faizanamir/scoregap-qwen3-1.7b-cvss](https://huggingface.co/faizanamir/scoregap-qwen3-1.7b-cvss) (GGUF + LoRA adapter) · Built for the Qwen Local Hackathon 2026.

## In plain words

- **The problem.** Every newly found software vulnerability gets a public ID (a CVE) and a short description. From mid-April to late November 2026 about 84,000 new CVEs were published, roughly 2,600 a week. No team can fix them all at once, so they rank them by a 0–10 severity score called CVSS. NIST, the U.S. agency that runs the National Vulnerability Database, used to aim to score every CVE. Since April 2026 it scores only about 1 in 10.
- **What ScoreGap does.** You paste a vulnerability description. In under a second it drafts the score NIST would most likely have given, explains each part in plain English and says how sure it is about each part. It runs on an ordinary laptop with no internet connection.
- **How well it works.** On 2,000 real vulnerabilities from 2026 that it never saw in training, it gets NIST's severity level right 70% of the time and is within one level 96% of the time. Before fine-tuning, the same model got the level right 24% of the time.

## Who it is for

| Who | Their situation | How ScoreGap helps |
| --- | --- | --- |
| **Security operations and vulnerability-management teams** | Scanners report hundreds of new CVEs, and most now arrive without a NIST score. | Upload the list as a CSV and get a draft score for every row (about 13 minutes per 1,000 on a laptop). Sort by severity and review the "check first" column. |
| **Teams that rely on the vendor's own score** | The vendor rated its own bug "Medium". Is that right? | A second opinion in NIST's style. On our test CVEs the vendor's severity was lower than NIST's 44.9% of the time. A higher draft with high confidence is a reason to look again. |
| **Product security teams and CVE authorities writing advisories** | They must attach a CVSS vector before publishing, while the details are still confidential. | A NIST-style draft made offline, so unpublished details never leave the machine. |
| **Penetration testers and bug-bounty researchers** | Every finding in a report needs a CVSS score, and client details are confidential. | Paste the finding's description and get a draft with reasons for each metric. Note that ScoreGap was trained and tested on CVE-style descriptions. |
| **Banks, telecoms, government and air-gapped networks** | They are not allowed to send vulnerability data to cloud AI services. | Fully offline: a 1.1 GB file, about 2 GB of RAM, and it even runs on a CPU alone (2.6 s per CVE). |
| **Students and new analysts learning CVSS** | CVSS has eight metrics with subtle rules. | Each metric comes with a plain-English explanation. Look up a real CVE to compare the draft with NIST's answer. |
| **Tool builders** | They want scores inside their own pipeline. | A command-line tool with JSON output, or the GGUF file in any llama.cpp client. |

## What you get for each vulnerability

An example, using a made-up advisory that is **not** in the test set:

> *A stored XSS in the comment field of BlogPress 3.2 lets authenticated users inject script that runs in an admin's browser.*

| | Base Qwen3-1.7B (not fine-tuned) | **ScoreGap** |
| --- | --- | --- |
| Vector | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | **`AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N`** |
| Score | 7.5 High | **5.4 Medium** |
| Weakness | CWE-201 (information leak) | **CWE-79 (cross-site scripting)** |

How to read ScoreGap's answer:

| Part | Value | Meaning here |
| --- | --- | --- |
| AV:N | Network | It can be attacked over the internet. |
| AC:L | Low complexity | No special conditions are needed. |
| PR:L | Low privileges | The attacker needs an ordinary account ("authenticated users"). |
| UI:R | Interaction required | An admin has to open the page. |
| S:C | Scope changed | The script runs in the admin's browser, beyond the blog software itself. |
| C:L, I:L | Low | The attacker can read or change some data, such as the admin's session. |
| A:N | None | The site keeps working. |

NIST gave exactly this vector to 14 of the 19 stored-XSS-by-a-logged-in-user CVEs in our 2026 test set. The base model got five of the eight parts wrong. It assumed no login, no action by the victim and no scope change. It put the data exposure at full, and it said nothing could be changed. It also named the wrong weakness.

**In the app** (`streamlit run app.py`):
- **Single vulnerability.** Paste a description or look up a CVE id in the local NVD copy. You get the vector, score, severity, CWE, a plain-English line and a confidence for each metric. Metrics below 60% confidence are flagged "check first". For a looked-up CVE, NIST's and the vendor's published scores are shown for reference.
- **Compare with base model.** The same description scored by the base and the fine-tuned model side by side, with disagreements highlighted.
- **Batch CSV.** Upload a CSV with a `description` column; a sample file can be downloaded from the tab. You get a table coloured by severity, with the lowest confidence and the metrics to check first, and can export it as CSV.

## The gap, in numbers

Many vulnerability tools prioritise by the CVSS score in NIST's National Vulnerability Database. NIST no longer scores most new CVEs:
- **Narrower scope.** Since 15 April 2026 NIST enriches mainly KEV CVEs, software the U.S. government uses, and EO 14028 "critical software".
- **Few scores.** In our NVD snapshot only **9.6%** of CVEs published since that date carry a NIST CVSS v3.1 vector (8,081 of 84,417).
- **The vendor's score is often all you get, and it differs.** On the 923 test CVEs where both scored, the vendor's severity band matched NIST's only **43.3%** of the time. It was lower than NIST's 44.9% of the time.

ScoreGap fills the gap with a draft of NIST's likely score, for a human to review:
- **Offline.** It runs on the laptop, so private advisories never leave the machine.
- **Checked.** The model chooses only the eight metric letters and a CWE id. Python validates them, computes the score with the CVSS 3.1 equations, and attaches fixed plain-English explanations and a per-metric confidence.

## Results

Frozen test set: 2,000 NIST-scored CVEs published in 2026, labels from NIST. The fine-tuned model is the Q4_K_M GGUF running in llama.cpp on an M1 Pro. Brackets are 95% bootstrap intervals. Full report, per-metric and subgroup tables: [results/final_report.md](results/final_report.md).

How to read the table:
- **Exact vector:** all eight parts must match NIST. One wrong letter counts as a miss, so this is the strictest measure.
- **Severity band:** the same level as NIST's (None, Low, Medium, High or Critical).
- **Mean per-metric:** the share of the eight individual parts that are right.
- **CWE:** the weakness type matches NIST's, on the 572 test CVEs where NIST named one.

| System | Exact vector | Severity band | Mean per-metric | CWE (n=572) |
| --- | --- | --- | --- | --- |
| **ScoreGap (fine-tuned Qwen3-1.7B, Q4_K_M)** | **55.5%** [53.2–57.5] | **69.9%** | **89.6%** | **69.2%** |
| TF-IDF + logistic regression trained on the **same 80k rows** | 46.2% | 66.1% | 87.8% | 70.5% |
| Qwen3-1.7B, same prompt, not fine-tuned | 2.4% | 23.6% | 39.0% | 1.9% |
| Qwen3-1.7B with 8 retrieved worked examples | 27.0% | 49.2% | 77.6% | 39.7% |
| Qwen3-4B with 4 worked examples (2.35× the parameters, not fine-tuned) | 19.1% | 35.5% | 72.1% | 13.6% |
| Vendor's own vector (only the 923 CVEs where it exists; ScoreGap on those: 50.5% / 66.5%) | 6.7% | 43.3% | 77.9% | — |

- **Paired gains.** ScoreGap beats:
  - the base model by **+53.1 points** exact vector (95% CI +51.0 to +55.0);
  - a TF-IDF classifier trained on the same 80k rows by **+9.2** (+7.5 to +11.2);
  - our previous fine-tune by +6.0 (+4.4 to +7.8).
- **CWE.** The TF-IDF classifier is slightly better at naming the CWE (70.5% vs 69.2%).
- **Severity.** It is within one band of NIST's on 95.7% of CVEs. Mean score error is 0.77 points.
- **Confidence you can act on.** On 2025 validation data, when every metric's confidence is at least 0.9 (a quarter of CVEs), the full vector is right 90.7% of the time and the severity band 95.1%.
- **Selection.** The model was chosen on 2025 validation data by a rule written down before training. The test set was used once ([DECISIONS.md](DECISIONS.md) D-14 to D-16).

### Before and after

One of five test CVEs drawn at random ([all five, including the misses](results/examples_tuned_r3a.md)). Both models get the same prompt.

> **CVE-2026-49200:** The acer_cgi.log file in the device firmware is accessible without authentication via the web interface. This file contains cleartext login credentials (for web and Telnet), leading to unauthorized system access.

| | Output | Score |
| --- | --- | --- |
| Qwen3-1.7B (base) | `{"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "cwe": "CWE-229"}` | 7.5 HIGH, 6/8 metrics right |
| **ScoreGap** | `{"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "cwe": "CWE-312"}` | **9.8 CRITICAL, 8/8** |
| NIST | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 CRITICAL |

## Run it locally

Tested on an Apple M1 Pro (16 GB, macOS) with llama.cpp build 12359. It takes **0.76 s per CVE** in the app (1.97 CVEs/s in batch) and 1.6 GB of RAM, and is ready 1.55 s after launch. On the CPU alone it takes 2.6 s per CVE.

```bash
git clone https://github.com/faizanamer123/scoregap.git && cd scoregap
python3 -m venv .venv && .venv/bin/pip install -e .
brew install llama.cpp            # provides llama-server; on Linux/Windows use a llama.cpp release build
mkdir -p models/gguf
curl -L -o models/gguf/scoregap-1.7b-q4_k_m.gguf \
  https://huggingface.co/faizanamir/scoregap-qwen3-1.7b-cvss/resolve/main/scoregap-1.7b-q4_k_m.gguf

# one description
.venv/bin/scoregap "A SQL injection in the login form of Acme Portal 2.1 allows unauthenticated remote attackers to read the user database."
# a CSV with a "description" column (and optional "id")
.venv/bin/scoregap --csv advisories.csv --out scored.csv
# the app: single CVE, base-vs-tuned comparison, batch CSV with export
.venv/bin/streamlit run app.py
```

Two app features need extra files. Without them the app still drafts scores; it just tells you what is missing.

```bash
# "Compare with base model": the un-tuned Qwen3-1.7B, quantised the same way (1.3 GB)
curl -L -o models/gguf/base-1.7b-q4_k_m.gguf \
  https://huggingface.co/faizanamir/scoregap-qwen3-1.7b-cvss/resolve/main/baseline/base-1.7b-q4_k_m.gguf
# "Look up a CVE": a local copy of the public NVD feeds (about 170 MB from nvd.nist.gov, no account needed)
.venv/bin/python -m scoregap.data.download && .venv/bin/python -m scoregap.data.preprocess
```

The CLI and app start `llama-server` on `127.0.0.1` themselves, with thinking off, greedy decoding and a grammar that allows only valid vectors and real CWE ids. Nothing is sent over the network.

Using the GGUF directly in another llama.cpp client works too. Use the exact system prompt and user format in [src/scoregap/prompts.py](src/scoregap/prompts.py), temperature 0. The answer is one JSON object, `{"vector": "...", "cwe": "..."}`.

## How it was built

| Step | What | Where |
| --- | --- | --- |
| Data | NVD JSON 2.0 feeds 2019–2026 (SHA-256 checked). Labels are only vectors whose source is `nvd@nist.gov`. Split by publication date: train ≤ 2025, test = 2026, frozen first. Exact and near-duplicates of test text (TF-IDF cosine ≥ 0.90) removed. | `src/scoregap/data/`, [data/README.md](data/README.md) |
| Training | LoRA r16/α32 on all attention and MLP projections of `Qwen/Qwen3-1.7B` @ `70d244cc`, 16-bit, Unsloth. Newest 80,000 NIST-scored CVEs (2022–2025), 1 epoch, lr 2e-4 cosine, batch 8, loss on the answer only. **4.4 h on one free Kaggle T4**, 3.9 GiB peak VRAM. | `scripts/train_unsloth.py`, `notebooks/train_scoregap_run3_kaggle.ipynb` |
| Export | Merged in bf16 → llama.cpp `convert_hf_to_gguf.py` → `llama-quantize Q4_K_M` (1.1 GB) | `scripts/export_gguf.sh` |
| Inference | llama.cpp server on 127.0.0.1; parser, validator and a CVSS 3.1 calculator verified against 352,610 NVD scores (0 mismatches) | `src/scoregap/inference/` |
| Evaluation | Ten other systems (base models zero-, few-shot and retrieval, TF-IDF, majority, the vendor score, our earlier fine-tune) on the same frozen rows, paired bootstrap, subgroup analysis, confidence calibration, speed | `src/scoregap/evaluation/`, [results/final_report.md](results/final_report.md) |

Every decision and every number has a dated entry in [DECISIONS.md](DECISIONS.md) and [EXPERIMENT_LOG.md](EXPERIMENT_LOG.md), including what did not work:
- **The first Mac (MLX) run** was too slow.
- **A Kaggle session was cancelled** mid-training.
- **A 4B model** gave no gain over the 1.7B.

## Reproduce

```bash
.venv/bin/pip install -e ".[dev]" && .venv/bin/python -m pytest -q          # calculator, parser, data and UI tests
.venv/bin/python -m scoregap.data.download                                  # NVD feeds 2019-2026 + manifest
.venv/bin/python -m scoregap.data.preprocess                                 # data/processed/nvd_records.jsonl.gz
.venv/bin/python -m scoregap.data.splits                                     # frozen 2026 test set, train/valid pools
.venv/bin/python -m scoregap.data.build_run3                                 # the 120,751-row training file
.venv/bin/python -m scoregap.data.validate                                   # leakage and provenance checks
```

- **Train.** Upload `data/processed/run3/scoregap_run3_data.zip` as a Kaggle dataset and run `notebooks/train_scoregap_run3_kaggle.ipynb` with **Save Version → Save & Run All**. It trains on two T4s in parallel; the shipped model is `r3a_1p7b_16bit_new80k`.
- **Export.** `scripts/export_gguf.sh --peft <adapter_dir> scoregap-1.7b`.
- **Evaluate.** `scripts/run_r3a_test.sh` then `scripts/run_final_eval.sh`.
- **Caveat.** NVD feeds change daily, so a new download gives slightly different rows. Our snapshot's hashes are in `data/raw/manifest.json`.

## What it is not, and known limits

- **Not a scanner.** It does not find vulnerabilities in your systems. It scores vulnerabilities that are already described in text.
- **Not NIST's official score.** It predicts what NIST would likely say, not the "true" risk. A person should review each draft, starting with the metrics flagged "check first".
- **Not a complete priority list on its own.** A CVSS base score ignores whether attackers are already exploiting the bug and how important the affected system is to you. Combine it with CISA's KEV catalogue, exploit-likelihood scores such as EPSS, and your own asset list.
- **Text quality matters.** Short or vague descriptions give weaker answers.
- **CWE is weaker than the vector.** The weakness type is less reliable than the CVSS vector.
- **Biased test sample.** The test set covers the kinds of CVEs NIST still scores.
- **CVSS v3.1 only.** It produces base metrics only, with no v4.0.

## Glossary

| Term | Meaning |
| --- | --- |
| CVE | The public ID of a known vulnerability, for example CVE-2026-49200. |
| NVD, NIST | The U.S. National Vulnerability Database, run by NIST, which adds severity scores and weakness types to CVEs. |
| CVSS v3.1 | The standard 0–10 severity score, computed from eight "base metrics" (how it is attacked, what is needed, what is affected). |
| Vector | The eight metric values written as one line, for example `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`. |
| Severity band | None (0), Low (0.1–3.9), Medium (4.0–6.9), High (7.0–8.9), Critical (9.0–10.0). |
| CWE | MITRE's catalogue of weakness types, for example CWE-79 cross-site scripting or CWE-89 SQL injection. |
| KEV | CISA's catalogue of vulnerabilities known to be exploited in the wild. |
| Qwen3-1.7B | The open 1.7-billion-parameter language model from the Qwen team that ScoreGap is built on. |
| Fine-tuning, LoRA | Further training of a model on examples of the task. LoRA trains a small set of add-on weights instead of the whole model. |
| GGUF, Q4_K_M, llama.cpp | GGUF is the model file format that llama.cpp runs on ordinary computers. Q4_K_M is a 4-bit compression that brings the model down to 1.1 GB. |

## License and attribution

Code, adapter and GGUF: Apache-2.0 ([LICENSE](LICENSE)). The base model, Qwen3-1.7B, is Apache-2.0, © Alibaba Cloud. This product uses data from the NVD API but is not endorsed or certified by the NVD. CVE and CWE are trademarks of The MITRE Corporation; CVSS is owned by FIRST.Org, Inc. and used by permission. Full notices: [NOTICE](NOTICE).
