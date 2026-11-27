---
license: apache-2.0
base_model: Qwen/Qwen3-1.7B
language:
- en
pipeline_tag: text-generation
tags:
- cvss
- cwe
- cybersecurity
- vulnerability
- nvd
- gguf
- llama.cpp
- lora
- unsloth
- qwen3
---

# ScoreGap: Qwen3-1.7B fine-tuned to draft NIST-style CVSS v3.1 vectors

ScoreGap reads a vulnerability description and drafts the **CVSS v3.1 base vector that NIST's NVD analysts would most likely assign**, plus a **CWE**. Python then validates the letters and computes the score. It is built to run offline on a laptop.

Code, app and full evaluation: [github.com/faizanamer123/scoregap](https://github.com/faizanamer123/scoregap) · Qwen Local Hackathon 2026.

| File | What it is |
| --- | --- |
| `scoregap-1.7b-q4_k_m.gguf` | **The model to use.** LoRA merged into the base, converted with llama.cpp (build 12359) and quantised to Q4_K_M. 1,107,408,864 bytes; SHA-256 in `SHA256SUMS`. The embedded chat template has thinking switched off. |
| `baseline/base-1.7b-q4_k_m.gguf` | The un-tuned `Qwen/Qwen3-1.7B` (same commit), converted and quantised the same way. It is the "before" in every comparison; the app's **Compare with base model** button uses it. Qwen3 is Apache-2.0. |
| `adapter/` | The LoRA adapter (PEFT) for `Qwen/Qwen3-1.7B`, with tokenizer files and `run.json` (exact config, loss curve, software versions, data hashes). |
| `evaluation/` | Test-set report and results JSON, validation scores (`final_report.md`, `final_results.json`, `valid_scores.json`), the confidence calibration table (`r3a.md`) and the laptop speed benchmark (`r3a_q4km.json`). |

## Intended uses

Since April 2026 NIST scores only about 1 in 10 new CVEs. ScoreGap drafts the missing score, offline, for a person to review.
- **Triage.** Draft scores for a scanner's list of new CVEs that have no NIST score, then sort them and review the low-confidence metrics first.
- **Second opinion.** Check a vendor's own score. On our test CVEs the vendor's severity was lower than NIST's 44.9% of the time.
- **Advisories and reports.** Draft a vector for an unpublished advisory or a penetration-test finding, without sending confidential details to a cloud service.
- **Restricted networks.** Use it in banks, telecoms, government and air-gapped networks; it runs on a CPU alone if needed.
- **Learning.** Study CVSS through per-metric explanations, compared with NIST's real answers.

**Out of scope.**
- **Finding vulnerabilities.** It is not a scanner.
- **Official scores.** It is not an official NIST score.
- **Prioritising alone.** CVSS base metrics ignore exploitation in the wild and asset value; combine it with KEV, EPSS and your own context.

## Results on held-out 2026 CVEs

- **Test set.** 2,000 NIST-scored CVEs published in 2026, all after the training data ends, frozen before training. Labels are NIST's own vectors.
- **What was measured.** The numbers below come from **this Q4_K_M GGUF in llama.cpp on an Apple M1 Pro**. Every language-model system uses the same prompt and greedy decoding.
- **Intervals.** 95% bootstrap.

| System | Exact vector | Severity band | Mean per-metric | CWE (n=572) |
| --- | --- | --- | --- | --- |
| **ScoreGap (this model)** | **55.5%** [53.2–57.5] | **69.9%** | **89.6%** | **69.2%** |
| TF-IDF + logistic regression, same 80k training rows | 46.2% | 66.1% | 87.8% | 70.5% |
| Qwen3-1.7B, not fine-tuned (same prompt) | 2.4% | 23.6% | 39.0% | 1.9% |
| Qwen3-1.7B + 8 retrieved examples | 27.0% | 49.2% | 77.6% | 39.7% |
| Qwen3-4B + 4 examples | 19.1% | 35.5% | 72.1% | 13.6% |
| Vendor's own vector (only the 923 CVEs where it exists; ScoreGap on those: 50.5% / 66.5%) | 6.7% | 43.3% | 77.9% | — |

- **Paired gains:** +53.1 points exact vector over the base model (95% CI +51.0 to +55.0), and +9.2 (+7.5 to +11.2) over TF-IDF trained on the same rows.
- **CWE:** TF-IDF names the CWE slightly more often (70.5% vs 69.2%).
- **Severity:** within one band of NIST's on 95.7% of CVEs; mean absolute score error 0.77.
- **Confidence:** expected calibration error 0.023 on 2025 validation. When every metric's confidence is ≥ 0.9 (25.5% of CVEs), the exact vector is right 90.7% of the time.

### Before and after (same prompt, test CVE drawn at random)

**CVE-2026-49200:** "The acer_cgi.log file in the device firmware is accessible without authentication via the web interface. This file contains cleartext login credentials (for web and Telnet), leading to unauthorized system access."

- **Base Qwen3-1.7B:** `{"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "cwe": "CWE-229"}`. That is 7.5 HIGH, 6 of 8 metrics right.
- **ScoreGap:** `{"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "cwe": "CWE-312"}`. That is 9.8 CRITICAL, matching NIST exactly.

A miss from the same random draw: for CVE-2026-59275 (Spring AMQP, "a single hostile AMQP message can terminate the entire consumer JVM"), ScoreGap gave `PR:N` where NIST gave `PR:H`. The result was 7.5 HIGH instead of 4.9 MEDIUM.

## How to run it

### llama.cpp

```bash
llama-server -m scoregap-1.7b-q4_k_m.gguf --jinja -c 4096 --host 127.0.0.1 --port 8080 --cache-ram 0
```

```python
import json, urllib.request

SYSTEM_PROMPT = "You are ScoreGap, a vulnerability analyst. Read the vulnerability description and answer with only a JSON object containing the CVSS v3.1 base vector that NIST NVD analysts would assign and the CWE they would assign:\n{\"vector\": \"CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_\", \"cwe\": \"CWE-_\"}\nAllowed values: AV N|A|L|P, AC L|H, PR N|L|H, UI N|R, S U|C, C H|L|N, I H|L|N, A H|L|N. Use \"NVD-CWE-noinfo\" when the weakness cannot be determined from the description."

def scoregap(description: str) -> dict:
    body = {"messages": [{"role": "system", "content": SYSTEM_PROMPT},
                         {"role": "user", "content": "Vulnerability description:\n" + description}],
            "temperature": 0, "top_k": 1, "max_tokens": 96,
            "chat_template_kwargs": {"enable_thinking": False}}
    req = urllib.request.Request("http://127.0.0.1:8080/v1/chat/completions", json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    return json.loads(json.loads(urllib.request.urlopen(req).read())["choices"][0]["message"]["content"])

print(scoregap("A SQL injection in the login form of Acme Portal 2.1 allows unauthenticated remote attackers "
               "to read the user database."))
```

- **Use the exact system prompt and user format.** The model was trained on them.
- **Preprocess like training did.** Descriptions were cleaned: embedded CVSS strings removed, cut at 2,000 characters.
- **The ScoreGap tools do the rest.** The command-line tool and app in the GitHub repo handle preprocessing, grammar-constrained decoding, validation, score computation and per-metric confidence.
- **Memory.** Expect about 1.6 GB of RAM with one request slot (4.8 GB with 8 parallel slots), and 0.76–0.94 s per CVE on an M1 Pro GPU (2.6 s on CPU only). `--cache-ram 0` stops recent llama.cpp builds from reserving an extra host prompt cache of up to 8 GB.

### The adapter with Transformers + PEFT

```python
from transformers import AutoModelForCausalLM, AutoTokenizer
from peft import PeftModel

repo = "faizanamir/scoregap-qwen3-1.7b-cvss"
base = AutoModelForCausalLM.from_pretrained("Qwen/Qwen3-1.7B", revision="70d244cc86ccca08cf5af4e1e306ecf908b1ad5e",
                                            torch_dtype="auto")
model = PeftModel.from_pretrained(base, repo, subfolder="adapter")
tokenizer = AutoTokenizer.from_pretrained(repo, subfolder="adapter")   # chat template with thinking off
```

## Training

| | |
| --- | --- |
| Base | `Qwen/Qwen3-1.7B` @ `70d244cc86ccca08cf5af4e1e306ecf908b1ad5e` (Apache-2.0) |
| Method | LoRA r 16, alpha 32, dropout 0, on q/k/v/o/gate/up/down projections; base weights in 16-bit (not 4-bit) |
| Data | Newest 80,000 rows of 120,751 NIST-scored CVEs from 2019–2025 (2022: 19,941 · 2023: 24,436 · 2024: 21,943 · 2025: 13,680); 79,966 used after tokenisation |
| Target | `{"vector": NIST's CVSS v3.1 vector, "cwe": NIST's CWE, else the vendor's CWE, else NVD-CWE-noinfo}`. Loss on the answer tokens only |
| Hyperparameters | 1 epoch (9,996 steps), batch 8, lr 2e-4 cosine, warm-up 3%, AdamW 8-bit, max length 1,536, seed 42 |
| Hardware and time | 1 × NVIDIA T4 (free Kaggle notebook), **4.43 h**, peak VRAM 3.9 GiB |
| Software | Unsloth 2026.11.11, PyTorch 2.11.0, Transformers 4.57.6, TRL 0.22.2, PEFT 0.21.2 |
| Final eval loss | 0.0501 (500 held-out 2025 rows) |

**Model selection.** This model (run "R3-A") was chosen on 2025 validation data by a rule fixed before training. It beat the previous fine-tune by +6.7 points. A Qwen3-4B QLoRA on the newest 30k rows was not better (+0.1 points, CI −1.4 to +1.6), at 2× the latency. The 2026 test set was used once, after selection.

## Data, splits and rights

- **Source.** NVD JSON 2.0 feeds, snapshot of 2026-11-24, SHA-256 verified. A label is a CVSS v3.1 entry whose `source` is `nvd@nist.gov`, so vendor and CISA scores are never treated as NIST's.
- **Splits by publication date.** Training is 2019–2025 (this model used 2022–2025). Validation is a held-out 2025 sample. The test set is 2,000 CVEs published in 2026, drawn first and frozen with a recorded hash.
- **Leakage control.** Exact duplicates were removed, and so was any training description with TF-IDF cosine ≥ 0.90 to a test or validation description.
- **Rights.** NVD data are U.S. Government works. CVE descriptions are © MITRE, used under the CVE Terms of Use; CWE names are © MITRE, used under the CWE Terms of Use; CVSS is owned by FIRST.Org, Inc. and used by permission. This product uses data from the NVD API but is not endorsed or certified by the NVD. The training data were filtered and modified, so this is not an official NVD product. See `NOTICE`.
