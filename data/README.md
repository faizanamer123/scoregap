# ScoreGap data

Everything here is rebuilt from public NIST NVD data with four commands:

```bash
python -m scoregap.data.download     # NVD JSON 2.0 yearly feeds 2019-2026 -> data/raw/ (sha256-verified, manifest.json)
python -m scoregap.data.preprocess   # one record per CVE -> data/processed/nvd_records.jsonl.gz
python -m scoregap.data.splits       # chronological splits, frozen test set -> data/processed/
python -m scoregap.data.validate     # 26 independent leakage / provenance checks (must all PASS)
```

NIST regenerates the feeds daily, so a later download gives a slightly different snapshot. The snapshot used for every reported number is pinned by the SHA-256 hashes in `data/raw/manifest.json` (feeds modified 2026-11-20 … 2026-11-24), and the frozen test set is committed as `data/processed/test_2026.jsonl`.

## Labels: only NIST's own judgement

A CVE record can carry CVSS scores from several organisations. A label is NIST's only when its `source` is `nvd@nist.gov`. The `type: "Primary"` field is **not** used: "Primary" also covers vendors (CNAs) that reached NVD's provider level. In the 2026 feed, 798 Primary entries come from other organisations and 75 NIST entries are typed Secondary.

## Splits (by publication date, not CVE-id year)

| Split | Rule | Size | Used for |
| --- | --- | --- | --- |
| train pool | published 2019-01-01 – 2024-12-31, NIST vector **and** NIST CWE | 95,831 → 88,947 after de-duplication and purge | TF-IDF "pool" baseline |
| train | random sample of the pool (seed 42) | 12,000 | fine-tuning, TF-IDF baseline, few-shot examples |
| valid | published in 2025, NIST vector and CWE | 1,000 (loss) + 300 (prompt selection) | training monitor, choosing few-shot settings |
| **test** | published 2026-01-01 onward, NIST vector | **2,000** of 14,730, frozen first | every reported number |

The yearly feed files are grouped by CVE-id year, so a CVE-2025 id published in 2026 lands in the test split.

## Leakage controls
- Test sample drawn and hashed before any training data was chosen.
- Exact duplicate descriptions collapsed in the training pool (95,831 → 88,962).
- Training descriptions with TF-IDF cosine ≥ 0.90 to any test description removed (15). Afterwards the most similar training/test pair has cosine 0.884; median 0.17.
- CVSS scores/vectors pasted into descriptions (e.g. Oracle's) are stripped everywhere by `scoregap.data.textprep`; descriptions are cut at 2,000 characters.

## Files in `data/processed/`

| File | Content |
| --- | --- |
| `nvd_records.jsonl.gz` | every non-rejected CVE: cleaned + raw description, NIST / vendor (CNA) / CISA-ADP v3.1 entries, CWEs (not committed; rebuild) |
| `train.jsonl`, `valid.jsonl` | chat-format training data (system prompt from `scoregap.prompts`) |
| `train_records.jsonl.gz`, `train_pool_records.jsonl.gz`, `valid_gen_records.jsonl` | the same rows with metadata |
| `test_2026.jsonl`, `test_2026_ids.txt` | frozen test set (committed) |
| `test_similarity.jsonl` | each test CVE's closest training description (for stratified results) |
| `split_manifest.json` | seeds, rules, counts and SHA-256 of every file |
| `validation_report.json` | output of `scoregap.data.validate` |

## Terms of use
This product uses data from the NVD API but is not endorsed or certified by the NVD. CVE descriptions © The MITRE Corporation, used under the CVE Terms of Use; CWE names © The MITRE Corporation, used under the CWE Terms of Use. The full attribution block is in `NOTICE`.
