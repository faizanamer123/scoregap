# Results on the frozen 2026 test set

Test rows: 2000 CVEs published in 2026, labels = NIST's own CVSS v3.1 vector (and CWE where NIST gave one).
Invalid or unparseable output counts as wrong. 95% bootstrap intervals in brackets.

## Headline

| System | Valid output | Mean per-metric acc. | Exact vector | Severity band | Score MAE (valid only) | CWE acc. (n=572) |
| --- | --- | --- | --- | --- | --- | --- |
| majority | 100.0% | 65.9% [65.0%–66.8%] | 9.9% [8.6%–11.2%] | 14.5% [13.1%–16.1%] | 2.77 | 31.5% |
| tfidf_train12k | 100.0% | 86.2% [85.4%–86.8%] | 41.0% [38.9%–43.2%] | 60.9% [58.8%–63.0%] | 1.04 | 64.5% |
| vendor_cna | 100.0% | 77.9% [76.9%–78.7%] | 6.7% [5.0%–8.1%] | 43.3% [40.3%–46.5%] | 1.53 | 9.8% |

## Per-metric accuracy

| System | AV | AC | PR | UI | S | C | I | A |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| majority | 66.2% | 94.4% | 46.6% | 81.0% | 85.4% | 50.0% | 42.6% | 61.1% |
| tfidf_train12k | 89.6% | 96.1% | 77.8% | 90.4% | 93.0% | 79.1% | 78.5% | 84.8% |
| vendor_cna | 91.7% | 73.3% | 79.0% | 88.1% | 81.4% | 71.9% | 71.0% | 66.5% |

## Against the vendor's own score (n=923 test CVEs where the vendor also published a vector)

| System | Severity band matches NIST | Exact vector | Mean per-metric acc. |
| --- | --- | --- | --- |
| majority | 19.2% | 13.0% | 68.7% |
| tfidf_train12k | 57.5% | 36.7% | 84.8% |
| vendor_cna | 43.3% | 6.7% | 77.9% |

## By subgroup (severity-band accuracy / mean per-metric accuracy)

| Subgroup | n | majority | tfidf_train12k | vendor_cna |
| --- | --- | --- | --- | --- |
| vendor_also_scored | 923 | 19.2% / 68.7% | 57.5% / 84.8% | 43.3% / 77.9% |
| short_description_lt_150_chars | 155 | 13.5% / 69.0% | 57.4% / 84.4% | 58.8% / 78.5% |
| long_description_gt_1000_chars | 193 | 3.6% / 55.8% | 69.9% / 89.2% | 44.8% / 81.0% |
| least_similar_to_training_lt_0.2 | 1187 | 11.8% / 63.9% | 55.6% / 84.5% | 45.6% / 79.9% |
| most_similar_to_training_ge_0.5 | 130 | 13.1% / 66.7% | 66.9% / 87.2% | 42.9% / 71.2% |
| linux_kernel | 319 | 0.0% / 53.7% | 85.3% / 95.6% | 42.1% / 73.7% |
| not_linux_kernel | 1681 | 17.3% / 68.2% | 56.3% / 84.4% | 43.4% / 77.9% |
| wordpress | 1 | 0.0% / 75.0% | 0.0% / 75.0% | 100.0% / 87.5% |
| published_before_2026-04-15 | 901 | 18.5% / 66.3% | 59.5% / 85.7% | 43.4% / 76.4% |
| published_from_2026-04-15 | 1099 | 11.3% / 65.6% | 62.1% / 86.6% | 43.2% / 79.3% |
