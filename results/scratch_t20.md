# Results on the frozen 2026 test set

Test rows: 2000 CVEs published in 2026, labels = NIST's own CVSS v3.1 vector (and CWE where NIST gave one).
Invalid or unparseable output counts as wrong. 95% bootstrap intervals in brackets.

## Headline

| System | Valid output | Mean per-metric acc. | Exact vector | Severity band | Score MAE (valid only) | CWE acc. (n=572) |
| --- | --- | --- | --- | --- | --- | --- |
| tfidf_train12k | 100.0% | 86.2% [85.4%–86.8%] | 41.0% [38.9%–43.2%] | 60.9% [58.8%–63.0%] | 1.04 | 64.5% |
| tfidf_train20k | 100.0% | 86.7% [86.0%–87.3%] | 42.4% [40.2%–44.7%] | 61.8% [59.6%–63.8%] | 1.01 | 64.7% |
| tuned | 100.0% | 87.4% [86.7%–88.1%] | 49.4% [47.1%–51.5%] | 66.4% [64.2%–68.4%] | 0.90 | 57.9% |

## Per-metric accuracy

| System | AV | AC | PR | UI | S | C | I | A |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| tfidf_train12k | 89.6% | 96.1% | 77.8% | 90.4% | 93.0% | 79.1% | 78.5% | 84.8% |
| tfidf_train20k | 90.2% | 96.3% | 78.0% | 91.9% | 93.0% | 79.4% | 79.5% | 85.0% |
| tuned | 91.2% | 96.4% | 81.8% | 91.8% | 92.2% | 81.2% | 83.4% | 81.3% |

## Against the vendor's own score (n=923 test CVEs where the vendor also published a vector)

| System | Severity band matches NIST | Exact vector | Mean per-metric acc. |
| --- | --- | --- | --- |
| tfidf_train12k | 57.5% | 36.7% | 84.8% |
| tfidf_train20k | 57.9% | 37.8% | 85.3% |
| tuned | 63.8% | 46.7% | 87.1% |

## By subgroup (severity-band accuracy / mean per-metric accuracy)

| Subgroup | n | tfidf_train12k | tfidf_train20k | tuned |
| --- | --- | --- | --- | --- |
| vendor_also_scored | 923 | 57.5% / 84.8% | 57.9% / 85.3% | 63.8% / 87.1% |
| short_description_lt_150_chars | 155 | 57.4% / 84.4% | 57.4% / 84.6% | 56.1% / 85.8% |
| long_description_gt_1000_chars | 193 | 69.9% / 89.2% | 72.0% / 89.8% | 76.7% / 89.9% |
| least_similar_to_training_lt_0.2 | 1187 | 55.6% / 84.5% | 58.2% / 85.1% | 62.9% / 85.3% |
| most_similar_to_training_ge_0.5 | 130 | 66.9% / 87.2% | 66.2% / 87.4% | 66.9% / 86.9% |
| linux_kernel | 319 | 85.3% / 95.6% | 85.9% / 95.8% | 85.0% / 95.3% |
| not_linux_kernel | 1681 | 56.3% / 84.4% | 57.2% / 84.9% | 62.9% / 85.9% |
| wordpress | 1 | 0.0% / 75.0% | 0.0% / 87.5% | 100.0% / 100.0% |
| published_before_2026-04-15 | 901 | 59.5% / 85.7% | 61.2% / 86.1% | 66.7% / 87.5% |
| published_from_2026-04-15 | 1099 | 62.1% / 86.6% | 62.2% / 87.1% | 66.2% / 87.4% |

## Paired differences (second minus first, 95% bootstrap CI)

| Comparison | Statistic | Difference | 95% CI |
| --- | --- | --- | --- |
| tfidf_train20k → tuned | severity_accuracy | +4.6 pts | +2.5 to +6.7 |
| tfidf_train20k → tuned | mean_metric_accuracy | +0.8 pts | +0.2 to +1.3 |
| tfidf_train20k → tuned | exact_vector_accuracy | +7.0 pts | +5.0 to +8.9 |
