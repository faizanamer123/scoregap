# Results on the frozen 2026 test set

Test rows: 2000 CVEs published in 2026, labels = NIST's own CVSS v3.1 vector (and CWE where NIST gave one).
Invalid or unparseable output counts as wrong. 95% bootstrap intervals in brackets.

## Headline

| System | Valid output | Mean per-metric acc. | Exact vector | Severity band | Score MAE (valid only) | CWE acc. (n=572) |
| --- | --- | --- | --- | --- | --- | --- |
| tfidf_train12k | 100.0% | 86.2% [85.4%–86.8%] | 41.0% [38.9%–43.2%] | 60.9% [58.8%–63.0%] | 1.04 | 64.5% |
| tuned | 100.0% | 87.4% [86.7%–88.1%] | 49.4% [47.1%–51.5%] | 66.4% [64.2%–68.4%] | 0.90 | 57.9% |
| tuned_grammar | 100.0% | 87.4% [86.7%–88.1%] | 49.4% [47.1%–51.5%] | 66.5% [64.2%–68.5%] | 0.90 | 57.9% |

## Per-metric accuracy

| System | AV | AC | PR | UI | S | C | I | A |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| tfidf_train12k | 89.6% | 96.1% | 77.8% | 90.4% | 93.0% | 79.1% | 78.5% | 84.8% |
| tuned | 91.2% | 96.4% | 81.8% | 91.8% | 92.2% | 81.2% | 83.4% | 81.3% |
| tuned_grammar | 91.2% | 96.4% | 81.8% | 91.8% | 92.2% | 81.2% | 83.4% | 81.4% |

## Against the vendor's own score (n=923 test CVEs where the vendor also published a vector)

| System | Severity band matches NIST | Exact vector | Mean per-metric acc. |
| --- | --- | --- | --- |
| tfidf_train12k | 57.5% | 36.7% | 84.8% |
| tuned | 63.8% | 46.7% | 87.1% |
| tuned_grammar | 63.9% | 46.7% | 87.1% |

## By subgroup (severity-band accuracy / mean per-metric accuracy)

| Subgroup | n | tfidf_train12k | tuned | tuned_grammar |
| --- | --- | --- | --- | --- |
| vendor_also_scored | 923 | 57.5% / 84.8% | 63.8% / 87.1% | 63.9% / 87.1% |
| short_description_lt_150_chars | 155 | 57.4% / 84.4% | 56.1% / 85.8% | 56.1% / 85.8% |
| long_description_gt_1000_chars | 193 | 69.9% / 89.2% | 76.7% / 89.9% | 76.7% / 89.9% |
| least_similar_to_training_lt_0.2 | 1187 | 55.6% / 84.5% | 62.9% / 85.3% | 62.9% / 85.3% |
| most_similar_to_training_ge_0.5 | 130 | 66.9% / 87.2% | 66.9% / 86.9% | 66.9% / 86.9% |
| linux_kernel | 319 | 85.3% / 95.6% | 85.0% / 95.3% | 85.0% / 95.3% |
| not_linux_kernel | 1681 | 56.3% / 84.4% | 62.9% / 85.9% | 62.9% / 85.9% |
| wordpress | 1 | 0.0% / 75.0% | 100.0% / 100.0% | 100.0% / 100.0% |
| published_before_2026-04-15 | 901 | 59.5% / 85.7% | 66.7% / 87.5% | 66.7% / 87.4% |
| published_from_2026-04-15 | 1099 | 62.1% / 86.6% | 66.2% / 87.4% | 66.2% / 87.4% |

## Paired differences (second minus first, 95% bootstrap CI)

| Comparison | Statistic | Difference | 95% CI |
| --- | --- | --- | --- |
| tfidf_train12k → tuned | severity_accuracy | +5.5 pts | +3.4 to +7.7 |
| tfidf_train12k → tuned | mean_metric_accuracy | +1.2 pts | +0.7 to +1.8 |
| tfidf_train12k → tuned | exact_vector_accuracy | +8.4 pts | +6.5 to +10.3 |
| tuned → tuned_grammar | severity_accuracy | +0.0 pts | +0.0 to +0.2 |
| tuned → tuned_grammar | mean_metric_accuracy | +0.0 pts | -0.0 to +0.0 |
| tuned → tuned_grammar | exact_vector_accuracy | +0.0 pts | +0.0 to +0.0 |
