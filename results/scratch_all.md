# Results on the frozen 2026 test set

Test rows: 2000 CVEs published in 2026, labels = NIST's own CVSS v3.1 vector (and CWE where NIST gave one).
Invalid or unparseable output counts as wrong. 95% bootstrap intervals in brackets.

## Headline

| System | Valid output | Mean per-metric acc. | Exact vector | Severity band | Score MAE (valid only) | CWE acc. (n=572) |
| --- | --- | --- | --- | --- | --- | --- |
| majority | 100.0% | 65.9% [65.0%–66.8%] | 9.9% [8.6%–11.2%] | 14.5% [13.1%–16.1%] | 2.77 | 31.5% |
| tfidf_train12k | 100.0% | 86.2% [85.4%–86.8%] | 41.0% [38.9%–43.2%] | 60.9% [58.8%–63.0%] | 1.04 | 64.5% |
| base_zeroshot | 63.7% | 39.0% [37.7%–40.5%] | 2.4% [1.7%–3.0%] | 23.6% [21.9%–25.6%] | 1.55 | 1.9% |
| base_fewshot | 100.0% | 70.8% [69.9%–71.6%] | 9.9% [8.6%–11.2%] | 29.6% [27.5%–31.4%] | 1.75 | 18.9% |
| base_retrieval | 97.9% | 77.6% [76.7%–78.5%] | 27.0% [25.1%–28.9%] | 49.2% [47.0%–51.4%] | 1.32 | 39.7% |
| tuned | 100.0% | 87.4% [86.7%–88.1%] | 49.4% [47.1%–51.5%] | 66.4% [64.2%–68.4%] | 0.90 | 57.9% |
| tuned_grammar | 100.0% | 87.4% [86.7%–88.1%] | 49.4% [47.1%–51.5%] | 66.5% [64.2%–68.5%] | 0.90 | 57.9% |
| vendor_cna | 100.0% | 77.9% [76.9%–78.7%] | 6.7% [5.0%–8.1%] | 43.3% [40.3%–46.5%] | 1.53 | 9.8% |

## Per-metric accuracy

| System | AV | AC | PR | UI | S | C | I | A |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| majority | 66.2% | 94.4% | 46.6% | 81.0% | 85.4% | 50.0% | 42.6% | 61.1% |
| tfidf_train12k | 89.6% | 96.1% | 77.8% | 90.4% | 93.0% | 79.1% | 78.5% | 84.8% |
| base_zeroshot | 40.1% | 50.2% | 31.8% | 51.4% | 53.9% | 30.8% | 29.0% | 25.1% |
| base_fewshot | 67.0% | 94.3% | 50.4% | 85.0% | 88.2% | 55.8% | 60.4% | 64.9% |
| base_retrieval | 84.6% | 92.7% | 68.0% | 86.0% | 86.5% | 65.8% | 64.8% | 72.5% |
| tuned | 91.2% | 96.4% | 81.8% | 91.8% | 92.2% | 81.2% | 83.4% | 81.3% |
| tuned_grammar | 91.2% | 96.4% | 81.8% | 91.8% | 92.2% | 81.2% | 83.4% | 81.4% |
| vendor_cna | 91.7% | 73.3% | 79.0% | 88.1% | 81.4% | 71.9% | 71.0% | 66.5% |

## Against the vendor's own score (n=923 test CVEs where the vendor also published a vector)

| System | Severity band matches NIST | Exact vector | Mean per-metric acc. |
| --- | --- | --- | --- |
| majority | 19.2% | 13.0% | 68.7% |
| tfidf_train12k | 57.5% | 36.7% | 84.8% |
| base_zeroshot | 23.0% | 2.8% | 38.2% |
| base_fewshot | 34.7% | 12.2% | 71.3% |
| base_retrieval | 48.1% | 23.1% | 77.7% |
| tuned | 63.8% | 46.7% | 87.1% |
| tuned_grammar | 63.9% | 46.7% | 87.1% |
| vendor_cna | 43.3% | 6.7% | 77.9% |

## By subgroup (severity-band accuracy / mean per-metric accuracy)

| Subgroup | n | majority | tfidf_train12k | base_zeroshot | base_fewshot | base_retrieval | tuned | tuned_grammar | vendor_cna |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| vendor_also_scored | 923 | 19.2% / 68.7% | 57.5% / 84.8% | 23.0% / 38.2% | 34.7% / 71.3% | 48.1% / 77.7% | 63.8% / 87.1% | 63.9% / 87.1% | 43.3% / 77.9% |
| short_description_lt_150_chars | 155 | 13.5% / 69.0% | 57.4% / 84.4% | 31.6% / 46.3% | 37.4% / 72.3% | 46.5% / 79.9% | 56.1% / 85.8% | 56.1% / 85.8% | 58.8% / 78.5% |
| long_description_gt_1000_chars | 193 | 3.6% / 55.8% | 69.9% / 89.2% | 9.8% / 25.3% | 12.4% / 65.5% | 37.8% / 64.1% | 76.7% / 89.9% | 76.7% / 89.9% | 44.8% / 81.0% |
| least_similar_to_training_lt_0.2 | 1187 | 11.8% / 63.9% | 55.6% / 84.5% | 24.8% / 39.9% | 25.0% / 69.1% | 45.0% / 76.1% | 62.9% / 85.3% | 62.9% / 85.3% | 45.6% / 79.9% |
| most_similar_to_training_ge_0.5 | 130 | 13.1% / 66.7% | 66.9% / 87.2% | 22.3% / 42.0% | 26.9% / 69.7% | 58.5% / 80.8% | 66.9% / 86.9% | 66.9% / 86.9% | 42.9% / 71.2% |
| linux_kernel | 319 | 0.0% / 53.7% | 85.3% / 95.6% | 20.1% / 32.7% | 15.7% / 68.4% | 57.4% / 79.4% | 85.0% / 95.3% | 85.0% / 95.3% | 42.1% / 73.7% |
| not_linux_kernel | 1681 | 17.3% / 68.2% | 56.3% / 84.4% | 24.3% / 40.3% | 32.2% / 71.2% | 47.7% / 77.2% | 62.9% / 85.9% | 62.9% / 85.9% | 43.4% / 77.9% |
| wordpress | 1 | 0.0% / 75.0% | 0.0% / 75.0% | 100.0% / 100.0% | 100.0% / 75.0% | 0.0% / 87.5% | 100.0% / 100.0% | 100.0% / 100.0% | 100.0% / 87.5% |
| published_before_2026-04-15 | 901 | 18.5% / 66.3% | 59.5% / 85.7% | 20.0% / 38.3% | 32.4% / 71.4% | 51.1% / 77.2% | 66.7% / 87.5% | 66.7% / 87.4% | 43.4% / 76.4% |
| published_from_2026-04-15 | 1099 | 11.3% / 65.6% | 62.1% / 86.6% | 26.7% / 39.7% | 27.3% / 70.2% | 47.7% / 77.9% | 66.2% / 87.4% | 66.2% / 87.4% | 43.2% / 79.3% |

## Paired differences (second minus first, 95% bootstrap CI)

| Comparison | Statistic | Difference | 95% CI |
| --- | --- | --- | --- |
| tfidf_train12k → tuned | severity_accuracy | +5.5 pts | +3.4 to +7.7 |
| tfidf_train12k → tuned | mean_metric_accuracy | +1.2 pts | +0.7 to +1.8 |
| tfidf_train12k → tuned | exact_vector_accuracy | +8.4 pts | +6.5 to +10.3 |
| base_retrieval → tuned | severity_accuracy | +17.2 pts | +14.7 to +19.9 |
| base_retrieval → tuned | mean_metric_accuracy | +9.8 pts | +8.9 to +10.8 |
| base_retrieval → tuned | exact_vector_accuracy | +22.4 pts | +20.1 to +24.7 |
| base_fewshot → tuned | severity_accuracy | +36.8 pts | +34.0 to +39.5 |
| base_fewshot → tuned | mean_metric_accuracy | +16.6 pts | +15.8 to +17.6 |
| base_fewshot → tuned | exact_vector_accuracy | +39.5 pts | +37.2 to +41.8 |
| base_zeroshot → tuned | severity_accuracy | +42.8 pts | +39.9 to +45.6 |
| base_zeroshot → tuned | mean_metric_accuracy | +48.4 pts | +46.7 to +50.0 |
| base_zeroshot → tuned | exact_vector_accuracy | +47.0 pts | +44.7 to +49.2 |
| vendor_cna → tuned | severity_accuracy | +20.5 pts | +15.8 to +25.0 |
| vendor_cna → tuned | mean_metric_accuracy | +9.2 pts | +7.9 to +10.6 |
| vendor_cna → tuned | exact_vector_accuracy | +40.0 pts | +36.4 to +43.7 |
| tuned → tuned_grammar | severity_accuracy | +0.0 pts | +0.0 to +0.2 |
| tuned → tuned_grammar | mean_metric_accuracy | +0.0 pts | -0.0 to +0.0 |
| tuned → tuned_grammar | exact_vector_accuracy | +0.0 pts | +0.0 to +0.0 |
