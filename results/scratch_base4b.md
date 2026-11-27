# Results on the frozen 2026 test set

Test rows: 2000 CVEs published in 2026, labels = NIST's own CVSS v3.1 vector (and CWE where NIST gave one).
Invalid or unparseable output counts as wrong. 95% bootstrap intervals in brackets.

## Headline

| System | Valid output | Mean per-metric acc. | Exact vector | Severity band | Score MAE (valid only) | CWE acc. (n=572) |
| --- | --- | --- | --- | --- | --- | --- |
| base_zeroshot | 63.7% | 39.0% [37.7%–40.5%] | 2.4% [1.7%–3.0%] | 23.6% [21.9%–25.6%] | 1.55 | 1.9% |
| base_fewshot | 100.0% | 70.8% [69.9%–71.6%] | 9.9% [8.6%–11.2%] | 29.6% [27.5%–31.4%] | 1.75 | 18.9% |
| base4b_zeroshot | 99.2% | 63.8% [62.9%–64.8%] | 6.8% [5.8%–8.0%] | 43.1% [41.1%–45.2%] | 1.77 | 12.2% |
| base4b_fewshot | 94.2% | 72.1% [71.0%–73.3%] | 19.1% [17.5%–20.8%] | 35.5% [33.5%–37.6%] | 1.75 | 13.6% |
| base_retrieval | 97.9% | 77.6% [76.7%–78.5%] | 27.0% [25.1%–28.9%] | 49.2% [47.0%–51.4%] | 1.32 | 39.7% |
| tfidf_train20k | 100.0% | 86.7% [86.0%–87.3%] | 42.4% [40.2%–44.7%] | 61.8% [59.6%–63.8%] | 1.01 | 64.7% |
| tuned | 100.0% | 87.4% [86.7%–88.1%] | 49.4% [47.1%–51.5%] | 66.4% [64.2%–68.4%] | 0.90 | 57.9% |

## Per-metric accuracy

| System | AV | AC | PR | UI | S | C | I | A |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| base_zeroshot | 40.1% | 50.2% | 31.8% | 51.4% | 53.9% | 30.8% | 29.0% | 25.1% |
| base_fewshot | 67.0% | 94.3% | 50.4% | 85.0% | 88.2% | 55.8% | 60.4% | 64.9% |
| base4b_zeroshot | 65.6% | 53.4% | 40.7% | 86.4% | 84.8% | 56.7% | 65.9% | 57.1% |
| base4b_fewshot | 76.3% | 88.4% | 62.7% | 79.1% | 81.8% | 59.5% | 59.4% | 69.8% |
| base_retrieval | 84.6% | 92.7% | 68.0% | 86.0% | 86.5% | 65.8% | 64.8% | 72.5% |
| tfidf_train20k | 90.2% | 96.3% | 78.0% | 91.9% | 93.0% | 79.4% | 79.5% | 85.0% |
| tuned | 91.2% | 96.4% | 81.8% | 91.8% | 92.2% | 81.2% | 83.4% | 81.3% |

## Against the vendor's own score (n=923 test CVEs where the vendor also published a vector)

| System | Severity band matches NIST | Exact vector | Mean per-metric acc. |
| --- | --- | --- | --- |
| base_zeroshot | 23.0% | 2.8% | 38.2% |
| base_fewshot | 34.7% | 12.2% | 71.3% |
| base4b_zeroshot | 45.3% | 9.8% | 68.1% |
| base4b_fewshot | 40.4% | 22.6% | 72.5% |
| base_retrieval | 48.1% | 23.1% | 77.7% |
| tfidf_train20k | 57.9% | 37.8% | 85.3% |
| tuned | 63.8% | 46.7% | 87.1% |

## By subgroup (severity-band accuracy / mean per-metric accuracy)

| Subgroup | n | base_zeroshot | base_fewshot | base4b_zeroshot | base4b_fewshot | base_retrieval | tfidf_train20k | tuned |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| vendor_also_scored | 923 | 23.0% / 38.2% | 34.7% / 71.3% | 45.3% / 68.1% | 40.4% / 72.5% | 48.1% / 77.7% | 57.9% / 85.3% | 63.8% / 87.1% |
| short_description_lt_150_chars | 155 | 31.6% / 46.3% | 37.4% / 72.3% | 43.9% / 70.0% | 41.9% / 77.5% | 46.5% / 79.9% | 57.4% / 84.6% | 56.1% / 85.8% |
| long_description_gt_1000_chars | 193 | 9.8% / 25.3% | 12.4% / 65.5% | 47.7% / 54.4% | 17.6% / 66.8% | 37.8% / 64.1% | 72.0% / 89.8% | 76.7% / 89.9% |
| least_similar_to_training_lt_0.2 | 1187 | 24.8% / 39.9% | 25.0% / 69.1% | 42.5% / 60.8% | 29.8% / 70.5% | 45.0% / 76.1% | 58.2% / 85.1% | 62.9% / 85.3% |
| most_similar_to_training_ge_0.5 | 130 | 22.3% / 42.0% | 26.9% / 69.7% | 41.5% / 66.7% | 40.0% / 75.0% | 58.5% / 80.8% | 66.2% / 87.4% | 66.9% / 86.9% |
| linux_kernel | 319 | 20.1% / 32.7% | 15.7% / 68.4% | 42.0% / 51.4% | 20.7% / 70.4% | 57.4% / 79.4% | 85.9% / 95.8% | 85.0% / 95.3% |
| not_linux_kernel | 1681 | 24.3% / 40.3% | 32.2% / 71.2% | 43.3% / 66.2% | 38.4% / 72.4% | 47.7% / 77.2% | 57.2% / 84.9% | 62.9% / 85.9% |
| wordpress | 1 | 100.0% / 100.0% | 100.0% / 75.0% | 100.0% / 62.5% | 0.0% / 75.0% | 0.0% / 87.5% | 0.0% / 87.5% | 100.0% / 100.0% |
| published_before_2026-04-15 | 901 | 20.0% / 38.3% | 32.4% / 71.4% | 42.6% / 63.9% | 37.6% / 71.9% | 51.1% / 77.2% | 61.2% / 86.1% | 66.7% / 87.5% |
| published_from_2026-04-15 | 1099 | 26.7% / 39.7% | 27.3% / 70.2% | 43.5% / 63.8% | 33.8% / 72.3% | 47.7% / 77.9% | 62.2% / 87.1% | 66.2% / 87.4% |

## Paired differences (second minus first, 95% bootstrap CI)

| Comparison | Statistic | Difference | 95% CI |
| --- | --- | --- | --- |
| base4b_fewshot → tuned | severity_accuracy | +30.9 pts | +28.2 to +33.3 |
| base4b_fewshot → tuned | mean_metric_accuracy | +15.3 pts | +14.1 to +16.5 |
| base4b_fewshot → tuned | exact_vector_accuracy | +30.3 pts | +28.0 to +32.5 |
| base4b_zeroshot → tuned | severity_accuracy | +23.3 pts | +20.4 to +26.1 |
| base4b_zeroshot → tuned | mean_metric_accuracy | +23.6 pts | +22.5 to +24.6 |
| base4b_zeroshot → tuned | exact_vector_accuracy | +42.6 pts | +40.2 to +44.8 |
