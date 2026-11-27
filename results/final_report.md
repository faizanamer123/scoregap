# Results on the frozen 2026 test set

Test rows: 2000 CVEs published in 2026, labels = NIST's own CVSS v3.1 vector (and CWE where NIST gave one).
Invalid or unparseable output counts as wrong. 95% bootstrap intervals in brackets.

## Headline

| System | Valid output | Mean per-metric acc. | Exact vector | Severity band | Score MAE (valid only) | CWE acc. (n=572) |
| --- | --- | --- | --- | --- | --- | --- |
| tfidf_r3_new80k | 100.0% | 87.8% [87.2%–88.4%] | 46.2% [44.0%–48.4%] | 66.1% [64.1%–68.2%] | 0.93 | 70.5% |
| majority | 100.0% | 65.9% [65.0%–66.8%] | 9.9% [8.6%–11.2%] | 14.5% [13.1%–16.1%] | 2.77 | 31.5% |
| tfidf_train12k | 100.0% | 86.2% [85.4%–86.8%] | 41.0% [38.9%–43.2%] | 60.9% [58.8%–63.0%] | 1.04 | 64.5% |
| tfidf_train20k | 100.0% | 86.7% [86.0%–87.3%] | 42.4% [40.2%–44.7%] | 61.8% [59.6%–63.8%] | 1.01 | 64.7% |
| base_zeroshot | 63.7% | 39.0% [37.7%–40.5%] | 2.4% [1.7%–3.0%] | 23.6% [21.9%–25.6%] | 1.55 | 1.9% |
| base_fewshot | 100.0% | 70.8% [69.9%–71.6%] | 9.9% [8.6%–11.2%] | 29.6% [27.5%–31.4%] | 1.75 | 18.9% |
| base_retrieval | 97.9% | 77.6% [76.7%–78.5%] | 27.0% [25.1%–28.9%] | 49.2% [47.0%–51.4%] | 1.32 | 39.7% |
| base4b_zeroshot | 99.2% | 63.8% [62.9%–64.8%] | 6.8% [5.8%–8.0%] | 43.1% [41.1%–45.2%] | 1.77 | 12.2% |
| base4b_fewshot | 94.2% | 72.1% [71.0%–73.3%] | 19.1% [17.5%–20.8%] | 35.5% [33.5%–37.6%] | 1.75 | 13.6% |
| tuned | 100.0% | 87.4% [86.7%–88.1%] | 49.4% [47.1%–51.5%] | 66.4% [64.2%–68.4%] | 0.90 | 57.9% |
| tuned_grammar | 100.0% | 87.4% [86.7%–88.1%] | 49.4% [47.1%–51.5%] | 66.5% [64.2%–68.5%] | 0.90 | 57.9% |
| tuned_r3a | 100.0% | 89.6% [89.0%–90.2%] | 55.5% [53.2%–57.5%] | 69.9% [68.0%–71.9%] | 0.77 | 69.2% |
| tuned_r3a_grammar | 100.0% | 89.6% [89.0%–90.2%] | 55.5% [53.2%–57.5%] | 69.8% [67.9%–71.8%] | 0.77 | 69.2% |
| vendor_cna | 100.0% | 77.9% [76.9%–78.7%] | 6.7% [5.0%–8.1%] | 43.3% [40.3%–46.5%] | 1.53 | 9.8% |

## Per-metric accuracy

| System | AV | AC | PR | UI | S | C | I | A |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| tfidf_r3_new80k | 92.0% | 96.4% | 80.8% | 92.7% | 93.2% | 81.0% | 81.2% | 85.1% |
| majority | 66.2% | 94.4% | 46.6% | 81.0% | 85.4% | 50.0% | 42.6% | 61.1% |
| tfidf_train12k | 89.6% | 96.1% | 77.8% | 90.4% | 93.0% | 79.1% | 78.5% | 84.8% |
| tfidf_train20k | 90.2% | 96.3% | 78.0% | 91.9% | 93.0% | 79.4% | 79.5% | 85.0% |
| base_zeroshot | 40.1% | 50.2% | 31.8% | 51.4% | 53.9% | 30.8% | 29.0% | 25.1% |
| base_fewshot | 67.0% | 94.3% | 50.4% | 85.0% | 88.2% | 55.8% | 60.4% | 64.9% |
| base_retrieval | 84.6% | 92.7% | 68.0% | 86.0% | 86.5% | 65.8% | 64.8% | 72.5% |
| base4b_zeroshot | 65.6% | 53.4% | 40.7% | 86.4% | 84.8% | 56.7% | 65.9% | 57.1% |
| base4b_fewshot | 76.3% | 88.4% | 62.7% | 79.1% | 81.8% | 59.5% | 59.4% | 69.8% |
| tuned | 91.2% | 96.4% | 81.8% | 91.8% | 92.2% | 81.2% | 83.4% | 81.3% |
| tuned_grammar | 91.2% | 96.4% | 81.8% | 91.8% | 92.2% | 81.2% | 83.4% | 81.4% |
| tuned_r3a | 92.6% | 96.6% | 84.5% | 93.3% | 94.4% | 84.7% | 85.5% | 85.2% |
| tuned_r3a_grammar | 92.6% | 96.6% | 84.5% | 93.3% | 94.4% | 84.7% | 85.5% | 85.1% |
| vendor_cna | 91.7% | 73.3% | 79.0% | 88.1% | 81.4% | 71.9% | 71.0% | 66.5% |

## Against the vendor's own score (n=923 test CVEs where the vendor also published a vector)

| System | Severity band matches NIST | Exact vector | Mean per-metric acc. |
| --- | --- | --- | --- |
| tfidf_r3_new80k | 63.9% | 41.4% | 86.5% |
| majority | 19.2% | 13.0% | 68.7% |
| tfidf_train12k | 57.5% | 36.7% | 84.8% |
| tfidf_train20k | 57.9% | 37.8% | 85.3% |
| base_zeroshot | 23.0% | 2.8% | 38.2% |
| base_fewshot | 34.7% | 12.2% | 71.3% |
| base_retrieval | 48.1% | 23.1% | 77.7% |
| base4b_zeroshot | 45.3% | 9.8% | 68.1% |
| base4b_fewshot | 40.4% | 22.6% | 72.5% |
| tuned | 63.8% | 46.7% | 87.1% |
| tuned_grammar | 63.9% | 46.7% | 87.1% |
| tuned_r3a | 66.5% | 50.5% | 88.6% |
| tuned_r3a_grammar | 66.4% | 50.5% | 88.6% |
| vendor_cna | 43.3% | 6.7% | 77.9% |

## By subgroup (severity-band accuracy / mean per-metric accuracy)

| Subgroup | n | tfidf_r3_new80k | majority | tfidf_train12k | tfidf_train20k | base_zeroshot | base_fewshot | base_retrieval | base4b_zeroshot | base4b_fewshot | tuned | tuned_grammar | tuned_r3a | tuned_r3a_grammar | vendor_cna |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| vendor_also_scored | 923 | 63.9% / 86.5% | 19.2% / 68.7% | 57.5% / 84.8% | 57.9% / 85.3% | 23.0% / 38.2% | 34.7% / 71.3% | 48.1% / 77.7% | 45.3% / 68.1% | 40.4% / 72.5% | 63.8% / 87.1% | 63.9% / 87.1% | 66.5% / 88.6% | 66.4% / 88.6% | 43.3% / 77.9% |
| short_description_lt_150_chars | 155 | 61.3% / 86.0% | 13.5% / 69.0% | 57.4% / 84.4% | 57.4% / 84.6% | 31.6% / 46.3% | 37.4% / 72.3% | 46.5% / 79.9% | 43.9% / 70.0% | 41.9% / 77.5% | 56.1% / 85.8% | 56.1% / 85.8% | 60.6% / 87.9% | 60.6% / 87.9% | 58.8% / 78.5% |
| long_description_gt_1000_chars | 193 | 76.7% / 90.5% | 3.6% / 55.8% | 69.9% / 89.2% | 72.0% / 89.8% | 9.8% / 25.3% | 12.4% / 65.5% | 37.8% / 64.1% | 47.7% / 54.4% | 17.6% / 66.8% | 76.7% / 89.9% | 76.7% / 89.9% | 83.9% / 92.6% | 83.9% / 92.6% | 44.8% / 81.0% |
| least_similar_to_training_lt_0.2 | 1187 | 61.6% / 86.1% | 11.8% / 63.9% | 55.6% / 84.5% | 58.2% / 85.1% | 24.8% / 39.9% | 25.0% / 69.1% | 45.0% / 76.1% | 42.5% / 60.8% | 29.8% / 70.5% | 62.9% / 85.3% | 62.9% / 85.3% | 66.5% / 87.8% | 66.5% / 87.8% | 45.6% / 79.9% |
| most_similar_to_training_ge_0.5 | 130 | 68.5% / 89.1% | 13.1% / 66.7% | 66.9% / 87.2% | 66.2% / 87.4% | 22.3% / 42.0% | 26.9% / 69.7% | 58.5% / 80.8% | 41.5% / 66.7% | 40.0% / 75.0% | 66.9% / 86.9% | 66.9% / 86.9% | 72.3% / 90.3% | 72.3% / 90.3% | 42.9% / 71.2% |
| linux_kernel | 319 | 86.8% / 96.5% | 0.0% / 53.7% | 85.3% / 95.6% | 85.9% / 95.8% | 20.1% / 32.7% | 15.7% / 68.4% | 57.4% / 79.4% | 42.0% / 51.4% | 20.7% / 70.4% | 85.0% / 95.3% | 85.0% / 95.3% | 90.3% / 97.1% | 90.3% / 97.1% | 42.1% / 73.7% |
| not_linux_kernel | 1681 | 62.2% / 86.2% | 17.3% / 68.2% | 56.3% / 84.4% | 57.2% / 84.9% | 24.3% / 40.3% | 32.2% / 71.2% | 47.7% / 77.2% | 43.3% / 66.2% | 38.4% / 72.4% | 62.9% / 85.9% | 62.9% / 85.9% | 66.0% / 88.2% | 66.0% / 88.2% | 43.4% / 77.9% |
| wordpress | 1 | 0.0% / 87.5% | 0.0% / 75.0% | 0.0% / 75.0% | 0.0% / 87.5% | 100.0% / 100.0% | 100.0% / 75.0% | 0.0% / 87.5% | 100.0% / 62.5% | 0.0% / 75.0% | 100.0% / 100.0% | 100.0% / 100.0% | 100.0% / 100.0% | 100.0% / 100.0% | 100.0% / 87.5% |
| published_before_2026-04-15 | 901 | 65.6% / 87.5% | 18.5% / 66.3% | 59.5% / 85.7% | 61.2% / 86.1% | 20.0% / 38.3% | 32.4% / 71.4% | 51.1% / 77.2% | 42.6% / 63.9% | 37.6% / 71.9% | 66.7% / 87.5% | 66.7% / 87.4% | 70.1% / 89.7% | 70.1% / 89.7% | 43.4% / 76.4% |
| published_from_2026-04-15 | 1099 | 66.6% / 88.0% | 11.3% / 65.6% | 62.1% / 86.6% | 62.2% / 87.1% | 26.7% / 39.7% | 27.3% / 70.2% | 47.7% / 77.9% | 43.5% / 63.8% | 33.8% / 72.3% | 66.2% / 87.4% | 66.2% / 87.4% | 69.7% / 89.5% | 69.6% / 89.5% | 43.2% / 79.3% |

## Paired differences (second minus first, 95% bootstrap CI)

| Comparison | Statistic | Difference | 95% CI |
| --- | --- | --- | --- |
| tfidf_r3_new80k → tuned_r3a | severity_accuracy | +3.7 pts | +1.8 to +5.6 |
| tfidf_r3_new80k → tuned_r3a | mean_metric_accuracy | +1.8 pts | +1.3 to +2.3 |
| tfidf_r3_new80k → tuned_r3a | exact_vector_accuracy | +9.2 pts | +7.5 to +11.2 |
| tfidf_train20k → tuned | severity_accuracy | +4.6 pts | +2.5 to +6.7 |
| tfidf_train20k → tuned | mean_metric_accuracy | +0.8 pts | +0.2 to +1.3 |
| tfidf_train20k → tuned | exact_vector_accuracy | +7.0 pts | +5.0 to +8.9 |
| tuned → tuned_r3a | severity_accuracy | +3.5 pts | +1.6 to +5.3 |
| tuned → tuned_r3a | mean_metric_accuracy | +2.2 pts | +1.7 to +2.7 |
| tuned → tuned_r3a | exact_vector_accuracy | +6.0 pts | +4.4 to +7.8 |
| tfidf_train20k → tuned_r3a | severity_accuracy | +8.1 pts | +6.2 to +10.1 |
| tfidf_train20k → tuned_r3a | mean_metric_accuracy | +3.0 pts | +2.5 to +3.4 |
| tfidf_train20k → tuned_r3a | exact_vector_accuracy | +13.0 pts | +11.0 to +15.0 |
| base_zeroshot → tuned_r3a | severity_accuracy | +46.2 pts | +43.4 to +48.9 |
| base_zeroshot → tuned_r3a | mean_metric_accuracy | +50.6 pts | +48.9 to +52.1 |
| base_zeroshot → tuned_r3a | exact_vector_accuracy | +53.1 pts | +51.0 to +55.0 |
| base_retrieval → tuned_r3a | severity_accuracy | +20.7 pts | +18.0 to +23.2 |
| base_retrieval → tuned_r3a | mean_metric_accuracy | +12.0 pts | +11.1 to +12.9 |
| base_retrieval → tuned_r3a | exact_vector_accuracy | +28.4 pts | +25.9 to +30.6 |
| base4b_fewshot → tuned_r3a | severity_accuracy | +34.3 pts | +31.6 to +36.9 |
| base4b_fewshot → tuned_r3a | mean_metric_accuracy | +17.5 pts | +16.4 to +18.7 |
| base4b_fewshot → tuned_r3a | exact_vector_accuracy | +36.4 pts | +34.1 to +38.5 |
| tuned_r3a → tuned_r3a_grammar | severity_accuracy | -0.0 pts | -0.2 to +0.0 |
| tuned_r3a → tuned_r3a_grammar | mean_metric_accuracy | -0.0 pts | -0.0 to +0.0 |
| tuned_r3a → tuned_r3a_grammar | exact_vector_accuracy | +0.0 pts | +0.0 to +0.0 |
