# Confidence calibration: run2 (2025 validation, n=2027)

Expected calibration error (lower is better): AV 0.012, AC 0.015, PR 0.030, UI 0.037, S 0.027, C 0.011, I 0.055, A 0.066, all 0.025

## Pooled reliability (all 8 metrics)

| Confidence | n | Mean confidence | Accuracy |
| --- | --- | --- | --- |
| 0.00-0.50 | 82 | 0.470 | 0.427 |
| 0.50-0.70 | 1068 | 0.614 | 0.611 |
| 0.70-0.80 | 649 | 0.751 | 0.678 |
| 0.80-0.90 | 930 | 0.857 | 0.780 |
| 0.90-0.95 | 1172 | 0.929 | 0.900 |
| 0.95-0.99 | 4137 | 0.976 | 0.962 |
| 0.99-1.00 | 8178 | 0.998 | 0.974 |

## Auto-accept only when every metric's confidence is at least t

| t | Coverage (mix) | Exact vector (mix) | Severity (mix) | cwe slice: coverage / exact | nocwe slice: coverage / exact |
| --- | --- | --- | --- | --- | --- |
| 0.00 | 100.0% | 57.5% | 72.6% | 100.0% / 68.0% | 100.0% / 53.6% |
| 0.50 | 95.2% | 58.9% | 73.3% | 97.7% / 69.2% | 94.3% / 55.1% |
| 0.70 | 49.3% | 70.5% | 82.8% | 58.7% / 79.3% | 45.8% / 67.2% |
| 0.80 | 31.9% | 78.1% | 89.2% | 40.7% / 86.8% | 28.6% / 74.8% |
| 0.90 | 16.8% | 89.2% | 95.8% | 23.7% / 90.1% | 14.3% / 88.8% |
| 0.95 | 9.1% | 95.1% | 98.0% | 11.2% / 94.8% | 8.3% / 95.2% |
