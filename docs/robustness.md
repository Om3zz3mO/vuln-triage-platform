# Robustness

## Paired bootstrap differences (300 resamples, seed 0)

| view | difference (PR-AUC) | mean | CI low | CI high | share > 0 |
|---|---|---|---|---|---|
| all positives | EPSS - Grad. boosting | 0.2069 | 0.1583 | 0.2635 | 1.0000 |
| all positives | EPSS - TF-IDF+LR | 0.1963 | 0.1389 | 0.2537 | 1.0000 |
| all positives | Grad. boosting - TF-IDF+LR | -0.0106 | -0.0349 | 0.0141 | 0.1967 |
| excl. early-KEV | EPSS - Grad. boosting | 0.0316 | -0.0030 | 0.0734 | 0.9500 |
| excl. early-KEV | EPSS - TF-IDF+LR | 0.0378 | 0.0052 | 0.0795 | 0.9833 |
| excl. early-KEV | Grad. boosting - TF-IDF+LR | 0.0062 | -0.0027 | 0.0165 | 0.9267 |

A difference is only supported if its interval excludes 0.

## Test positives grouped by vendor familiarity

```
                                     cves  positives  base_rate_%
group                                                            
no product data                     16048          0         0.00
vendor not seen in train positives  25198         55         0.22
vendor seen in train positives      22348        227         1.02
```

| model | positive group | positives | median percentile | in top 1000 |
|---|---|---|---|---|
| EPSS | vendor not seen in train positives | 55.0000 | 0.9823 | 0.4727 |
| EPSS | vendor seen in train positives | 227.0000 | 0.9852 | 0.5066 |
| TF-IDF+LR | vendor not seen in train positives | 55.0000 | 0.8383 | 0.0182 |
| TF-IDF+LR | vendor seen in train positives | 227.0000 | 0.9762 | 0.3921 |
| Grad. boosting | vendor not seen in train positives | 55.0000 | 0.9259 | 0.1273 |
| Grad. boosting | vendor seen in train positives | 227.0000 | 0.9675 | 0.3348 |

Median percentile: 1.0 means ranked highest among all test CVEs. 'Vendor seen' = any vendor of the CVE appears in a training positive.
