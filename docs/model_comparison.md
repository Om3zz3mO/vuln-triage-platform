# Model comparison

| model | PR-AUC | CI low | CI high | P@100 | P@R |
|---|---|---|---|---|---|
| Random (all positives) | 0.0044 |  |  |  |  |
| CVSS (all positives) | 0.0122 | 0.0096 | 0.0156 | 0.0700 | 0.0426 |
| EPSS (all positives) | 0.2769 | 0.2305 | 0.3326 | 0.5200 | 0.3511 |
| TF-IDF+LR (all positives) | 0.0803 | 0.0641 | 0.1112 | 0.1800 | 0.1418 |
| Grad. boosting (all positives) | 0.0701 | 0.0565 | 0.0991 | 0.1400 | 0.1312 |
| Random (excl. early-KEV) | 0.0021 |  |  |  |  |
| CVSS (excl. early-KEV) | 0.0066 | 0.0046 | 0.0103 | 0.0200 | 0.0224 |
| EPSS (excl. early-KEV) | 0.0527 | 0.0223 | 0.0936 | 0.1200 | 0.1045 |
| TF-IDF+LR (excl. early-KEV) | 0.0176 | 0.0123 | 0.0263 | 0.0500 | 0.0373 |
| Grad. boosting (excl. early-KEV) | 0.0231 | 0.0147 | 0.0344 | 0.0400 | 0.0448 |

Bootstrap 95% intervals: 200 resamples of test CVEs (seed 0). Gradient boosting chosen on 2023 validation from a 4-config grid ({'learning_rate': 0.05, 'max_leaf_nodes': 31, 'class_weight': None}); validation had only 129 positives, so the choice is weakly supported. Descriptions are scrubbed of strong exploitation phrases. Models were not tuned on the test set. P@R = precision at k = number of positives.
