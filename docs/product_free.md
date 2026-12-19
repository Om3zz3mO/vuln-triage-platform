# Product-free sensitivity analysis

16,048 test CVEs have no product data and none of them is a positive. If NVD adds product data to exploited CVEs earlier than to others, 'has product data' leaks the label. This analysis retrains gradient boosting and TF-IDF+LR without any product or vendor features (same grid and 2023 validation protocol; GB: see script output; LR: C=3, class_weight=None) and evaluates on all test CVEs and on the subset that has product data.

## Results (bootstrap 95% CIs, 200 resamples)

| subset | view | model | positives | PR-AUC | CI low | CI high | P@100 | P@R |
|---|---|---|---|---|---|---|---|---|
| all test CVEs | all positives | Random | 282.0000 | 0.0044 |  |  |  |  |
| all test CVEs | all positives | EPSS | 282.0000 | 0.2769 | 0.2305 | 0.3326 | 0.5200 | 0.3511 |
| all test CVEs | all positives | CVSS | 282.0000 | 0.0122 | 0.0096 | 0.0156 | 0.0700 | 0.0426 |
| all test CVEs | all positives | GB with products | 282.0000 | 0.0701 | 0.0565 | 0.0991 | 0.1400 | 0.1312 |
| all test CVEs | all positives | GB product-free | 282.0000 | 0.0387 | 0.0274 | 0.0620 | 0.1300 | 0.0674 |
| all test CVEs | all positives | LR with products | 282.0000 | 0.0803 | 0.0641 | 0.1112 | 0.1800 | 0.1418 |
| all test CVEs | all positives | LR product-free | 282.0000 | 0.0776 | 0.0565 | 0.1096 | 0.2000 | 0.1241 |
| all test CVEs | excl. early-KEV | Random | 134.0000 | 0.0021 |  |  |  |  |
| all test CVEs | excl. early-KEV | EPSS | 134.0000 | 0.0527 | 0.0225 | 0.1092 | 0.1200 | 0.1045 |
| all test CVEs | excl. early-KEV | CVSS | 134.0000 | 0.0066 | 0.0049 | 0.0107 | 0.0200 | 0.0224 |
| all test CVEs | excl. early-KEV | GB with products | 134.0000 | 0.0231 | 0.0162 | 0.0359 | 0.0400 | 0.0448 |
| all test CVEs | excl. early-KEV | GB product-free | 134.0000 | 0.0151 | 0.0092 | 0.0366 | 0.0400 | 0.0299 |
| all test CVEs | excl. early-KEV | LR with products | 134.0000 | 0.0176 | 0.0134 | 0.0276 | 0.0500 | 0.0373 |
| all test CVEs | excl. early-KEV | LR product-free | 134.0000 | 0.0154 | 0.0117 | 0.0230 | 0.0200 | 0.0224 |
| has product data | all positives | Random | 282.0000 | 0.0059 |  |  |  |  |
| has product data | all positives | EPSS | 282.0000 | 0.2961 | 0.2416 | 0.3711 | 0.5300 | 0.3617 |
| has product data | all positives | CVSS | 282.0000 | 0.0201 | 0.0141 | 0.0304 | 0.1200 | 0.0567 |
| has product data | all positives | GB with products | 282.0000 | 0.0728 | 0.0560 | 0.0981 | 0.1400 | 0.1312 |
| has product data | all positives | GB product-free | 282.0000 | 0.0447 | 0.0289 | 0.0715 | 0.1400 | 0.0709 |
| has product data | all positives | LR with products | 282.0000 | 0.0841 | 0.0652 | 0.1120 | 0.1900 | 0.1418 |
| has product data | all positives | LR product-free | 282.0000 | 0.0838 | 0.0632 | 0.1170 | 0.2000 | 0.1312 |
| has product data | excl. early-KEV | Random | 134.0000 | 0.0028 |  |  |  |  |
| has product data | excl. early-KEV | EPSS | 134.0000 | 0.0589 | 0.0310 | 0.1072 | 0.1200 | 0.1418 |
| has product data | excl. early-KEV | CVSS | 134.0000 | 0.0121 | 0.0062 | 0.0243 | 0.0700 | 0.0672 |
| has product data | excl. early-KEV | GB with products | 134.0000 | 0.0243 | 0.0171 | 0.0366 | 0.0400 | 0.0448 |
| has product data | excl. early-KEV | GB product-free | 134.0000 | 0.0179 | 0.0110 | 0.0396 | 0.0400 | 0.0299 |
| has product data | excl. early-KEV | LR with products | 134.0000 | 0.0191 | 0.0134 | 0.0270 | 0.0500 | 0.0373 |
| has product data | excl. early-KEV | LR product-free | 134.0000 | 0.0177 | 0.0133 | 0.0268 | 0.0200 | 0.0224 |

PR-AUC values are not comparable across subsets because their base rates differ.

## Paired differences

| subset | view | difference | mean | CI low | CI high |
|---|---|---|---|---|---|
| all test CVEs | all positives | GB with products - GB product-free | 0.0324 | 0.0118 | 0.0536 |
| all test CVEs | all positives | LR with products - LR product-free | 0.0033 | -0.0123 | 0.0184 |
| all test CVEs | all positives | GB product-free - LR product-free | -0.0393 | -0.0694 | -0.0121 |
| all test CVEs | excl. early-KEV | GB with products - GB product-free | 0.0073 | -0.0077 | 0.0177 |
| all test CVEs | excl. early-KEV | LR with products - LR product-free | 0.0025 | -0.0012 | 0.0078 |
| all test CVEs | excl. early-KEV | GB product-free - LR product-free | 0.0011 | -0.0069 | 0.0169 |
| has product data | all positives | GB with products - GB product-free | 0.0274 | 0.0055 | 0.0499 |
| has product data | all positives | LR with products - LR product-free | 0.0014 | -0.0168 | 0.0185 |
| has product data | all positives | GB product-free - LR product-free | -0.0377 | -0.0650 | -0.0105 |
| has product data | excl. early-KEV | GB with products - GB product-free | 0.0051 | -0.0093 | 0.0149 |
| has product data | excl. early-KEV | LR with products - LR product-free | 0.0014 | -0.0024 | 0.0058 |
| has product data | excl. early-KEV | GB product-free - LR product-free | 0.0021 | -0.0078 | 0.0183 |
