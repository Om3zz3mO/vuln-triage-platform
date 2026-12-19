# Model comparison, including text-only transformers

## Test results (bootstrap 95% CIs, 300 resamples)

| model | PR-AUC | CI low | CI high | P@100 | P@R |
|---|---|---|---|---|---|
| Random (all positives) | 0.0044 |  |  |  |  |
| CVSS (all positives) | 0.0122 | 0.0094 | 0.0154 | 0.0700 | 0.0426 |
| EPSS (all positives) | 0.2769 | 0.2300 | 0.3330 | 0.5200 | 0.3511 |
| TF-IDF+LR (all positives) | 0.0803 | 0.0630 | 0.1113 | 0.1800 | 0.1418 |
| Grad. boosting (all positives) | 0.0701 | 0.0558 | 0.0981 | 0.1400 | 0.1312 |
| Text-only deberta (all positives) | 0.0314 | 0.0248 | 0.0425 | 0.0900 | 0.0638 |
| Text-only distilbert (all positives) | 0.0423 | 0.0336 | 0.0578 | 0.0800 | 0.0851 |
| Text-only roberta (all positives) | 0.0440 | 0.0330 | 0.0627 | 0.1000 | 0.0993 |
| Text-only securebert (all positives) | 0.0385 | 0.0303 | 0.0516 | 0.0600 | 0.0567 |
| Random (excl. early-KEV) | 0.0021 |  |  |  |  |
| CVSS (excl. early-KEV) | 0.0066 | 0.0047 | 0.0104 | 0.0200 | 0.0224 |
| EPSS (excl. early-KEV) | 0.0527 | 0.0238 | 0.0985 | 0.1200 | 0.1045 |
| TF-IDF+LR (excl. early-KEV) | 0.0176 | 0.0127 | 0.0275 | 0.0500 | 0.0373 |
| Grad. boosting (excl. early-KEV) | 0.0231 | 0.0165 | 0.0375 | 0.0400 | 0.0448 |
| Text-only deberta (excl. early-KEV) | 0.0096 | 0.0072 | 0.0151 | 0.0100 | 0.0075 |
| Text-only distilbert (excl. early-KEV) | 0.0139 | 0.0101 | 0.0222 | 0.0200 | 0.0224 |
| Text-only roberta (excl. early-KEV) | 0.0146 | 0.0100 | 0.0311 | 0.0300 | 0.0224 |
| Text-only securebert (excl. early-KEV) | 0.0127 | 0.0094 | 0.0199 | 0.0100 | 0.0149 |

## EPSS minus each text-only transformer (paired)

| view | EPSS minus | mean | CI low | CI high |
|---|---|---|---|---|
| all positives | Text-only deberta | 0.2478 | 0.1983 | 0.3028 |
| all positives | Text-only distilbert | 0.2363 | 0.1850 | 0.2926 |
| all positives | Text-only roberta | 0.2341 | 0.1839 | 0.2919 |
| all positives | Text-only securebert | 0.2405 | 0.1870 | 0.2967 |
| excl. early-KEV | Text-only deberta | 0.0461 | 0.0127 | 0.0891 |
| excl. early-KEV | Text-only distilbert | 0.0413 | 0.0073 | 0.0834 |
| excl. early-KEV | Text-only roberta | 0.0397 | 0.0070 | 0.0807 |
| excl. early-KEV | Text-only securebert | 0.0429 | 0.0098 | 0.0858 |

An EPSS lead is only supported if the interval excludes 0.

## Vendor familiarity (test positives)

| model | positive group | positives | median percentile | in top 1000 |
|---|---|---|---|---|
| EPSS | vendor seen | 227.0000 | 0.9852 | 0.5066 |
| EPSS | vendor not seen | 55.0000 | 0.9823 | 0.4727 |
| TF-IDF+LR | vendor seen | 227.0000 | 0.9762 | 0.3921 |
| TF-IDF+LR | vendor not seen | 55.0000 | 0.8383 | 0.0182 |
| Grad. boosting | vendor seen | 227.0000 | 0.9675 | 0.3348 |
| Grad. boosting | vendor not seen | 55.0000 | 0.9259 | 0.1273 |
| Text-only deberta | vendor seen | 227.0000 | 0.9172 | 0.1982 |
| Text-only deberta | vendor not seen | 55.0000 | 0.8854 | 0.1273 |
| Text-only distilbert | vendor seen | 227.0000 | 0.9507 | 0.2511 |
| Text-only distilbert | vendor not seen | 55.0000 | 0.8913 | 0.1273 |
| Text-only roberta | vendor seen | 227.0000 | 0.9404 | 0.2379 |
| Text-only roberta | vendor not seen | 55.0000 | 0.8936 | 0.2182 |
| Text-only securebert | vendor seen | 227.0000 | 0.9410 | 0.2775 |
| Text-only securebert | vendor not seen | 55.0000 | 0.7943 | 0.0909 |

## Cost and training details

| model | params (M) | sec/epoch | peak GPU GB | best epoch | val PR-AUC (best) | total min | non-finite losses |
|---|---|---|---|---|---|---|---|
| microsoft/deberta-v3-base | 184.4000 | 357.7000 | 12.9700 | 3.0000 | 0.0514 | 40.2000 | 0.0000 |
| distilbert-base-uncased | 67.0000 | 102.9000 | 4.0200 | 2.0000 | 0.0529 | 12.2000 | 0.0000 |
| roberta-base | 124.6000 | 200.8000 | 6.7500 | 3.0000 | 0.0405 | 23.0000 | 0.0000 |
| ehsanaghaei/SecureBERT | 124.6000 | 197.6000 | 6.7400 | 3.0000 | 0.0564 | 22.5000 | 0.0000 |

All transformers: identical seed, max length 256, 3 epochs, batch size 32, learning rate 3e-5, all train positives plus 20,000 fresh random negatives per epoch, input = scrubbed description only. Epoch chosen on the 2023 validation split, then retrained on all of train. Hyperparameters were not tuned per model, so a model whose optimum differs from these settings is disadvantaged.
