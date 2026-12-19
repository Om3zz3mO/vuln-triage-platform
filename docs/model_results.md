# Model results

| model | PR-AUC | P@100 | P@250 | P@500 | P@1000 | P@R |
|---|---|---|---|---|---|---|
| Random (all positives) | 0.0044 |  |  |  |  |  |
| CVSS (all positives) | 0.0122 | 0.0700 | 0.0440 | 0.0280 | 0.0190 | 0.0426 |
| EPSS (all positives) | 0.2769 | 0.5200 | 0.3840 | 0.2480 | 0.1410 | 0.3511 |
| TF-IDF+LR (all positives) | 0.0803 | 0.1800 | 0.1400 | 0.1240 | 0.0900 | 0.1418 |
| Random (excl. early-KEV) | 0.0021 |  |  |  |  |  |
| CVSS (excl. early-KEV) | 0.0066 | 0.0200 | 0.0280 | 0.0160 | 0.0140 | 0.0224 |
| EPSS (excl. early-KEV) | 0.0527 | 0.1200 | 0.0920 | 0.0520 | 0.0290 | 0.1045 |
| TF-IDF+LR (excl. early-KEV) | 0.0176 | 0.0500 | 0.0360 | 0.0320 | 0.0280 | 0.0373 |

Descriptions are scrubbed of sentences containing strong exploitation phrases (see leakage_check.md). Chosen on 2023 validation: C=0.3, class_weight=balanced. Recall within the model's top 1000 test CVEs: early-KEV positives 43.2%, other positives 19.4%. 'excl. early-KEV' drops positives already in KEV on or before their EPSS snapshot. P@R = precision at k = number of positives.
