# Baseline results

| model | PR-AUC | P@100 | P@250 | P@500 | P@1000 | P@R |
|---|---|---|---|---|---|---|
| Random (all positives) | 0.0044 |  |  |  |  |  |
| CVSS (all positives) | 0.0122 | 0.0700 | 0.0440 | 0.0280 | 0.0190 | 0.0426 |
| EPSS (all positives) | 0.2769 | 0.5200 | 0.3840 | 0.2480 | 0.1410 | 0.3511 |
| Random (excl. early-KEV) | 0.0021 |  |  |  |  |  |
| CVSS (excl. early-KEV) | 0.0066 | 0.0200 | 0.0280 | 0.0160 | 0.0140 | 0.0224 |
| EPSS (excl. early-KEV) | 0.0527 | 0.1200 | 0.0920 | 0.0520 | 0.0290 | 0.1045 |

Test set: 63594 CVEs, 282 positives (0.443%). CVSS >= 9 flags 8196 CVEs (12.9%): precision 1.35%, recall 39.36%. EPSS missing for 513 CVEs (scored 0). EPSS snapshot lag: median 16 days, max 72. 148 positives were already in KEV on or before their EPSS snapshot; the 'excl. early-KEV' rows drop them (134 positives remain, 63446 CVEs). P@R = precision at k = number of positives. Ties broken randomly (seed 0).
