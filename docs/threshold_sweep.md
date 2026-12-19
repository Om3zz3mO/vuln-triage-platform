# Threshold sweep (TF-IDF + logistic regression, product-free)

Cutoffs are score quantiles over all test CVEs, so a budget is a review capacity (share of CVEs flagged), not a threshold tuned on labels. 'miss rate' = missed positives / dismissed CVEs; it is the false-negative rate among dismissed items that the audit loop must estimate. Intervals are Wilson 95%. The last column is the expected number of positives in a uniform random sample of 200 dismissed CVEs.

| view | budget | flagged | precision | recall | recall CI | missed | dismissed | miss rate % (dismissed) | miss CI % | expected misses in 200 random audits |
|---|---|---|---|---|---|---|---|---|---|---|
| all positives | 0.0050 | 318.0000 | 0.1384 | 0.1560 | 0.12-0.20 | 238.0000 | 63276.0000 | 0.3761 | 0.331-0.427 | 0.7523 |
| all positives | 0.0100 | 637.0000 | 0.0973 | 0.2200 | 0.18-0.27 | 220.0000 | 62957.0000 | 0.3494 | 0.306-0.399 | 0.6989 |
| all positives | 0.0200 | 1272.0000 | 0.0723 | 0.3260 | 0.27-0.38 | 190.0000 | 62322.0000 | 0.3049 | 0.265-0.351 | 0.6097 |
| all positives | 0.0500 | 3181.0000 | 0.0453 | 0.5110 | 0.45-0.57 | 138.0000 | 60413.0000 | 0.2284 | 0.193-0.270 | 0.4569 |
| all positives | 0.1000 | 6359.0000 | 0.0307 | 0.6910 | 0.64-0.74 | 87.0000 | 57235.0000 | 0.1520 | 0.123-0.187 | 0.3040 |
| all positives | 0.2000 | 12719.0000 | 0.0188 | 0.8480 | 0.80-0.88 | 43.0000 | 50875.0000 | 0.0845 | 0.063-0.114 | 0.1690 |
| all positives | 0.5000 | 31798.0000 | 0.0086 | 0.9720 | 0.95-0.99 | 8.0000 | 31796.0000 | 0.0252 | 0.013-0.050 | 0.0503 |
| excl. early-KEV | 0.0050 | 281.0000 | 0.0249 | 0.0520 | 0.03-0.10 | 127.0000 | 63165.0000 | 0.2011 | 0.169-0.239 | 0.4021 |
| excl. early-KEV | 0.0100 | 590.0000 | 0.0254 | 0.1120 | 0.07-0.18 | 119.0000 | 62856.0000 | 0.1893 | 0.158-0.226 | 0.3786 |
| excl. early-KEV | 0.0200 | 1209.0000 | 0.0240 | 0.2160 | 0.16-0.29 | 105.0000 | 62237.0000 | 0.1687 | 0.139-0.204 | 0.3374 |
| excl. early-KEV | 0.0500 | 3089.0000 | 0.0168 | 0.3880 | 0.31-0.47 | 82.0000 | 60357.0000 | 0.1359 | 0.109-0.169 | 0.2717 |
| excl. early-KEV | 0.1000 | 6246.0000 | 0.0131 | 0.6120 | 0.53-0.69 | 52.0000 | 57200.0000 | 0.0909 | 0.069-0.119 | 0.1818 |
| excl. early-KEV | 0.2000 | 12585.0000 | 0.0083 | 0.7840 | 0.71-0.84 | 29.0000 | 50861.0000 | 0.0570 | 0.040-0.082 | 0.1140 |
| excl. early-KEV | 0.5000 | 31654.0000 | 0.0041 | 0.9700 | 0.93-0.99 | 4.0000 | 31792.0000 | 0.0126 | 0.005-0.032 | 0.0252 |
