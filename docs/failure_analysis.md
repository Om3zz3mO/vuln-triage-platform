# Failure analysis (serving model, 5% review budget)

Of 138 positives missed by the model at the 5% budget, 77 are in EPSS's own top 5% (23 of them not early-KEV).

## Recall by early_kev

| early_kev | positives | caught | recall |
|---|---|---|---|
| False | 134 | 52 | 0.388 |
| True | 148 | 92 | 0.622 |

## Recall by cvss_band

| cvss_band | positives | caught | recall |
|---|---|---|---|
| 7-8.9 | 136 | 68 | 0.500 |
| <7 | 35 | 2 | 0.057 |
| >=9 | 111 | 74 | 0.667 |

## Recall by quarter

| quarter | positives | caught | recall |
|---|---|---|---|
| 2024Q1 | 35 | 22 | 0.629 |
| 2024Q2 | 39 | 21 | 0.538 |
| 2024Q3 | 47 | 25 | 0.532 |
| 2024Q4 | 44 | 25 | 0.568 |
| 2025Q1 | 60 | 24 | 0.400 |
| 2025Q2 | 57 | 27 | 0.474 |

## Precision among flagged, by CVSS band

| cvss_band | flagged | positives | precision |
|---|---|---|---|
| 7-8.9 | 1885 | 68 | 0.036 |
| <7 | 159 | 2 | 0.013 |
| >=9 | 1137 | 74 | 0.065 |
