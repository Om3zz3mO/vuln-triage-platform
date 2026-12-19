# Leakage check (description phrases)

## Prevalence of strong exploitation phrases

```
                  n  pct_with_phrase
split label                         
test  0       63312             1.99
      1         282             8.51
train 0      219721             1.18
      1        1053            13.87
```

Test positives by early-KEV flag:

```
             n  pct_with_phrase
early_kev                      
False      134              6.0
True       148             10.8
```

## Ablations (C=3, no class weights, scored on the test set)

| model | PR-AUC | P@100 | P@R |
|---|---|---|---|
| raw text + meta [all] | 0.1312 | 0.2900 | 0.1738 |
| raw text + meta [excl. early-KEV] | 0.0281 | 0.0600 | 0.0522 |
| scrubbed text + meta [all] | 0.0979 | 0.2200 | 0.1631 |
| scrubbed text + meta [excl. early-KEV] | 0.0209 | 0.0400 | 0.0373 |
| scrubbed text only [all] | 0.0639 | 0.1600 | 0.1099 |
| scrubbed text only [excl. early-KEV] | 0.0124 | 0.0100 | 0.0224 |
| meta only [all] | 0.0803 | 0.2600 | 0.1525 |
| meta only [excl. early-KEV] | 0.0205 | 0.0700 | 0.0672 |
