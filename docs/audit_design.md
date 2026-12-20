# Audit design

The review budget dismisses most CVEs. The audit loop samples dismissed CVEs for human review so the project can (1) look at what the model misses and (2) estimate how often a dismissal was wrong. This page records how the sample is drawn and what the estimate can and cannot say. Simulation details: [audit_simulation.md](audit_simulation.md).

## What the simulation found

Test set, 5% review budget: 60,413 dismissed CVEs, 138 of them KEV positives (0.228%). Strata are shares of the dismissed CVEs by score, nearest the cutoff first.

| Stratum | Share of dismissed | CVEs | Positives | Miss rate | Share of all misses |
|---|---:|---:|---:|---:|---:|
| 1 (nearest cutoff) | 3% | 1,812 | 27 | 1.49% | 19.6% |
| 2 | 7% | 4,229 | 45 | 1.06% | 32.6% |
| 3 | 20% | 12,083 | 47 | 0.39% | 34.1% |
| 4 (lowest scores) | 70% | 42,289 | 19 | 0.045% | 13.8% |

- The 30% of dismissed CVEs closest to the cutoff hold 86% of the misses.
- Simple random sampling needs about 4,400 audits to expect 10 misses. 200 random audits find none 63% of the time.
- Stratifying makes audits find misses far more often (no miss found in 21% of 200-item equal-allocation audits, 4% at 400).
- Stratifying does not make the estimated rate precise. The standard deviation of the estimate divided by the true rate is 133% at 200 audits, 91% at 400 and 62% at 800 (equal allocation).
- Near-cutoff-heavy allocation finds misses most often but gives the worst estimate of the overall rate.
- The interval used in the simulation was far too wide to be informative (median width 1.3 percentage points against a true rate of 0.23%) and is not used.

## Decision

- Equal allocation across the four strata. Target 400 audits (100 per stratum), minimum 200.
- Bernoulli sampling: each dismissed finding is audited with a per-stratum probability, set to target audits divided by the expected number of dismissed findings in that stratum. The probability is stored with each queued item.
- Reviewers do not see the score, percentile or stratum.
- Estimate: the sum over strata of (dismissed in stratum / all dismissed) x (misses / reviewed in stratum). Counts of reviewed items and misses are always reported next to any rate.

## What the audit measures

The KEV-based miss rate (0.23% at a 5% budget) and the audit rate are different quantities. KEV membership is a fixed external label. The audit asks a reviewer whether a dismissed finding should have been escalated, which is a broader judgment and will not agree with KEV. The rubric defines the judgment, and the report presents both numbers separately.

At this audit size a rate near 0.2% cannot be pinned down, whatever the sampling scheme. If the audit finds only a handful of misses, the report says so instead of quoting a precise-looking rate.

## Caveats

1. The strata shares and allocation were examined on the same test labels the simulation draws from, so the simulation is optimistic. After the first audit round, the stratum boundaries and probabilities are re-estimated from the audit data.
2. Percentiles are relative to the 2024-2025 test-set score distribution. A stream of container-image scan findings will have a different distribution, so stratum sizes may be unbalanced. The estimator uses stratum sizes counted from the database, not the simulation's shares.
3. The reviewer's "should have been escalated" judgment is subjective. A second reviewer rates an overlap sample so agreement can be reported.
4. "Unclear" verdicts are reported separately, and the estimate is given with unclear counted as no miss (lower bound) and as a miss (upper bound).
5. Findings without a CVSS vector are escalated (docs/decisions/002-missing-cvss.md), so they never enter the dismissal strata. The estimated miss rate describes dismissals of findings that have a CVSS vector.


## What the pilot showed about the audit question

In the first pilot, 24 of 25 reviewed dismissals were judged "should have been escalated" under a broad rubric, while none of the CVEs checked was in KEV. The model predicts KEV listing and the rubric asked a broader question, so the audit rate and the KEV-based rate can differ by a large margin, and a high audit rate on a population of serious advisories is not by itself evidence that the model is broken. The rubric was rewritten to tie "escalate" to expected exploitation in the wild under limited capacity, and every audit report states which question reviewers answered.