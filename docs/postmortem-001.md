# Post-mortem 001: a dismissed CVE was later listed as exploited

**This is a simulated incident.** The CVE id and timeline are invented. The model behaviour it relies on was measured (docs/evaluation.md). Blameless format.

## Summary

A finding for CVE-2099-4242, a stored cross-site scripting issue (CVSS 5.4) in a webmail service, was dismissed. Weeks later it was added to the KEV catalog. Nobody had looked at it.

## Timeline (simulated)

| Day | Event |
|---|---|
| 0 | A scan reports the CVE. The model scores it below the 5% review cutoff and triage-api dismisses it. |
| 0 | It falls in a low-score stratum and is not sampled for audit. |
| 21 | The CVE is added to KEV. |
| 24 | A person notices while reading the KEV update. The system raised nothing. |

## Impact

The fix was delayed by 24 days. No compromise is assumed in this exercise.

## Root causes

1. The model is weak on low-severity exploited CVEs: on the test set it caught 2 of 35 with CVSS below 7.
2. A dismissal is final. Stored findings are never re-checked when new information arrives.
3. No rule overrides the model for known exploitation.
4. Audit sampling estimates a miss rate. It is not designed to catch each individual miss.

## What worked

The decision, score and model version were stored, so the dismissal could be reconstructed.

## Actions

| Action | Type | Status |
|---|---|---|
| Escalate any finding whose CVE is in KEV, regardless of score | Prevent | done |
| Escalate when the description states active exploitation | Prevent | done |
| Re-check stored dismissals when the KEV catalog updates, and alert | Detect | Done (re-check and log); alert rule open |
| Review low-severity findings in internet-facing products separately | Mitigate | Open |

## Lesson

A model score is one input. Known facts should override it, and decisions need to be revisited when facts change.