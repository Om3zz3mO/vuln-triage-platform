# 002: Findings without a CVSS vector are escalated

Status: accepted.

## Context

The serving model reads CVSS vector parts as features. In training, 67% of CVEs had a CVSS v3/v4 vector (older CVEs mostly lack one) and in the test set all of them did, so a missing vector looks like a low-risk signal.

In a probe, the same description scored at the 93rd percentile with a CVSS vector and score, and at the 2nd percentile without them (one text; see docs/audit_pilot_1.md). In the Traefik advisory pilot, 20 of 70 ingested advisories had no vector. Some sources (OSV records, new advisories) legitimately lack one.

## Decision

If a finding has no CVSS v3/v4 vector, triage-api does not dismiss it on the model's score. Precedence: scorer failure (`scorer_unavailable`), then a model flag (`model_flag`), then no vector (`no_cvss`), then the normal dismissal path.

A value that is not a `CVSS:`-prefixed vector (a v2 vector, free text) counts as missing. The model's score is still computed and stored. The policy is controlled by `ESCALATE_NO_CVSS` (default true).

## Alternatives considered

- Keep dismissing on the model's score: rejected, a missing field would silently decide the outcome.
- Impute a vector: rejected, it invents data the reviewer would then trust.
- Retrain with a missing-vector indicator or without CVSS features: not done yet. It is the proper fix and is in the backlog.
- A separate review queue for these findings: possible later; escalation is the simplest fail-closed behavior.

## Consequences

- Escalation volume rises by the share of findings that lack a vector. It was 29% in the Traefik pilot; in the first real scan (scorer image) it was 26% (27 of 104). `triage_findings_total{reason="no_cvss"}` shows it.
- Escalated findings are not sampled for audit, so the audit's miss-rate estimate applies to dismissals of findings that have a CVSS vector.
- A finding already stored keeps its original decision. Changing this policy does not re-decide stored findings.
- No measurement exists yet of how many no-vector findings were real problems. Sampling escalated findings for review (backlog) would give that.