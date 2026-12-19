# 001: Scorer failure mode (fail closed)

Status: accepted.

## Context

triage-api asks the scorer service whether a finding should be escalated. The scorer can be down, slow, or return invalid data.

## Decision

Fail closed. If the scorer call fails, times out (default 2 seconds), or returns out-of-range values, the finding is escalated with reason `scorer_unavailable`. It gets no score and is never sampled for audit.

## Reasons

- Dismissing a finding when no model result exists would turn an outage into silent false negatives in a security tool.
- The cost of failing closed is extra work during an outage. That cost is visible, so it can be handled.

## Consequences

- `triage_scorer_errors_total` and `triage_findings_total{reason="scorer_unavailable"}` are the alert signals. A sustained rate means the scorer needs attention.
- Findings escalated this way carry no score. Re-scoring them once the scorer is back is a backlog item.
- Fail-open was rejected. It would only be defensible if every dismissal were audited, which the audit design does not do.