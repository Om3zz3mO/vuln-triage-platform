# Audit pilot 2 (rubric draft 2)

Setup: the real Trivy report of the scorer image (104 findings; 27 escalated as no_cvss, 77 dismissed, none flagged by the model). Every dismissal was queued (AUDIT_PROBS = 1,1,1,1). One reviewer, first 25 queue items.

Result: 9 escalate, 9 ok, 7 unclear. None of the 104 CVEs was in the KEV catalog downloaded on 2026-12-19.

Not a miss-rate estimate: the sample is not random, covers few packages and has one reviewer.

What it showed: the rubric contradicted itself on local privilege escalation, and "unclear" was used for unknowns about the reviewer's own environment. Both are addressed in draft 3, which is not yet tested.