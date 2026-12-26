# Audit pilot 1 (rubric draft 1)

Setup: 70 Traefik advisories ingested (every dismissal queued, AUDIT_PROBS = 1,1,1,1). 25 items reviewed, in queue order (the newest advisories). Reviewer saw the CVE id and description.

Result: 24 escalate, 1 ok, 0 unclear. The model had dismissed all 70.

This is not a miss-rate estimate: the sample is not random (first 25 of the queue, none from stratum 2), the population is one product's security advisories, and the reviewer's question ("should a security team have looked at this?") is broader than the model's target (KEV listing).

What it showed:
- The draft rubric did not discriminate: 18 of 25 items had no hesitation.
- Hesitations (CVE ids in the table below) were timing-only enumeration, availability-only impact, credentials required, opt-in mitigation, no concrete exploit, configuration-dependent impact. The rubric was rewritten around these (draft 2).
- The model placed 52 of 70 advisories in the lowest-scored stratum. Whether this reflects missing CVSS, text style or the KEV target is being checked.

| # | CVE | Decision | Scratch note |
|---|---|---|---|
| 1 | CVE-2026-88007 | e | No hesitation. Victim-authenticated backend connection reuse. |
| 2 | CVE-2026-88004 | e | No hesitation. Header sanitization bypass with admin-level impact. |
| 3 | CVE-2026-88008 | e | No hesitation. h2c tunnel bypasses authentication and authorization. |
| 4 | CVE-2026-88010 | e | Hesitated: Timing-only username enumeration; requires controlled concurrency. No auth bypass. |
| 5 | CVE-2026-88009 | e | No hesitation. Path-based authorization bypass and access-log evasion. |
| 6 | CVE-2026-88012 | e | Hesitated: Availability-only impact; requires HTTP/3 and backend resource pressure. |
| 7 | CVE-2026-71327 | e | No hesitation. Cross-namespace backend hijacking; requires route permissions. |
| 8 | CVE-2026-71325 | e | No hesitation. Bypasses default namespace isolation. |
| 9 | CVE-2026-71326 | o | Hesitated: Requires valid credentials and privileged access to stored hashes. Dismissal reasonable. |
| 10 | CVE-2026-88011 | e | Hesitated: Mitigation is opt-in; backend header normalization is required. Identity spoofing remains serious. |
| 11 | CVE-2026-65601 | e | No hesitation. Unauthorized cross-namespace middleware binding. |
| 12 | CVE-2026-65602 | e | No hesitation. Bypasses cross-provider allowlist and exposes privileged mTLS identity. |
| 13 | CVE-2026-71324 | e | No hesitation. Cross-user response poisoning through shared backend connections. |
| 14 | CVE-2026-54765 | e | Hesitated: No CVSS or concrete exploit demonstration shown; impact is configuration-dependent. |
| 15 | CVE-2026-54761 | e | No hesitation. Cross-provider allowlist bypass exposes internal services. |
| 16 | CVE-2026-54764 | e | Qualified: Impact depends on auth service trusting forwarded port; explicit security setting is bypassed. |
| 17 | CVE-2026-54763 | e | No hesitation. Identity spoofing through underscore aliases. |
| 18 | CVE-2026-54762 | e | No hesitation. Authentication fails open when Secret resolution fails. |
| 19 | CVE-2026-48020 | e | No hesitation. Unauthenticated access to protected backend paths. |
| 20 | CVE-2026-48491 | e | No hesitation. Wildcard TLSOptions lookup failure bypasses mTLS. |
| 21 | CVE-2026-53622 | e | No hesitation. HTTP/3 mTLS bypass through inconsistent TLS selection. |
| 22 | CVE-2026-44774 | e | No hesitation. Exposes REST configuration API despite insecure=false. |
| 23 | CVE-2026-41263 | e | No hesitation. Demonstrated timing oracle with approximately 130× difference. |
| 24 | CVE-2026-39858 | e | No hesitation. Pre-authentication bypass through forwarded-header aliases. |
| 25 | CVE-2026-41181 | e | No hesitation. Authorization and Cookie credentials leaked to separate error service. |

## Follow-up checks

- KEV: none of the 49 CVEs in the v2-module file is in the KEV catalog downloaded on 2026-12-19. The v3-only advisories were not checked.
- CVSS: 50 of the 70 kept advisories carry a CVSS vector.
- Probe: one illustrative description scored at the 93.2nd percentile with a CVSS vector and a 9.1 score, and at the 1.8th percentile without them. Neither was flagged at the 5% budget. One text, one probe. Missing CVSS is a large driver of low scores, but it cannot be the only reason the model placed 52 of 70 advisories in its lowest stratum, since only 20 lack a vector.

## How the verdicts were made

The reviewer searched the web for CVEs to judge how critical they were. This departs from the rubric rule to decide from the displayed fields only, so the review was not blind: a search can reveal whether a CVE is known to be exploited.
