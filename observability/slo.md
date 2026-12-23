# SLO: findings are scored

- **Objective:** 99% of scorer calls succeed over 30 days.
- **Indicator:** `1 - sum(increase(triage_scorer_errors_total[30d])) / sum(increase(triage_scorer_latency_seconds_count[30d]))`
- **Why:** a failed call escalates the finding unscored, which costs reviewer time.
- **If the budget is spent:** fix scorer reliability before adding features.

This is a proposed target with no production traffic behind it. The alert rules are unit-tested. They and the dashboard have not been run against a live Prometheus or Grafana. Scraping also needs a NetworkPolicy exception (the `vuln-triage/client: "true"` label).