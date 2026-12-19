package main

import "github.com/prometheus/client_golang/prometheus"

type Metrics struct {
	Findings      *prometheus.CounterVec
	ScorerErrors  prometheus.Counter
	ScorerLatency prometheus.Histogram
	AuditQueued   *prometheus.CounterVec
	Verdicts      *prometheus.CounterVec
	Duplicates    prometheus.Counter
}

func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		Findings: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "triage_findings_total", Help: "Findings triaged, by action and reason."},
			[]string{"action", "reason"}),
		ScorerErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "triage_scorer_errors_total", Help: "Failed scorer calls. Each one fails closed (the finding is escalated)."}),
		ScorerLatency: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name: "triage_scorer_latency_seconds", Help: "Scorer call latency.", Buckets: prometheus.DefBuckets}),
		AuditQueued: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "triage_audit_queued_total", Help: "Dismissed findings sampled into the audit queue, by stratum."},
			[]string{"stratum"}),
		Verdicts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "triage_audit_verdicts_total", Help: "Audit verdicts. 'escalate' means a dismissal should have been escalated."},
			[]string{"verdict"}),
		Duplicates: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "triage_duplicate_findings_total", Help: "Resubmitted findings that returned a stored decision."}),
	}
	reg.MustRegister(m.Findings, m.ScorerErrors, m.ScorerLatency, m.AuditQueued, m.Verdicts, m.Duplicates)
	return m
}
