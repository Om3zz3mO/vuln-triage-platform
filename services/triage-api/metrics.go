package main

import "github.com/prometheus/client_golang/prometheus"

type Metrics struct {
	Findings      *prometheus.CounterVec
	ScorerErrors  prometheus.Counter
	ScorerLatency prometheus.Histogram
	AuditQueued   *prometheus.CounterVec
	Verdicts      *prometheus.CounterVec
	Duplicates    prometheus.Counter
	Reescalations prometheus.Counter
	KEVEntries    prometheus.Gauge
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
	m.Reescalations = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "triage_reescalations_total", Help: "Dismissed findings escalated because the CVE entered KEV."})
	m.KEVEntries = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "triage_kev_entries", Help: "Entries in the loaded KEV list. 0 means none is configured."})
	reg.MustRegister(m.Reescalations, m.KEVEntries)
	reg.MustRegister(m.Findings, m.ScorerErrors, m.ScorerLatency, m.AuditQueued, m.Verdicts, m.Duplicates)
	return m
}
