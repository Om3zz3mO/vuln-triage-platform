package main

import (
	"errors"
	"testing"
)

func TestStratumFor(t *testing.T) {
	tests := []struct {
		name   string
		pct    float64
		budget float64
		want   int
	}{
		{"just under the cutoff", 94.9, 0.05, 1},
		{"inside stratum 1", 92.2, 0.05, 1},
		{"just below stratum 1", 92.1, 0.05, 2},
		{"inside stratum 2", 85.6, 0.05, 2},
		{"just below stratum 2", 85.4, 0.05, 3},
		{"inside stratum 3", 66.6, 0.05, 3},
		{"just below stratum 3", 66.4, 0.05, 4},
		{"lowest percentile", 0, 0.05, 4},
		{"10% budget, stratum 1", 87.4, 0.10, 1},
		{"10% budget, stratum 2", 87.2, 0.10, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := stratumFor(tt.pct, tt.budget); got != tt.want {
				t.Fatalf("stratumFor(%v, %v) = %d, want %d", tt.pct, tt.budget, got, tt.want)
			}
		})
	}
}

func TestHasCVSS(t *testing.T) {
	str := func(s string) *string { return &s }
	tests := []struct {
		name string
		vec  *string
		want bool
	}{
		{"nil", nil, false},
		{"empty", str(""), false},
		{"blank", str("   "), false},
		{"v3.1 vector", str("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), true},
		{"v4 vector", str("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"), true},
		{"v2 vector is not readable by the model", str("AV:N/AC:L/Au:N/C:P/I:P/A:P"), false},
		{"free text", str("high"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hasCVSS(Finding{CVSSVector: tt.vec}); got != tt.want {
				t.Fatalf("hasCVSS = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDecide(t *testing.T) {
	probs := [4]float64{1, 0.5, 0, 0}
	on := Policy{Probs: probs, EscalateNoCVSS: true}
	off := Policy{Probs: probs}
	low := func() float64 { return 0 }
	high := func() float64 { return 0.99 }
	scored := func(flag bool, pct float64) ScoreResult {
		return ScoreResult{Score: -3, Percentile: pct, Flag: flag, Budget: 0.05, ModelVersion: "v1"}
	}
	tests := []struct {
		name        string
		res         ScoreResult
		err         error
		cvss        bool
		pol         Policy
		rnd         func() float64
		wantAction  string
		wantReason  string
		wantStratum int
		wantAudit   bool
	}{
		{"flagged is escalated and never audited", scored(true, 99), nil, true, on, low, DecisionEscalate, ReasonModelFlag, 0, false},
		{"scorer error fails closed", ScoreResult{}, errors.New("down"), true, on, low, DecisionEscalate, ReasonScorerUnavailable, 0, false},
		{"scorer error without cvss still reports the outage", ScoreResult{}, errors.New("down"), false, on, low, DecisionEscalate, ReasonScorerUnavailable, 0, false},
		{"flagged finding without cvss keeps the model reason", scored(true, 99), nil, false, on, low, DecisionEscalate, ReasonModelFlag, 0, false},
		{"unflagged finding without cvss is escalated", scored(false, 93), nil, false, on, high, DecisionEscalate, ReasonNoCVSS, 0, false},
		{"a no_cvss escalation is never sampled, even on a low draw", scored(false, 93), nil, false, on, low, DecisionEscalate, ReasonNoCVSS, 0, false},
		{"policy off dismisses and samples as before", scored(false, 93), nil, false, off, high, DecisionDismiss, ReasonModelDismiss, 1, true},
		{"stratum 1 is always sampled", scored(false, 93), nil, true, on, high, DecisionDismiss, ReasonModelDismiss, 1, true},
		{"stratum 2 sampled on a low draw", scored(false, 90), nil, true, on, low, DecisionDismiss, ReasonModelDismiss, 2, true},
		{"stratum 2 skipped on a high draw", scored(false, 90), nil, true, on, high, DecisionDismiss, ReasonModelDismiss, 2, false},
		{"stratum 3 with probability zero", scored(false, 80), nil, true, on, low, DecisionDismiss, ReasonModelDismiss, 3, false},
		{"stratum 4 with probability zero", scored(false, 10), nil, true, on, low, DecisionDismiss, ReasonModelDismiss, 4, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := decide(tt.res, tt.err, tt.cvss, tt.pol, tt.rnd)
			if d.Action != tt.wantAction || d.Reason != tt.wantReason {
				t.Fatalf("got %s/%s, want %s/%s", d.Action, d.Reason, tt.wantAction, tt.wantReason)
			}
			if d.Stratum != tt.wantStratum || d.Audit != tt.wantAudit {
				t.Fatalf("got stratum %d audit %v, want %d %v", d.Stratum, d.Audit, tt.wantStratum, tt.wantAudit)
			}
			if tt.wantStratum > 0 && d.InclusionProb != probs[tt.wantStratum-1] {
				t.Fatalf("inclusion probability %v does not match stratum %d", d.InclusionProb, tt.wantStratum)
			}
		})
	}
}

func TestNoCVSSEscalationKeepsTheModelScore(t *testing.T) {
	res := ScoreResult{Score: -7.5, Percentile: 12.5, Budget: 0.05, ModelVersion: "v1"}
	d := decide(res, nil, false, Policy{EscalateNoCVSS: true}, func() float64 { return 0 })
	if d.Reason != ReasonNoCVSS || d.Result != res {
		t.Fatalf("the score must be kept for analysis, got %+v", d)
	}
}
