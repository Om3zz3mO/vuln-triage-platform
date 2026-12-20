package main

import "strings"

// strataShares are shares of the dismissed CVEs, nearest the review cutoff first.
// They come from the audit sampling simulation (docs/audit_design.md).
var strataShares = [4]float64{0.03, 0.07, 0.20, 0.70}

const (
	DecisionEscalate = "escalate"
	DecisionDismiss  = "dismiss"

	ReasonModelFlag         = "model_flag"
	ReasonModelDismiss      = "model_dismiss"
	ReasonScorerUnavailable = "scorer_unavailable"
	ReasonNoCVSS            = "no_cvss"
)

// ScoreResult is the scorer's /score response.
type ScoreResult struct {
	Score        float64 `json:"score"`
	Percentile   float64 `json:"percentile"`
	Flag         bool    `json:"flag"`
	Budget       float64 `json:"budget"`
	ModelVersion string  `json:"model_version"`
}

// Decision is what triage does with one finding.
type Decision struct {
	Action        string
	Reason        string
	Result        ScoreResult // zero value when the scorer was unavailable
	Stratum       int         // 1-4 for dismissed findings, 0 otherwise
	InclusionProb float64     // audit sampling probability used for this finding
	Audit         bool        // true if the finding was sampled into the audit queue
}

// Policy holds the settings of the decision.
type Policy struct {
	Probs          [4]float64 // audit sampling probability per stratum
	EscalateNoCVSS bool       // escalate findings without a CVSS v3/v4 vector instead of trusting a dismissal
}

// hasCVSS reports whether the finding carries a CVSS v3 or v4 vector the model can read.
// Anything else (missing, empty, a v2 vector, free text) counts as missing.
func hasCVSS(f Finding) bool {
	return f.CVSSVector != nil && strings.HasPrefix(strings.TrimSpace(*f.CVSSVector), "CVSS:")
}

// stratumFor maps the percentile of a dismissed finding to a stratum 1-4.
// The cutoff sits at percentile (1-budget)*100; strata are shares of the dismissed items below it.
func stratumFor(percentile, budget float64) int {
	top := (1 - budget) * 100
	cum := 0.0
	for i := 0; i < 3; i++ {
		cum += strataShares[i]
		if percentile >= top*(1-cum) {
			return i + 1
		}
	}
	return 4
}

// decide applies the review budget. Order of precedence:
//  1. a scorer failure fails closed (escalate);
//  2. a model flag escalates;
//  3. a finding without a CVSS vector is escalated, because the model scores such findings very low
//     (docs/decisions/002-missing-cvss.md);
//  4. otherwise the finding is dismissed and may be sampled for audit.
//
// rnd must return a value in [0, 1); it is injected so tests are deterministic.
func decide(res ScoreResult, scoreErr error, cvss bool, pol Policy, rnd func() float64) Decision {
	if scoreErr != nil {
		return Decision{Action: DecisionEscalate, Reason: ReasonScorerUnavailable}
	}
	if res.Flag {
		return Decision{Action: DecisionEscalate, Reason: ReasonModelFlag, Result: res}
	}
	if pol.EscalateNoCVSS && !cvss {
		return Decision{Action: DecisionEscalate, Reason: ReasonNoCVSS, Result: res}
	}
	stratum := stratumFor(res.Percentile, res.Budget)
	p := pol.Probs[stratum-1]
	return Decision{
		Action: DecisionDismiss, Reason: ReasonModelDismiss, Result: res,
		Stratum: stratum, InclusionProb: p, Audit: rnd() < p,
	}
}
