package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

type fakeScorer struct {
	res   ScoreResult
	err   error
	calls int
}

func (f *fakeScorer) Score(_ context.Context, _ Finding) (ScoreResult, error) {
	f.calls++
	return f.res, f.err
}

const okBody = `{"cve":"CVE-2024-1234","source":"trivy","target":"alpine:3.19","description":"A buffer overflow in libfoo.","cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","cvss_score":7.5,"cwes":["CWE-120"]}`

const noVectorBody = `{"cve":"CVE-2024-4321","source":"trivy","target":"alpine:3.19","description":"A buffer overflow in libbar.","cvss_vector":null,"cvss_score":null,"cwes":[]}`

func newTestServerWith(t *testing.T, sc *fakeScorer, mutate func(*Server)) http.Handler {
	t.Helper()
	store, err := OpenStore(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	reg := prometheus.NewRegistry()
	srv := NewServer(store, sc, NewMetrics(reg), reg, [4]float64{1, 1, 1, 1}, time.Second, func() float64 { return 0 })
	if mutate != nil {
		mutate(srv)
	}
	return srv.Routes()
}

func newTestServer(t *testing.T, sc *fakeScorer) http.Handler {
	t.Helper()
	return newTestServerWith(t, sc, nil)
}

func do(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func scored(flag bool, pct float64) ScoreResult {
	return ScoreResult{Score: -4, Percentile: pct, Flag: flag, Budget: 0.05, ModelVersion: "t1"}
}

func TestFlaggedFindingIsEscalated(t *testing.T) {
	h := newTestServer(t, &fakeScorer{res: scored(true, 99)})
	rec := do(h, "POST", "/findings", okBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var got findingResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got.Action != DecisionEscalate || got.Reason != ReasonModelFlag || got.Duplicate {
		t.Fatalf("unexpected response: %+v", got)
	}
	var q []map[string]any
	_ = json.Unmarshal(do(h, "GET", "/audit/queue", "").Body.Bytes(), &q)
	if len(q) != 0 {
		t.Fatal("escalated findings must not be queued for audit")
	}
}

func TestDismissedFindingIsQueuedBlind(t *testing.T) {
	h := newTestServer(t, &fakeScorer{res: scored(false, 93)})
	if rec := do(h, "POST", "/findings", okBody); rec.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	rec := do(h, "GET", "/audit/queue", "")
	var q []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &q); err != nil || len(q) != 1 {
		t.Fatalf("expected 1 queued item, got %v (err %v)", q, err)
	}
	for _, hidden := range []string{"score", "percentile", "stratum", "model_version", "action", "reason"} {
		if _, ok := q[0][hidden]; ok {
			t.Fatalf("the reviewer must not see %q", hidden)
		}
	}
	if q[0]["cve"] != "CVE-2024-1234" {
		t.Fatalf("unexpected item: %v", q[0])
	}
}

func TestDuplicateReturnsStoredDecisionWithoutRescoring(t *testing.T) {
	sc := &fakeScorer{res: scored(false, 93)}
	h := newTestServer(t, sc)
	do(h, "POST", "/findings", okBody)
	rec := do(h, "POST", "/findings", okBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("duplicate status %d", rec.Code)
	}
	var got findingResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if !got.Duplicate || sc.calls != 1 {
		t.Fatalf("duplicate=%v scorer calls=%d, want true and 1", got.Duplicate, sc.calls)
	}
	var q []map[string]any
	_ = json.Unmarshal(do(h, "GET", "/audit/queue", "").Body.Bytes(), &q)
	if len(q) != 1 {
		t.Fatalf("a duplicate must not add a second audit item, got %d", len(q))
	}
}

func TestScorerFailureFailsClosed(t *testing.T) {
	h := newTestServer(t, &fakeScorer{err: errors.New("scorer down")})
	rec := do(h, "POST", "/findings", okBody)
	var got findingResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if rec.Code != http.StatusCreated || got.Action != DecisionEscalate || got.Reason != ReasonScorerUnavailable {
		t.Fatalf("status %d, response %+v", rec.Code, got)
	}
	if got.Score != nil {
		t.Fatal("an unscored finding must not report a score")
	}
	body := do(h, "GET", "/metrics", "").Body.String()
	for _, want := range []string{
		"triage_scorer_errors_total 1",
		`triage_findings_total{action="escalate",reason="scorer_unavailable"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics missing %q", want)
		}
	}
}

func TestInvalidRequestsAreRejected(t *testing.T) {
	sc := &fakeScorer{res: scored(true, 99)}
	h := newTestServer(t, sc)
	tests := []struct{ name, body string }{
		{"not json", `{`},
		{"unknown field", `{"cve":"CVE-2024-1234","source":"trivy","target":"x","description":"d","surprise":1}`},
		{"bad cve id", `{"cve":"nope","source":"trivy","target":"x","description":"d"}`},
		{"bad source", `{"cve":"CVE-2024-1234","source":"email","target":"x","description":"d"}`},
		{"empty description", `{"cve":"CVE-2024-1234","source":"trivy","target":"x","description":"  "}`},
		{"cvss out of range", `{"cve":"CVE-2024-1234","source":"trivy","target":"x","description":"d","cvss_score":11}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if rec := do(h, "POST", "/findings", tt.body); rec.Code != http.StatusBadRequest {
				t.Fatalf("status %d, want 400: %s", rec.Code, rec.Body)
			}
		})
	}
	if sc.calls != 0 {
		t.Fatal("invalid requests must never reach the scorer")
	}
}

func TestVerdictFlowAndSummary(t *testing.T) {
	h := newTestServer(t, &fakeScorer{res: scored(false, 93)})
	do(h, "POST", "/findings", okBody)
	good := `{"verdict":"escalate","reviewer":"alice","note":"unauthenticated RCE"}`
	tests := []struct {
		name, path, body string
		want             int
	}{
		{"records a verdict", "/audit/1/verdict", good, http.StatusOK},
		{"second review conflicts", "/audit/1/verdict", good, http.StatusConflict},
		{"unknown id", "/audit/99/verdict", good, http.StatusNotFound},
		{"non-numeric id", "/audit/abc/verdict", good, http.StatusBadRequest},
		{"bad verdict value", "/audit/1/verdict", `{"verdict":"maybe","reviewer":"alice"}`, http.StatusBadRequest},
		{"missing reviewer", "/audit/1/verdict", `{"verdict":"ok"}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if rec := do(h, "POST", tt.path, tt.body); rec.Code != tt.want {
				t.Fatalf("status %d, want %d: %s", rec.Code, tt.want, rec.Body)
			}
		})
	}
	var sum Summary
	if err := json.Unmarshal(do(h, "GET", "/audit/summary", "").Body.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	s1 := sum.Strata[0]
	if s1.Dismissed != 1 || s1.Reviewed != 1 || s1.Misses != 1 {
		t.Fatalf("stratum 1 summary wrong: %+v", s1)
	}
	if sum.Estimate == nil || sum.Estimate.RateLower != 1 {
		t.Fatalf("one dismissed finding reviewed as a miss gives a rate of 1, got %+v", sum.Estimate)
	}
	if !strings.Contains(do(h, "GET", "/metrics", "").Body.String(), `triage_audit_verdicts_total{verdict="escalate"} 1`) {
		t.Fatal("verdict metric missing")
	}
}

func TestMissingCVSSIsEscalatedNotDismissed(t *testing.T) {
	h := newTestServer(t, &fakeScorer{res: scored(false, 93)})
	rec := do(h, "POST", "/findings", noVectorBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var got findingResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got.Action != DecisionEscalate || got.Reason != ReasonNoCVSS {
		t.Fatalf("unexpected response: %+v", got)
	}
	if got.Score == nil || got.Percentile == nil {
		t.Fatal("the model score must still be stored and returned")
	}
	var q []map[string]any
	_ = json.Unmarshal(do(h, "GET", "/audit/queue", "").Body.Bytes(), &q)
	if len(q) != 0 {
		t.Fatal("a no_cvss escalation must not be queued for audit")
	}
	if !strings.Contains(do(h, "GET", "/metrics", "").Body.String(), `triage_findings_total{action="escalate",reason="no_cvss"} 1`) {
		t.Fatal("no_cvss metric missing")
	}
}

func TestMissingCVSSPolicyCanBeDisabled(t *testing.T) {
	h := newTestServerWith(t, &fakeScorer{res: scored(false, 93)}, func(s *Server) { s.policy.EscalateNoCVSS = false })
	rec := do(h, "POST", "/findings", noVectorBody)
	var got findingResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if got.Action != DecisionDismiss || got.Reason != ReasonModelDismiss {
		t.Fatalf("with the policy off the model's dismissal stands, got %+v", got)
	}
}

func TestMissingCVSSStillReportsModelFlag(t *testing.T) {
	h := newTestServer(t, &fakeScorer{res: scored(true, 99)})
	var got findingResponse
	_ = json.Unmarshal(do(h, "POST", "/findings", noVectorBody).Body.Bytes(), &got)
	if got.Action != DecisionEscalate || got.Reason != ReasonModelFlag {
		t.Fatalf("a flagged finding keeps the model reason, got %+v", got)
	}
}

func TestNonCVSSVectorCountsAsMissing(t *testing.T) {
	h := newTestServer(t, &fakeScorer{res: scored(false, 93)})
	body := `{"cve":"CVE-2024-4322","source":"trivy","target":"t","description":"d","cvss_vector":"AV:N/AC:L/Au:N/C:P/I:P/A:P","cvss_score":7.5,"cwes":[]}`
	var got findingResponse
	_ = json.Unmarshal(do(h, "POST", "/findings", body).Body.Bytes(), &got)
	if got.Action != DecisionEscalate || got.Reason != ReasonNoCVSS {
		t.Fatalf("a CVSS v2 vector must count as missing, got %+v", got)
	}
}
