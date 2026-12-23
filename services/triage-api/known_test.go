package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func testKEV(t *testing.T, cve string) *KEV {
	t.Helper()
	p := filepath.Join(t.TempDir(), "kev.json")
	if err := os.WriteFile(p, []byte(`{"vulnerabilities":[{"cveID":"`+cve+`"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	k := NewKEV(p)
	if _, err := k.Reload(); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestOverrides(t *testing.T) {
	stated := `{"cve":"CVE-2024-5555","source":"manual","target":"t","description":"This issue is actively exploited.","cvss_vector":"CVSS:3.1/AV:N","cvss_score":5,"cwes":[]}`
	tests := []struct {
		name, body, reason string
		scorer             *fakeScorer
	}{
		{"listed CVE beats a dismissal", okBody, ReasonKnownExploited, &fakeScorer{res: scored(false, 10)}},
		{"listed CVE with the scorer down", okBody, ReasonKnownExploited, &fakeScorer{err: errors.New("down")}},
		{"stated exploitation", stated, ReasonExploitationReported, &fakeScorer{res: scored(false, 10)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newTestServerWith(t, tt.scorer, func(s *Server) { s.kev = testKEV(t, "CVE-2024-1234") })
			var got findingResponse
			_ = json.Unmarshal(do(h, "POST", "/findings", tt.body).Body.Bytes(), &got)
			if got.Action != DecisionEscalate || got.Reason != tt.reason {
				t.Fatalf("got %+v", got)
			}
			if (tt.scorer.err != nil) != (got.Score == nil) {
				t.Fatalf("score must be present only when the scorer answered: %+v", got)
			}
		})
	}
}

func TestRecheckEscalatesStoredDismissals(t *testing.T) {
	var srv *Server
	h := newTestServerWith(t, &fakeScorer{res: scored(false, 93)}, func(s *Server) { srv = s })
	do(h, "POST", "/findings", okBody)
	srv.kev = testKEV(t, "CVE-2024-1234")
	srv.recheck(context.Background())
	srv.recheck(context.Background()) // must be idempotent

	var got findingResponse
	_ = json.Unmarshal(do(h, "POST", "/findings", okBody).Body.Bytes(), &got)
	if got.Action != DecisionEscalate || got.Reason != ReasonKnownExploited {
		t.Fatalf("got %+v", got)
	}
	sum, err := srv.store.Summary(context.Background())
	if err != nil || sum.TotalDismissed != 1 {
		t.Fatalf("the audit must still count the model's dismissal: %+v %v", sum, err)
	}
}

func TestReloadRejectsEmptyCatalog(t *testing.T) {
	k := testKEV(t, "CVE-2024-1")
	if err := os.WriteFile(k.path, []byte(`{"vulnerabilities":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Reload(); err == nil || !k.Has("CVE-2024-1") {
		t.Fatal("an empty file must fail and keep the previous list")
	}
}
