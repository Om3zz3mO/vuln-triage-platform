package main

import (
	"context"
	"errors"
	"math"
	"path/filepath"
	"testing"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := OpenStore(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func dismissed(stratum int, audit bool) Decision {
	return Decision{Action: DecisionDismiss, Reason: ReasonModelDismiss,
		Result:  ScoreResult{Score: -5, Percentile: 90, Budget: 0.05, ModelVersion: "v1"},
		Stratum: stratum, InclusionProb: 0.5, Audit: audit}
}

func insert(t *testing.T, s *Store, target string, d Decision) FindingRecord {
	t.Helper()
	f := Finding{CVE: "CVE-2024-1234", Source: "trivy", Target: target, Description: "desc"}
	rec, created, err := s.InsertFinding(context.Background(), f, dedupeKey(f), d)
	if err != nil || !created {
		t.Fatalf("insert %s: created=%v err=%v", target, created, err)
	}
	return rec
}

func TestInsertIsIdempotent(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	f := Finding{CVE: "CVE-2024-1234", Source: "trivy", Target: "img", Description: "desc"}
	first, created, err := s.InsertFinding(ctx, f, dedupeKey(f), dismissed(2, true))
	if err != nil || !created {
		t.Fatalf("first insert: created=%v err=%v", created, err)
	}
	escalate := Decision{Action: DecisionEscalate, Reason: ReasonModelFlag}
	second, created, err := s.InsertFinding(ctx, f, dedupeKey(f), escalate)
	if err != nil || created {
		t.Fatalf("second insert: created=%v err=%v", created, err)
	}
	if second.ID != first.ID || second.Action != DecisionDismiss {
		t.Fatalf("duplicate must return the original decision, got %+v", second)
	}
	items, err := s.PendingAudits(ctx, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("expected exactly one queued audit, got %d (err %v)", len(items), err)
	}
}

func TestScorerUnavailableStoresNoScore(t *testing.T) {
	s := newTestStore(t)
	rec := insert(t, s, "img", Decision{Action: DecisionEscalate, Reason: ReasonScorerUnavailable})
	if rec.Score != nil || rec.Percentile != nil {
		t.Fatal("an unscored finding must not carry a score")
	}
	f := Finding{CVE: "CVE-2024-1234", Source: "trivy", Target: "img"}
	got, err := s.GetByKey(context.Background(), dedupeKey(f))
	if err != nil || got.Score != nil || got.Reason != ReasonScorerUnavailable {
		t.Fatalf("stored record wrong: %+v err=%v", got, err)
	}
}

func TestVerdictLifecycle(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	insert(t, s, "img", dismissed(1, true))
	items, err := s.PendingAudits(ctx, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("expected 1 pending item, got %d (err %v)", len(items), err)
	}
	if err := s.SetVerdict(ctx, items[0].ID, "escalate", "alice", "RCE"); err != nil {
		t.Fatal(err)
	}
	if left, _ := s.PendingAudits(ctx, 10); len(left) != 0 {
		t.Fatal("a reviewed item must leave the queue")
	}
	if err := s.SetVerdict(ctx, items[0].ID, "ok", "bob", ""); !errors.Is(err, ErrAlreadyReviewed) {
		t.Fatalf("second review: got %v, want ErrAlreadyReviewed", err)
	}
	if err := s.SetVerdict(ctx, 999, "ok", "bob", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown id: got %v, want ErrNotFound", err)
	}
}

func TestSummaryCounts(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	insert(t, s, "a", dismissed(1, true))
	insert(t, s, "b", dismissed(1, false))
	insert(t, s, "c", dismissed(3, false))
	insert(t, s, "d", Decision{Action: DecisionEscalate, Reason: ReasonModelFlag})
	items, _ := s.PendingAudits(ctx, 10)
	if err := s.SetVerdict(ctx, items[0].ID, "unclear", "alice", ""); err != nil {
		t.Fatal(err)
	}
	sum, err := s.Summary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sum.TotalDismissed != 3 {
		t.Fatalf("total dismissed = %d, want 3 (escalated findings do not count)", sum.TotalDismissed)
	}
	s1 := sum.Strata[0]
	if s1.Dismissed != 2 || s1.Queued != 1 || s1.Reviewed != 1 || s1.Unclear != 1 || s1.Misses != 0 {
		t.Fatalf("stratum 1 summary wrong: %+v", s1)
	}
	if sum.Estimate != nil {
		t.Fatal("estimate must be nil while stratum 3 has no reviewed item")
	}
}

func TestEstimate(t *testing.T) {
	tests := []struct {
		name       string
		strata     []StratumSummary
		wantNil    bool
		wantLo, hi float64
	}{
		{"weighted by stratum size", []StratumSummary{
			{Dismissed: 100, Reviewed: 10, Misses: 2},
			{Dismissed: 200, Reviewed: 10, Misses: 1, Unclear: 1},
			{Dismissed: 300, Reviewed: 10},
			{Dismissed: 400, Reviewed: 10, Unclear: 1}}, false, 0.04, 0.10},
		{"stratum with no reviews", []StratumSummary{
			{Dismissed: 100, Reviewed: 10, Misses: 1}, {Dismissed: 50}}, true, 0, 0},
		{"empty strata are skipped", []StratumSummary{
			{Dismissed: 100, Reviewed: 4, Misses: 1}, {}}, false, 0.25, 0.25},
		{"nothing dismissed", []StratumSummary{{}, {}, {}, {}}, true, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := estimate(tt.strata)
			if tt.wantNil {
				if got != nil {
					t.Fatalf("want nil, got %+v", got)
				}
				return
			}
			if got == nil || math.Abs(got.RateLower-tt.wantLo) > 1e-9 || math.Abs(got.RateUpper-tt.hi) > 1e-9 {
				t.Fatalf("got %+v, want %v to %v", got, tt.wantLo, tt.hi)
			}
		})
	}
}
