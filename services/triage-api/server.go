package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Server struct {
	store   *Store
	scorer  Scorer
	metrics *Metrics
	reg     *prometheus.Registry
	policy  Policy
	timeout time.Duration
	rnd     func() float64
	kev     *KEV
}

func NewServer(store *Store, scorer Scorer, metrics *Metrics, reg *prometheus.Registry,
	probs [4]float64, timeout time.Duration, rnd func() float64) *Server {
	return &Server{store: store, scorer: scorer, metrics: metrics, reg: reg,
		policy: Policy{Probs: probs, EscalateNoCVSS: true}, timeout: timeout, rnd: rnd}
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthHandler)
	mux.HandleFunc("GET /about", aboutHandler)
	mux.HandleFunc("POST /findings", s.handleFinding)
	mux.HandleFunc("GET /audit/queue", s.handleQueue)
	mux.HandleFunc("POST /audit/{id}/verdict", s.handleVerdict)
	mux.HandleFunc("GET /audit/summary", s.handleSummary)
	mux.Handle("GET /metrics", promhttp.HandlerFor(s.reg, promhttp.HandlerOpts{}))
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("write response: %v", err)
	}
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func internalErr(w http.ResponseWriter, what string, err error) {
	log.Printf("%s: %v", what, err)
	writeErr(w, http.StatusInternalServerError, "internal error")
}

func decodeStrict(w http.ResponseWriter, r *http.Request, maxBytes int64, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	return true
}

type findingResponse struct {
	ID           int64    `json:"id"`
	CVE          string   `json:"cve"`
	Action       string   `json:"action"`
	Reason       string   `json:"reason"`
	Score        *float64 `json:"score,omitempty"`
	Percentile   *float64 `json:"percentile,omitempty"`
	ModelVersion string   `json:"model_version,omitempty"`
	Duplicate    bool     `json:"duplicate"`
}

func responseFor(r FindingRecord, dup bool) findingResponse {
	return findingResponse{ID: r.ID, CVE: r.CVE, Action: r.Action, Reason: r.Reason,
		Score: r.Score, Percentile: r.Percentile, ModelVersion: r.ModelVersion, Duplicate: dup}
}

func (s *Server) handleFinding(w http.ResponseWriter, r *http.Request) {
	var f Finding
	if !decodeStrict(w, r, 1<<20, &f) {
		return
	}
	if err := f.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	key := dedupeKey(f)
	rec, err := s.store.GetByKey(r.Context(), key)
	if err == nil { // already triaged: return the stored decision, do not score or sample again
		s.metrics.Duplicates.Inc()
		writeJSON(w, http.StatusOK, responseFor(rec, true))
		return
	}
	if !errors.Is(err, ErrNotFound) {
		internalErr(w, "lookup finding", err)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.timeout)
	defer cancel()
	start := time.Now()
	res, scoreErr := s.scorer.Score(ctx, f)
	s.metrics.ScorerLatency.Observe(time.Since(start).Seconds())
	if scoreErr != nil {
		s.metrics.ScorerErrors.Inc()
		log.Printf("scorer error for %s (failing closed): %v", f.CVE, scoreErr)
	}
	d := decide(res, scoreErr, hasCVSS(f), s.policy, s.rnd)
	if reason := knownExploited(s.kev, f); reason != "" {
		d = override(d, reason)
	}

	rec, created, err := s.store.InsertFinding(r.Context(), f, key, d)
	if err != nil {
		internalErr(w, "store finding", err)
		return
	}
	if !created {
		s.metrics.Duplicates.Inc()
		writeJSON(w, http.StatusOK, responseFor(rec, true))
		return
	}
	s.metrics.Findings.WithLabelValues(d.Action, d.Reason).Inc()
	if d.Audit {
		s.metrics.AuditQueued.WithLabelValues(strconv.Itoa(d.Stratum)).Inc()
	}
	writeJSON(w, http.StatusCreated, responseFor(rec, false))
}

func (s *Server) handleQueue(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			writeErr(w, http.StatusBadRequest, "limit must be between 1 and 200")
			return
		}
		limit = n
	}
	items, err := s.store.PendingAudits(r.Context(), limit)
	if err != nil {
		internalErr(w, "audit queue", err)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

type verdictRequest struct {
	Verdict  string `json:"verdict"`
	Reviewer string `json:"reviewer"`
	Note     string `json:"note"`
}

var validVerdicts = map[string]bool{"escalate": true, "ok": true, "unclear": true}

func (s *Server) handleVerdict(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid audit id")
		return
	}
	var req verdictRequest
	if !decodeStrict(w, r, 1<<16, &req) {
		return
	}
	if !validVerdicts[req.Verdict] {
		writeErr(w, http.StatusBadRequest, "verdict must be escalate, ok or unclear")
		return
	}
	if n := len(strings.TrimSpace(req.Reviewer)); n == 0 || n > 100 {
		writeErr(w, http.StatusBadRequest, "reviewer must be 1 to 100 characters")
		return
	}
	if len(req.Note) > 2000 {
		writeErr(w, http.StatusBadRequest, "note is too long")
		return
	}
	err = s.store.SetVerdict(r.Context(), id, req.Verdict, strings.TrimSpace(req.Reviewer), req.Note)
	switch {
	case errors.Is(err, ErrNotFound):
		writeErr(w, http.StatusNotFound, "no such audit item")
	case errors.Is(err, ErrAlreadyReviewed):
		writeErr(w, http.StatusConflict, "audit item already reviewed")
	case err != nil:
		internalErr(w, "set verdict", err)
	default:
		s.metrics.Verdicts.WithLabelValues(req.Verdict).Inc()
		writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
	}
}

func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	sum, err := s.store.Summary(r.Context())
	if err != nil {
		internalErr(w, "audit summary", err)
		return
	}
	writeJSON(w, http.StatusOK, sum)
}
