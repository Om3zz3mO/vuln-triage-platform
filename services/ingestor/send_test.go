package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func fnd(cve string) Finding {
	return Finding{CVE: cve, Source: "trivy", Target: "t", Description: "d", CWEs: []string{}}
}

func TestSendOutcomesAndRetries(t *testing.T) {
	var mu sync.Mutex
	calls := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var f Finding
		_ = json.NewDecoder(r.Body).Decode(&f)
		mu.Lock()
		calls[f.CVE]++
		n := calls[f.CVE]
		mu.Unlock()
		switch f.CVE {
		case "CVE-2024-0001":
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, `{"action":"escalate","duplicate":false}`)
		case "CVE-2024-0002":
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, `{"action":"dismiss","duplicate":true}`)
		case "CVE-2024-0003":
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":"bad"}`)
		case "CVE-2024-0004":
			if n == 1 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, `{"action":"dismiss","duplicate":false}`)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	s := &sender{base: srv.URL, client: &http.Client{Timeout: 2 * time.Second}, workers: 2, retries: 2, backoff: time.Millisecond}
	var logs []string
	var logMu sync.Mutex
	st := s.send(context.Background(),
		[]Finding{fnd("CVE-2024-0001"), fnd("CVE-2024-0002"), fnd("CVE-2024-0003"), fnd("CVE-2024-0004"), fnd("CVE-2024-0005")},
		func(format string, args ...any) {
			logMu.Lock()
			logs = append(logs, fmt.Sprintf(format, args...))
			logMu.Unlock()
		})

	want := SendStats{Processed: 5, Created: 2, Duplicates: 1, Escalated: 1, Dismissed: 1, Rejected: 1, Failed: 1}
	if st != want {
		t.Fatalf("stats = %+v, want %+v", st, want)
	}
	if calls["CVE-2024-0003"] != 1 {
		t.Fatalf("a 4xx must not be retried, got %d calls", calls["CVE-2024-0003"])
	}
	if calls["CVE-2024-0004"] != 2 {
		t.Fatalf("a 5xx must be retried once then succeed, got %d calls", calls["CVE-2024-0004"])
	}
	if calls["CVE-2024-0005"] != 3 {
		t.Fatalf("a permanent 5xx must be tried retries+1 times, got %d calls", calls["CVE-2024-0005"])
	}
	if len(logs) != 2 {
		t.Fatalf("expected 2 logged errors (rejected and failed), got %v", logs)
	}
}

func TestSendStopsWhenCancelled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"action":"dismiss","duplicate":false}`)
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &sender{base: srv.URL, client: &http.Client{Timeout: time.Second}, workers: 1, retries: 0, backoff: time.Millisecond}
	findings := []Finding{fnd("CVE-2024-0001"), fnd("CVE-2024-0002"), fnd("CVE-2024-0003")}
	st := s.send(ctx, findings, func(string, ...any) {})
	if st.Processed >= len(findings) {
		t.Fatalf("a cancelled context must leave findings unsent, processed %d", st.Processed)
	}
}

func TestRunUsageErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"no command", nil},
		{"unknown command", []string{"bogus"}},
		{"trivy without file", []string{"trivy"}},
		{"osv without target", []string{"osv", "-file", "-"}},
		{"workers too low", []string{"trivy", "-file", "-", "-workers", "0"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := run(context.Background(), tt.args, strings.NewReader("{}"), &out, &errOut); code != 2 {
				t.Fatalf("exit code %d, want 2", code)
			}
		})
	}
}

func TestRunDryRunSendsNothing(t *testing.T) {
	var out, errOut bytes.Buffer
	args := []string{"trivy", "-file", "-", "-dry-run", "-url", "http://127.0.0.1:1"}
	if code := run(context.Background(), args, strings.NewReader(trivyObj), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Dry run") || !strings.Contains(out.String(), "kept 2") {
		t.Fatalf("unexpected output: %s", out.String())
	}
	if !strings.Contains(out.String(), "1 of 2 kept finding(s) have a CVSS vector") {
		t.Fatalf("missing the CVSS vector count: %s", out.String())
	}
}

func TestRunSendsParsedFindings(t *testing.T) {
	var got []Finding
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var f Finding
		_ = json.NewDecoder(r.Body).Decode(&f)
		mu.Lock()
		got = append(got, f)
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, `{"action":"dismiss","duplicate":false}`)
	}))
	defer srv.Close()
	var out, errOut bytes.Buffer
	args := []string{"trivy", "-file", "-", "-url", srv.URL}
	if code := run(context.Background(), args, strings.NewReader(trivyObj), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if len(got) != 2 || !strings.Contains(out.String(), "created 2 (escalated 0, dismissed 2)") {
		t.Fatalf("got %d findings, output: %s", len(got), out.String())
	}
}
