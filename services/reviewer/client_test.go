package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientQueue(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/audit/queue" || r.URL.Query().Get("limit") != "7" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, `[{"id":3,"cve":"CVE-2024-0001","description":"d","cvss_vector":null,"cvss_score":5.5,"cwes":["CWE-79"]}]`)
	}))
	defer srv.Close()
	items, err := newClient(srv.URL).queue(context.Background(), 7)
	if err != nil || len(items) != 1 || items[0].ID != 3 || items[0].CVSSScore == nil || *items[0].CVSSScore != 5.5 {
		t.Fatalf("unexpected result: %+v, err %v", items, err)
	}
}

func TestClientVerdictStatuses(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		wantErr  bool
		conflict bool
	}{
		{"recorded", http.StatusOK, false, false},
		{"already reviewed", http.StatusConflict, true, true},
		{"not found", http.StatusNotFound, true, false},
		{"server error", http.StatusInternalServerError, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got map[string]string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/audit/5/verdict" {
					http.Error(w, "bad request", http.StatusBadRequest)
					return
				}
				_ = json.NewDecoder(r.Body).Decode(&got)
				w.WriteHeader(tt.status)
				fmt.Fprint(w, `{"status":"recorded"}`)
			}))
			defer srv.Close()
			err := newClient(srv.URL).verdict(context.Background(), 5, "escalate", "alice", "RCE")
			if (err != nil) != tt.wantErr || errors.Is(err, errConflict) != tt.conflict {
				t.Fatalf("err = %v, wantErr %v, conflict %v", err, tt.wantErr, tt.conflict)
			}
			if got["verdict"] != "escalate" || got["reviewer"] != "alice" || got["note"] != "RCE" {
				t.Fatalf("request body wrong: %v", got)
			}
		})
	}
}

func TestClientSummaryWithoutEstimate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"strata":[{"stratum":1,"dismissed":10,"queued":2,"reviewed":2,"misses":1,"unclear":0}],"total_dismissed":10,"estimate":null,"note":"n"}`)
	}))
	defer srv.Close()
	s, err := newClient(srv.URL).summary(context.Background())
	if err != nil || s.Estimate != nil || s.TotalDismissed != 10 || s.Strata[0].Misses != 1 {
		t.Fatalf("unexpected summary: %+v, err %v", s, err)
	}
}
