package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func stubClient(t *testing.T, h http.HandlerFunc) *ScorerClient {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return NewScorerClient(srv.URL, 100*time.Millisecond)
}

func TestScorerClientSuccess(t *testing.T) {
	var got map[string]any
	c := stubClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/score" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		fmt.Fprint(w, `{"score":-1.2,"percentile":97.5,"flag":true,"budget":0.05,"model_version":"v1"}`)
	})
	res, err := c.Score(context.Background(), Finding{CVE: "CVE-2024-1234", Description: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Flag || res.Percentile != 97.5 || res.ModelVersion != "v1" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if cwes, ok := got["cwes"].([]any); !ok || len(cwes) != 0 {
		t.Fatalf("nil cwes must be sent as an empty list, got %v", got["cwes"])
	}
}

func TestScorerClientFailures(t *testing.T) {
	tests := []struct {
		name string
		h    http.HandlerFunc
	}{
		{"http 500", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "boom", http.StatusInternalServerError) }},
		{"not json", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>") }},
		{"percentile out of range", func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"score":1,"percentile":150,"flag":true,"budget":0.05,"model_version":"v"}`)
		}},
		{"budget out of range", func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"score":1,"percentile":50,"flag":false,"budget":0,"model_version":"v"}`)
		}},
		{"too slow", func(_ http.ResponseWriter, _ *http.Request) { time.Sleep(300 * time.Millisecond) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := stubClient(t, tt.h)
			if _, err := c.Score(context.Background(), Finding{CVE: "CVE-2024-1234", Description: "x"}); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestScorerClientConnectionRefused(t *testing.T) {
	c := NewScorerClient("http://127.0.0.1:1", 200*time.Millisecond)
	if _, err := c.Score(context.Background(), Finding{CVE: "CVE-2024-1234", Description: "x"}); err == nil {
		t.Fatal("expected an error when the scorer is not running")
	}
}
