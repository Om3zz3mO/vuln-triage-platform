package main

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestAboutServesTheNVDNotice(t *testing.T) {
	h := newTestServer(t, &fakeScorer{res: scored(false, 50)})
	rec := do(h, "GET", "/about", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var got struct {
		Service string   `json:"service"`
		Notices []string `json:"notices"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Service != "triage-api" {
		t.Fatalf("service = %q", got.Service)
	}
	want := "This product uses the NVD API but is not endorsed or certified by the NVD."
	for _, n := range got.Notices {
		if n == want {
			return
		}
	}
	t.Fatalf("the NVD notice must be served exactly, got %v", got.Notices)
}
