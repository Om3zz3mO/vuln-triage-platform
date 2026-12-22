package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRunRejectsBadUsage(t *testing.T) {
	t.Setenv("REVIEWER", "")
	tests := []struct {
		name string
		args []string
	}{
		{"no command", nil},
		{"unknown command", []string{"bogus"}},
		{"review without a reviewer name", []string{"review"}},
		{"limit too small", []string{"review", "-reviewer", "x", "-limit", "0"}},
		{"limit too large", []string{"review", "-reviewer", "x", "-limit", "201"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := run(tt.args, strings.NewReader(""), &out, &errOut); code != 2 {
				t.Fatalf("exit code %d, want 2 (stderr: %s)", code, errOut.String())
			}
		})
	}
}

func TestRunShowsTheNVDNotice(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/audit/queue":
			fmt.Fprint(w, `[]`)
		case "/audit/summary":
			fmt.Fprint(w, `{"strata":[],"total_dismissed":0,"estimate":null,"note":""}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	for _, args := range [][]string{
		{"review", "-reviewer", "tester", "-url", srv.URL},
		{"summary", "-url", srv.URL},
	} {
		var out, errOut bytes.Buffer
		if code := run(args, strings.NewReader(""), &out, &errOut); code != 0 {
			t.Fatalf("%v: exit %d: %s", args, code, errOut.String())
		}
		if !strings.Contains(out.String(), "This product uses the NVD API but is not endorsed or certified by the NVD.") {
			t.Fatalf("%v: the NVD notice is missing from the output:\n%s", args, out.String())
		}
	}
}
