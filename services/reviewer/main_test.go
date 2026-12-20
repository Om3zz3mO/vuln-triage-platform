package main

import (
	"bytes"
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
