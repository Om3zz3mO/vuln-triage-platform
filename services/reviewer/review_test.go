package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type recorded struct {
	id                      int64
	verdict, reviewer, note string
}

type fakeAPI struct {
	items []AuditItem
	vErr  map[int64]error
	got   []recorded
}

func (f *fakeAPI) queue(context.Context, int) ([]AuditItem, error) { return f.items, nil }

func (f *fakeAPI) verdict(_ context.Context, id int64, v, r, n string) error {
	if err, ok := f.vErr[id]; ok {
		return err
	}
	f.got = append(f.got, recorded{id, v, r, n})
	return nil
}

func makeItems(n int) []AuditItem {
	items := make([]AuditItem, 0, n)
	for i := 1; i <= n; i++ {
		items = append(items, AuditItem{ID: int64(i), CVE: fmt.Sprintf("CVE-2024-%04d", i), Description: "desc"})
	}
	return items
}

func TestReview(t *testing.T) {
	boom := errors.New("boom")
	tests := []struct {
		name    string
		n       int
		in      string
		vErr    map[int64]error
		want    []recorded
		done    int
		wantErr error
		wantOut string
	}{
		{"records three verdicts with notes", 3, "e\nunauth RCE\no\n\nu\nneed context\n", nil,
			[]recorded{{1, "escalate", "tester", "unauth RCE"}, {2, "ok", "tester", ""}, {3, "unclear", "tester", "need context"}},
			3, nil, ""},
		{"skip leaves the item pending", 2, "s\no\n\n", nil,
			[]recorded{{2, "ok", "tester", ""}}, 1, nil, ""},
		{"quit stops immediately", 2, "q\n", nil, nil, 0, nil, ""},
		{"invalid input is re-prompted and case is ignored", 1, "x\nO\n\n", nil,
			[]recorded{{1, "ok", "tester", ""}}, 1, nil, "Please type"},
		{"escalate requires a note", 1, "e\n\nreason\n", nil,
			[]recorded{{1, "escalate", "tester", "reason"}}, 1, nil, "A note is required"},
		{"input ending before the note records nothing", 1, "o\n", nil, nil, 0, nil, ""},
		{"already reviewed items are skipped", 2, "o\n\no\n\n", map[int64]error{1: errConflict},
			[]recorded{{2, "ok", "tester", ""}}, 1, nil, "already reviewed"},
		{"api failure stops the session", 2, "o\n\no\n\n", map[int64]error{1: boom}, nil, 0, boom, ""},
		{"empty queue", 0, "", nil, nil, 0, nil, "Nothing to review"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := &fakeAPI{items: makeItems(tt.n), vErr: tt.vErr}
			var out bytes.Buffer
			done, err := review(context.Background(), api, strings.NewReader(tt.in), &out, "tester", 50)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}
			if done != tt.done {
				t.Fatalf("done = %d, want %d", done, tt.done)
			}
			if len(api.got) != len(tt.want) {
				t.Fatalf("recorded %v, want %v", api.got, tt.want)
			}
			for i := range tt.want {
				if api.got[i] != tt.want[i] {
					t.Fatalf("recorded[%d] = %v, want %v", i, api.got[i], tt.want[i])
				}
			}
			if tt.wantOut != "" && !strings.Contains(out.String(), tt.wantOut) {
				t.Fatalf("output missing %q", tt.wantOut)
			}
		})
	}
}

func TestSanitize(t *testing.T) {
	got := sanitize("a\x1b[31mred\x1b[0m\r\nb\tc\u202ed")
	if strings.ContainsAny(got, "\x1b\r\u202e") {
		t.Fatalf("control or bidi characters survived: %q", got)
	}
	if !strings.Contains(got, "\n") || !strings.Contains(got, "\t") {
		t.Fatalf("newline and tab must be kept: %q", got)
	}
}

func TestShowItemNeverPrintsEscapes(t *testing.T) {
	var out bytes.Buffer
	showItem(&out, 1, 1, AuditItem{ID: 1, CVE: "CVE-2024-0001\x1b[2J", Description: "\x1b]0;owned\x07 text"})
	if strings.Contains(out.String(), "\x1b") || strings.Contains(out.String(), "\x07") {
		t.Fatalf("escape sequences reached the terminal output: %q", out.String())
	}
}

func TestPrintSummaryWarnings(t *testing.T) {
	s := Summary{
		Strata:         []StratumSummary{{Stratum: 1, Dismissed: 10, Queued: 3, Reviewed: 2, Misses: 1}},
		TotalDismissed: 10,
		Estimate:       &Estimate{RateLower: 0.05, RateUpper: 0.05},
	}
	var out bytes.Buffer
	printSummary(&out, s)
	for _, want := range []string{"below the design minimum of 200", "only 1 miss", "1 queued item(s) are not reviewed", "5.00%"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("summary output missing %q:\n%s", want, out.String())
		}
	}
	out.Reset()
	printSummary(&out, Summary{Strata: []StratumSummary{{Stratum: 1}}})
	if !strings.Contains(out.String(), "not available yet") {
		t.Fatalf("a missing estimate must be explained:\n%s", out.String())
	}
}
