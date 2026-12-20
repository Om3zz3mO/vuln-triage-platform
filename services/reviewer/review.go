package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
)

const maxDesc = 4000

type queueAPI interface {
	queue(ctx context.Context, limit int) ([]AuditItem, error)
	verdict(ctx context.Context, id int64, verdict, reviewer, note string) error
}

// sanitize replaces control and format characters (ANSI escapes, bidi overrides) so that
// untrusted text cannot drive the terminal. Newlines and tabs are kept.
func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, s)
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + " [truncated]"
}

func showItem(out io.Writer, n, total int, it AuditItem) {
	vec, score, cwes := "none", "none", "none"
	if it.CVSSVector != nil {
		vec = sanitize(*it.CVSSVector)
	}
	if it.CVSSScore != nil {
		score = fmt.Sprintf("%.1f", *it.CVSSScore)
	}
	if len(it.CWEs) > 0 {
		cwes = sanitize(strings.Join(it.CWEs, ", "))
	}
	fmt.Fprintf(out, "---- [%d/%d] %s ----\n", n, total, sanitize(it.CVE))
	fmt.Fprintf(out, "CVSS: %s (%s)\nCWE: %s\n\n%s\n\n", score, vec, cwes, clip(sanitize(it.Description), maxDesc))
}

// review walks through the pending audit items. It returns the number of verdicts recorded.
// Input that ends early (EOF) stops the session without an error.
func review(ctx context.Context, api queueAPI, in io.Reader, out io.Writer, reviewer string, limit int) (int, error) {
	items, err := api.queue(ctx, limit)
	if err != nil {
		return 0, err
	}
	if len(items) == 0 {
		fmt.Fprintln(out, "Nothing to review.")
		return 0, nil
	}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	prompt := func(msg string) (string, bool) {
		fmt.Fprint(out, msg)
		if !sc.Scan() {
			return "", false
		}
		return strings.TrimSpace(sc.Text()), true
	}

	done := 0
	for i, it := range items {
		showItem(out, i+1, len(items), it)
	ask:
		for {
			ans, ok := prompt("Should this dismissed finding have been escalated? [e]scalate / [o]k / [u]nclear / [s]kip / [q]uit: ")
			if !ok {
				return done, sc.Err()
			}
			var verdict string
			switch strings.ToLower(ans) {
			case "e":
				verdict = "escalate"
			case "o":
				verdict = "ok"
			case "u":
				verdict = "unclear"
			case "s":
				break ask
			case "q":
				return done, nil
			default:
				fmt.Fprintln(out, "Please type e, o, u, s or q.")
				continue
			}

			needNote := verdict != "ok"
			noteMsg := "Note (optional): "
			if needNote {
				noteMsg = "Note (required): "
			}
			var note string
			for {
				n, ok := prompt(noteMsg)
				if !ok {
					return done, sc.Err()
				}
				if needNote && n == "" {
					fmt.Fprintln(out, "A note is required for escalate and unclear.")
					continue
				}
				if len(n) > 2000 {
					fmt.Fprintln(out, "Note is too long (max 2000 characters).")
					continue
				}
				note = n
				break
			}

			err := api.verdict(ctx, it.ID, verdict, reviewer, note)
			switch {
			case errors.Is(err, errConflict):
				fmt.Fprintln(out, "This item was already reviewed by someone else; moving on.")
			case err != nil:
				return done, err
			default:
				done++
				fmt.Fprintf(out, "Recorded: %s\n\n", verdict)
			}
			break ask
		}
	}
	return done, nil
}

func printSummary(out io.Writer, s Summary) {
	fmt.Fprintf(out, "%-8s %10s %8s %9s %7s %8s\n", "stratum", "dismissed", "queued", "reviewed", "misses", "unclear")
	var queued, reviewed, misses, unclear int
	for _, st := range s.Strata {
		fmt.Fprintf(out, "%-8d %10d %8d %9d %7d %8d\n", st.Stratum, st.Dismissed, st.Queued, st.Reviewed, st.Misses, st.Unclear)
		queued += st.Queued
		reviewed += st.Reviewed
		misses += st.Misses
		unclear += st.Unclear
	}
	fmt.Fprintf(out, "\nDismissed findings: %d. Reviewed: %d. Misses (should have been escalated): %d. Unclear: %d.\n",
		s.TotalDismissed, reviewed, misses, unclear)
	if s.Estimate == nil {
		fmt.Fprintln(out, "Estimated miss rate: not available yet (every stratum with dismissed findings needs a reviewed item).")
	} else {
		fmt.Fprintf(out, "Estimated miss rate among dismissals: %.2f%% (unclear counted as no miss) to %.2f%% (unclear counted as miss).\n",
			s.Estimate.RateLower*100, s.Estimate.RateUpper*100)
	}
	if reviewed < 200 {
		fmt.Fprintf(out, "Warning: %d reviews is below the design minimum of 200 (docs/audit_design.md).\n", reviewed)
	}
	if misses < 10 {
		fmt.Fprintf(out, "Warning: only %d miss(es) found. As a rule of thumb the rate is very imprecise with so few; report the counts, not just the rate.\n", misses)
	}
	if queued > reviewed {
		fmt.Fprintf(out, "Note: %d queued item(s) are not reviewed yet. Review the queue in order; skipping selectively can bias the estimate.\n", queued-reviewed)
	}
	if s.Note != "" {
		fmt.Fprintln(out, s.Note)
	}
}
