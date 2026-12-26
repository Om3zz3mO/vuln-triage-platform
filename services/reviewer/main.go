package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	defaultURL = "http://127.0.0.1:8080"
	usage      = "usage:\n  reviewer review  -reviewer NAME [-url URL] [-limit N]\n  reviewer summary [-url URL]\n"
	reminder   = "Rubric: docs/audit_rubric.md. Judge only from what is shown here; do not look up KEV or EPSS.\n" +
		"escalate = likely to be exploited in the wild, so it should come before most other findings. ok = the dismissal was reasonable.\n" +
		"unclear = cannot tell from the text. Review in order and do not skip selectively.\n"
	attribution = "This product uses the NVD API but is not endorsed or certified by the NVD.\n" +
		"Exploitation labels come from CISA's Known Exploited Vulnerabilities catalog; EPSS scores from FIRST are used for comparison.\n"
)

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func run(args []string, in io.Reader, out, errOut io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(errOut, usage)
		return 2
	}
	switch args[0] {
	case "review":
		fs := flag.NewFlagSet("review", flag.ContinueOnError)
		fs.SetOutput(errOut)
		url := fs.String("url", getenv("TRIAGE_URL", defaultURL), "triage-api base URL")
		reviewer := fs.String("reviewer", os.Getenv("REVIEWER"), "your name")
		limit := fs.Int("limit", 50, "items to fetch (1-200)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		name := strings.TrimSpace(*reviewer)
		if name == "" || len(name) > 100 {
			fmt.Fprintln(errOut, "error: -reviewer is required (1 to 100 characters)")
			return 2
		}
		if *limit < 1 || *limit > 200 {
			fmt.Fprintln(errOut, "error: -limit must be between 1 and 200")
			return 2
		}
		fmt.Fprint(out, attribution, "\n", reminder, "\n")
		n, err := review(context.Background(), newClient(*url), in, out, name, *limit)
		fmt.Fprintf(out, "Recorded %d verdict(s) this session.\n", n)
		if err != nil {
			fmt.Fprintln(errOut, "error:", err)
			return 1
		}
		return 0
	case "summary":
		fs := flag.NewFlagSet("summary", flag.ContinueOnError)
		fs.SetOutput(errOut)
		url := fs.String("url", getenv("TRIAGE_URL", defaultURL), "triage-api base URL")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		s, err := newClient(*url).summary(context.Background())
		if err != nil {
			fmt.Fprintln(errOut, "error:", err)
			return 1
		}
		fmt.Fprint(out, attribution, "\n")
		printSummary(out, s)
		return 0
	default:
		fmt.Fprint(errOut, usage)
		return 2
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
