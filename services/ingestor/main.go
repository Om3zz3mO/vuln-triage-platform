package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const (
	defaultURL = "http://127.0.0.1:8080"
	usage      = "usage:\n" +
		"  ingestor trivy   -file report.json|- [-url URL] [-workers N] [-dry-run]\n" +
		"  ingestor osv     -file record.json|- -target NAME [-url URL] [-workers N] [-dry-run]\n" +
		"  ingestor traefik [-file advisories.json|-] [-github-url URL] [-url URL] [-workers N] [-dry-run]\n"
)

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func openInput(path string, stdin io.Reader) (io.Reader, func(), error) {
	if path == "-" {
		return stdin, func() {}, nil
	}
	f, err := os.Open(path) //nolint:gosec // G304: the path is an operator-supplied command-line argument
	if err != nil {
		return nil, nil, err
	}
	return f, func() { _ = f.Close() }, nil
}

type options struct {
	file, target, ghURL string
}

func loadFindings(ctx context.Context, kind string, o options, stdin io.Reader) ([]Finding, ParseStats, error) {
	if kind == "traefik" && o.file == "" {
		c := &ghsaClient{
			base:   strings.TrimRight(o.ghURL, "/"),
			token:  os.Getenv("GITHUB_TOKEN"),
			client: &http.Client{Timeout: 30 * time.Second},
		}
		advs, err := c.fetchTraefik(ctx)
		if err != nil {
			return nil, ParseStats{}, err
		}
		f, st := buildGHSA(advs, traefikPrefix, traefikTarget)
		return f, st, nil
	}
	r, closeIn, err := openInput(o.file, stdin)
	if err != nil {
		return nil, ParseStats{}, err
	}
	defer closeIn()
	switch kind {
	case "trivy":
		return parseTrivy(r)
	case "osv":
		return parseOSV(r, o.target)
	default:
		return parseGHSA(r, traefikPrefix, traefikTarget)
	}
}

func run(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) int {
	if len(args) == 0 || (args[0] != "trivy" && args[0] != "osv" && args[0] != "traefik") {
		fmt.Fprint(errOut, usage)
		return 2
	}
	kind := args[0]
	fs := flag.NewFlagSet(kind, flag.ContinueOnError)
	fs.SetOutput(errOut)
	file := fs.String("file", "", "input file, or - for stdin")
	url := fs.String("url", getenv("TRIAGE_URL", defaultURL), "triage-api base URL")
	workers := fs.Int("workers", 4, "parallel requests (1-16)")
	dry := fs.Bool("dry-run", false, "parse only, send nothing")
	target := fs.String("target", "", "target name (required for osv)")
	ghURL := fs.String("github-url", ghsaAPI, "GitHub API base URL (traefik only)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	switch {
	case kind != "traefik" && *file == "":
		fmt.Fprintln(errOut, "error: -file is required")
		return 2
	case *workers < 1 || *workers > 16:
		fmt.Fprintln(errOut, "error: -workers must be between 1 and 16")
		return 2
	case kind == "osv" && (strings.TrimSpace(*target) == "" || len(*target) > maxTarget):
		fmt.Fprintln(errOut, "error: -target is required for osv (1 to 500 characters)")
		return 2
	}
	if kind == "traefik" && *file == "" && os.Getenv("GITHUB_TOKEN") == "" {
		fmt.Fprintln(errOut, "Note: GITHUB_TOKEN is not set, so the low unauthenticated GitHub rate limit applies.")
	}

	findings, ps, err := loadFindings(ctx, kind, options{file: *file, target: *target, ghURL: *ghURL}, in)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	fmt.Fprintf(out, "Parsed %d record(s): kept %d (%d duplicate(s) within the input); skipped %d without a CVE id, %d without a description, %d withdrawn.\n",
		ps.Seen, ps.Kept, ps.Duplicates, ps.SkippedNoCVE, ps.SkippedNoText, ps.SkippedWithdrawn)
	if ps.SkippedUnrelated > 0 {
		fmt.Fprintf(out, "Also skipped %d advisory(ies) that do not affect the requested packages.\n", ps.SkippedUnrelated)
	}
	withVector := 0
	for _, f := range findings {
		if f.CVSSVector != nil {
			withVector++
		}
	}
	fmt.Fprintf(out, "%d of %d kept finding(s) have a CVSS vector.\n", withVector, len(findings))

	if *dry {
		fmt.Fprintln(out, "Dry run: nothing was sent.")
		for i, f := range findings {
			if i == 5 {
				fmt.Fprintf(out, "  ... and %d more\n", len(findings)-5)
				break
			}
			fmt.Fprintf(out, "  %s  %s\n", f.CVE, f.Target)
		}
		return 0
	}

	snd := &sender{
		base:    strings.TrimRight(*url, "/"),
		client:  &http.Client{Timeout: 15 * time.Second},
		workers: *workers, retries: 3, backoff: 500 * time.Millisecond,
	}
	st := snd.send(ctx, findings, func(format string, args ...any) {
		fmt.Fprintf(errOut, format+"\n", args...)
	})
	unsent := len(findings) - st.Processed
	fmt.Fprintf(out, "Sent %d of %d: created %d (escalated %d, dismissed %d), already known %d, rejected %d, failed %d, unsent %d.\n",
		st.Processed, len(findings), st.Created, st.Escalated, st.Dismissed, st.Duplicates, st.Rejected, st.Failed, unsent)
	if st.Rejected+st.Failed+unsent > 0 {
		return 1
	}
	return 0
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
