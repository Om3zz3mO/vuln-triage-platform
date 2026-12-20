package main

import (
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Finding matches triage-api's POST /findings body.
type Finding struct {
	CVE         string   `json:"cve"`
	Source      string   `json:"source"`
	Target      string   `json:"target"`
	Description string   `json:"description"`
	CVSSVector  *string  `json:"cvss_vector"`
	CVSSScore   *float64 `json:"cvss_score"`
	CWEs        []string `json:"cwes"`
}

const (
	maxDescription = 20000
	maxTarget      = 500
	maxCWEs        = 50
	maxVector      = 200
	maxInputBytes  = 256 << 20
)

var (
	cveRE = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	cweRE = regexp.MustCompile(`^CWE-\d{1,6}$`)
)

// ParseStats counts what a parser kept and why it dropped the rest.
// Seen = Kept + Duplicates + SkippedNoCVE + SkippedNoText + SkippedWithdrawn.
// Seen = Kept + Duplicates + SkippedNoCVE + SkippedNoText + SkippedWithdrawn + SkippedUnrelated.
type ParseStats struct {
	Seen             int
	Kept             int
	Duplicates       int
	SkippedNoCVE     int
	SkippedNoText    int
	SkippedWithdrawn int
	SkippedUnrelated int
}

func normalizeCVE(id string) (string, bool) {
	id = strings.ToUpper(strings.TrimSpace(id))
	return id, cveRE.MatchString(id)
}

// truncate cuts s to at most n bytes without splitting a UTF-8 character.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func cleanCWEs(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, c := range in {
		c = strings.ToUpper(strings.TrimSpace(c))
		if !cweRE.MatchString(c) || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
		if len(out) == maxCWEs {
			break
		}
	}
	return out
}

func validVector(v string) bool {
	return strings.HasPrefix(v, "CVSS:") && len(v) <= maxVector
}

func readAll(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("input is larger than %d MB", limit>>20)
	}
	return data, nil
}

// dedupe keeps one finding per CVE and target, in input order, and sets st.Kept.
func dedupe(in []Finding, st *ParseStats) []Finding {
	out := make([]Finding, 0, len(in))
	idx := map[string]int{}
	for _, f := range in {
		key := f.CVE + "|" + f.Target
		if i, ok := idx[key]; ok {
			st.Duplicates++
			if out[i].CVSSVector == nil && f.CVSSVector != nil {
				out[i].CVSSVector, out[i].CVSSScore = f.CVSSVector, f.CVSSScore
			}
			continue
		}
		idx[key] = len(out)
		out = append(out, f)
	}
	st.Kept = len(out)
	return out
}
