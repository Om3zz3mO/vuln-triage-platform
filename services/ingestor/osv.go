package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

type osvRecord struct {
	ID               string                     `json:"id"`
	Aliases          []string                   `json:"aliases"`
	Summary          string                     `json:"summary"`
	Details          string                     `json:"details"`
	Withdrawn        string                     `json:"withdrawn"`
	Severity         []osvSeverity              `json:"severity"`
	DatabaseSpecific map[string]json.RawMessage `json:"database_specific"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

func osvCVE(rec osvRecord) (string, bool) {
	if id, ok := normalizeCVE(rec.ID); ok {
		return id, true
	}
	for _, a := range rec.Aliases {
		if id, ok := normalizeCVE(a); ok {
			return id, true
		}
	}
	return "", false
}

func osvText(summary, details string) string {
	s, d := strings.TrimSpace(summary), strings.TrimSpace(details)
	switch {
	case s == "":
		return d
	case d == "":
		return s
	case strings.HasPrefix(d, s):
		return d
	}
	return s + "\n\n" + d
}

// osvVector prefers a CVSS v3 vector, then v4. OSV gives vectors only, not numeric scores.
func osvVector(sev []osvSeverity) *string {
	for _, want := range []string{"CVSS_V3", "CVSS_V4"} {
		for _, s := range sev {
			v := strings.TrimSpace(s.Score)
			if s.Type == want && validVector(v) {
				return &v
			}
		}
	}
	return nil
}

func osvCWEs(rec osvRecord) []string {
	raw, ok := rec.DatabaseSpecific["cwe_ids"]
	if !ok {
		return nil
	}
	var ids []string
	if err := json.Unmarshal(raw, &ids); err != nil {
		return nil
	}
	return ids
}

// parseOSV reads one OSV record, an array of records, or an API response {"vulns": [...]}.
// OSV records describe vulnerabilities, not scans, so the caller names the target.
func parseOSV(r io.Reader, target string) ([]Finding, ParseStats, error) {
	var st ParseStats
	target = truncate(strings.TrimSpace(target), maxTarget)
	if target == "" {
		return nil, st, errors.New("target is required")
	}
	data, err := readAll(r, maxInputBytes)
	if err != nil {
		return nil, st, err
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, st, errors.New("input is empty")
	}
	var records []osvRecord
	if data[0] == '[' {
		if err := json.Unmarshal(data, &records); err != nil {
			return nil, st, fmt.Errorf("parse OSV records: %w", err)
		}
	} else {
		var wrap struct {
			Vulns []osvRecord `json:"vulns"`
		}
		if err := json.Unmarshal(data, &wrap); err != nil {
			return nil, st, fmt.Errorf("parse OSV record: %w", err)
		}
		if len(wrap.Vulns) > 0 {
			records = wrap.Vulns
		} else {
			var one osvRecord
			if err := json.Unmarshal(data, &one); err != nil {
				return nil, st, fmt.Errorf("parse OSV record: %w", err)
			}
			if one.ID == "" {
				return nil, st, errors.New("input does not look like an OSV record (no id)")
			}
			records = []osvRecord{one}
		}
	}

	var raw []Finding
	for _, rec := range records {
		st.Seen++
		if strings.TrimSpace(rec.Withdrawn) != "" {
			st.SkippedWithdrawn++
			continue
		}
		cve, ok := osvCVE(rec)
		if !ok {
			st.SkippedNoCVE++
			continue
		}
		desc := osvText(rec.Summary, rec.Details)
		if desc == "" {
			st.SkippedNoText++
			continue
		}
		raw = append(raw, Finding{
			CVE: cve, Source: "osv", Target: target,
			Description: truncate(desc, maxDescription),
			CVSSVector:  osvVector(rec.Severity), CWEs: cleanCWEs(osvCWEs(rec)),
		})
	}
	out := dedupe(raw, &st)
	return out, st, nil
}
