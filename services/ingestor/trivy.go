package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

type trivyReport struct {
	SchemaVersion int           `json:"SchemaVersion"`
	Results       []trivyResult `json:"Results"`
}

type trivyResult struct {
	Target          string      `json:"Target"`
	Vulnerabilities []trivyVuln `json:"Vulnerabilities"`
}

type trivyVuln struct {
	VulnerabilityID string                `json:"VulnerabilityID"`
	Title           string                `json:"Title"`
	Description     string                `json:"Description"`
	CweIDs          []string              `json:"CweIDs"`
	CVSS            map[string]trivyScore `json:"CVSS"`
}

type trivyScore struct {
	V3Vector string  `json:"V3Vector"`
	V3Score  float64 `json:"V3Score"`
}

func sourceRank(k string) int {
	switch k {
	case "nvd":
		return 0
	case "ghsa":
		return 1
	case "redhat":
		return 2
	}
	return 3
}

// trivyCVSS picks a CVSS v3/v4 vector, preferring nvd, then ghsa, then redhat, then other sources by name.
func trivyCVSS(m map[string]trivyScore) (*string, *float64) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		ri, rj := sourceRank(keys[i]), sourceRank(keys[j])
		if ri != rj {
			return ri < rj
		}
		return keys[i] < keys[j]
	})
	for _, k := range keys {
		s := m[k]
		v := strings.TrimSpace(s.V3Vector)
		if !validVector(v) {
			continue
		}
		var score *float64
		if s.V3Score > 0 && s.V3Score <= 10 {
			sc := s.V3Score
			score = &sc
		}
		return &v, score
	}
	return nil, nil
}

// parseTrivy reads a Trivy JSON report (object with Results, or the older bare array of results).
func parseTrivy(r io.Reader) ([]Finding, ParseStats, error) {
	var st ParseStats
	data, err := readAll(r, maxInputBytes)
	if err != nil {
		return nil, st, err
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, st, errors.New("input is empty")
	}
	var results []trivyResult
	if data[0] == '[' {
		if err := json.Unmarshal(data, &results); err != nil {
			return nil, st, fmt.Errorf("parse Trivy report: %w", err)
		}
	} else {
		var rep trivyReport
		if err := json.Unmarshal(data, &rep); err != nil {
			return nil, st, fmt.Errorf("parse Trivy report: %w", err)
		}
		if rep.SchemaVersion == 0 && rep.Results == nil {
			return nil, st, errors.New("input does not look like a Trivy JSON report (no SchemaVersion or Results)")
		}
		results = rep.Results
	}

	var raw []Finding
	for _, res := range results {
		target := truncate(strings.TrimSpace(res.Target), maxTarget)
		if target == "" {
			target = "unknown"
		}
		for _, v := range res.Vulnerabilities {
			st.Seen++
			cve, ok := normalizeCVE(v.VulnerabilityID)
			if !ok {
				st.SkippedNoCVE++
				continue
			}
			desc := strings.TrimSpace(v.Description)
			if desc == "" {
				desc = strings.TrimSpace(v.Title)
			}
			if desc == "" {
				st.SkippedNoText++
				continue
			}
			vec, score := trivyCVSS(v.CVSS)
			raw = append(raw, Finding{
				CVE: cve, Source: "trivy", Target: target,
				Description: truncate(desc, maxDescription),
				CVSSVector:  vec, CVSSScore: score, CWEs: cleanCWEs(v.CweIDs),
			})
		}
	}
	out := dedupe(raw, &st)
	return out, st, nil
}
