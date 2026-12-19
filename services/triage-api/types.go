package main

import (
	"errors"
	"regexp"
	"strings"
)

// Finding is one vulnerability finding submitted for triage.
type Finding struct {
	CVE         string   `json:"cve"`
	Source      string   `json:"source"`
	Target      string   `json:"target"`
	Description string   `json:"description"`
	CVSSVector  *string  `json:"cvss_vector"`
	CVSSScore   *float64 `json:"cvss_score"`
	CWEs        []string `json:"cwes"`
}

var (
	cveRE        = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	validSources = map[string]bool{"trivy": true, "osv": true, "advisory": true, "manual": true}
)

// Validate checks limits that match the scorer's own input limits.
func (f *Finding) Validate() error {
	switch {
	case !cveRE.MatchString(f.CVE):
		return errors.New("cve must look like CVE-2024-12345")
	case !validSources[f.Source]:
		return errors.New("source must be one of trivy, osv, advisory, manual")
	case len(f.Target) > 500:
		return errors.New("target is too long")
	case strings.TrimSpace(f.Description) == "":
		return errors.New("description is required")
	case len(f.Description) > 20000:
		return errors.New("description is too long")
	case f.CVSSScore != nil && (*f.CVSSScore < 0 || *f.CVSSScore > 10):
		return errors.New("cvss_score must be between 0 and 10")
	case f.CVSSVector != nil && len(*f.CVSSVector) > 200:
		return errors.New("cvss_vector is too long")
	case len(f.CWEs) > 50:
		return errors.New("too many cwes")
	}
	return nil
}
