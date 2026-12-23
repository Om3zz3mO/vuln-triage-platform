package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"regexp"
	"sync"
	"time"
)

const (
	ReasonKnownExploited       = "known_exploited"
	ReasonExploitationReported = "exploitation_reported"
)

// exploitRE mirrors STRONG in services/scorer/features.py. A negated phrase also matches,
// which errs toward escalation.
var exploitRE = regexp.MustCompile(`(?i)in the wild|actively exploit\w*|being exploited|known to be exploited|` +
	`aware of (?:a |the )?reports?|reports? of (?:active )?exploitation|under (?:active )?exploitation|` +
	`may have been (?:actively )?exploited|exploitation (?:of this|has been|is occurring)`)

// KEV is the set of CVE ids in a local copy of CISA's catalog.
type KEV struct {
	mu   sync.RWMutex
	path string
	ids  map[string]bool
}

func NewKEV(path string) *KEV { return &KEV{path: path} }

// Reload reads the file. On error the previous set is kept.
func (k *KEV) Reload() (int, error) {
	data, err := os.ReadFile(k.path) //nolint:gosec // G304: the path is operator configuration
	if err != nil {
		return 0, err
	}
	var doc struct {
		Vulnerabilities []struct {
			CVE string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return 0, fmt.Errorf("parse KEV file: %w", err)
	}
	if len(doc.Vulnerabilities) == 0 {
		return 0, errors.New("KEV file has no entries")
	}
	ids := make(map[string]bool, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		ids[v.CVE] = true
	}
	k.mu.Lock()
	k.ids = ids
	k.mu.Unlock()
	return len(ids), nil
}

// Has is safe on a nil KEV, which means no catalog is configured.
func (k *KEV) Has(cve string) bool {
	if k == nil {
		return false
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.ids[cve]
}

// knownExploited returns the override reason for a finding, or "".
func knownExploited(k *KEV, f Finding) string {
	switch {
	case k.Has(f.CVE):
		return ReasonKnownExploited
	case exploitRE.MatchString(f.Description):
		return ReasonExploitationReported
	}
	return ""
}

// override escalates and keeps the model's result for analysis. It is never audit-sampled.
func override(d Decision, reason string) Decision {
	return Decision{Action: DecisionEscalate, Reason: reason, Result: d.Result}
}

// EscalateDismissed records an escalation for every dismissed finding whose CVE is now listed.
func (s *Store) EscalateDismissed(ctx context.Context, listed func(string) bool) ([]string, error) {
	type row struct {
		id  int64
		cve string
	}
	var hits []row
	err := s.queryRows(ctx, `SELECT f.id, f.cve FROM findings f
		LEFT JOIN escalations e ON e.finding_id = f.id
		WHERE f.action = 'dismiss' AND e.finding_id IS NULL`, nil, func(r *sql.Rows) error {
		var x row
		if err := r.Scan(&x.id, &x.cve); err != nil {
			return err
		}
		if listed(x.cve) {
			hits = append(hits, x)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var cves []string
	for _, h := range hits {
		if _, err := s.db.ExecContext(ctx, `INSERT INTO escalations (finding_id, reason, created_at) VALUES (?,?,?)`,
			h.id, ReasonKnownExploited, time.Now().UTC().Format(time.RFC3339)); err != nil {
			return cves, err
		}
		cves = append(cves, h.cve)
	}
	return cves, nil
}

func (s *Server) recheck(ctx context.Context) {
	cves, err := s.store.EscalateDismissed(ctx, s.kev.Has)
	if err != nil {
		log.Printf("re-check dismissals: %v", err)
	}
	for _, c := range cves {
		s.metrics.Reescalations.Inc()
		log.Printf("ALERT: previously dismissed %s is now in KEV", c)
	}
}

func (s *Server) watchKEV(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n, err := s.kev.Reload(); err != nil {
				log.Printf("KEV reload failed, keeping the previous list: %v", err)
			} else {
				s.metrics.KEVEntries.Set(float64(n))
			}
			s.recheck(ctx)
		}
	}
}
