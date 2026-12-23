package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Addr           string
	DBPath         string
	ScorerURL      string
	ScorerTimeout  time.Duration
	AuditProbs     [4]float64
	EscalateNoCVSS bool
	KEVPath        string
	KEVReload      time.Duration
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// parseProbs reads four comma-separated probabilities in [0, 1], one per stratum.
func parseProbs(s string) ([4]float64, error) {
	var out [4]float64
	parts := strings.Split(s, ",")
	if len(parts) != 4 {
		return out, fmt.Errorf("AUDIT_PROBS needs 4 comma-separated values, got %d", len(parts))
	}
	for i, p := range parts {
		v, err := strconv.ParseFloat(strings.TrimSpace(p), 64)
		if err != nil || v < 0 || v > 1 {
			return out, fmt.Errorf("AUDIT_PROBS value %q must be a number between 0 and 1", p)
		}
		out[i] = v
	}
	return out, nil
}

func loadConfig() (Config, error) {
	c := Config{
		Addr:      getenv("ADDR", "127.0.0.1:8080"),
		DBPath:    getenv("DB_PATH", "triage.db"),
		ScorerURL: getenv("SCORER_URL", "http://127.0.0.1:8000"),
	}
	d, err := time.ParseDuration(getenv("SCORER_TIMEOUT", "2s"))
	if err != nil || d <= 0 {
		return c, fmt.Errorf("SCORER_TIMEOUT must be a positive duration such as 2s")
	}
	c.ScorerTimeout = d
	// default: about 100 audits per stratum at the test-set scale of ~60,000 dismissed findings
	probs, err := parseProbs(getenv("AUDIT_PROBS", "0.055,0.024,0.0083,0.0024"))
	if err != nil {
		return c, err
	}
	c.AuditProbs = probs
	esc, err := strconv.ParseBool(getenv("ESCALATE_NO_CVSS", "true"))
	if err != nil {
		return c, fmt.Errorf("ESCALATE_NO_CVSS must be true or false")
	}
	c.EscalateNoCVSS = esc
	c.KEVPath = os.Getenv("KEV_PATH")
	reload, err := time.ParseDuration(getenv("KEV_RELOAD", "1h"))
	if err != nil || reload <= 0 {
		return c, fmt.Errorf("KEV_RELOAD must be a positive duration such as 1h")
	}
	c.KEVReload = reload
	return c, nil
}
