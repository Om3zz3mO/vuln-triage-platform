package main

import (
	"testing"
	"time"
)

func clearConfigEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"ADDR", "DB_PATH", "SCORER_URL", "SCORER_TIMEOUT", "AUDIT_PROBS", "ESCALATE_NO_CVSS"} {
		t.Setenv(k, "")
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	clearConfigEnv(t)
	c, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != "127.0.0.1:8080" || c.ScorerTimeout != 2*time.Second || !c.EscalateNoCVSS || c.AuditProbs[0] != 0.055 {
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

func TestLoadConfigOverridesAndErrors(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		wantErr bool
		wantEsc bool
	}{
		{"policy off", map[string]string{"ESCALATE_NO_CVSS": "false"}, false, false},
		{"policy off as 0", map[string]string{"ESCALATE_NO_CVSS": "0"}, false, false},
		{"policy on", map[string]string{"ESCALATE_NO_CVSS": "true"}, false, true},
		{"policy not a bool", map[string]string{"ESCALATE_NO_CVSS": "maybe"}, true, false},
		{"too few audit probabilities", map[string]string{"AUDIT_PROBS": "1,1,1"}, true, false},
		{"audit probability above one", map[string]string{"AUDIT_PROBS": "0.1,0.1,0.1,2"}, true, false},
		{"audit probability not a number", map[string]string{"AUDIT_PROBS": "a,b,c,d"}, true, false},
		{"timeout zero", map[string]string{"SCORER_TIMEOUT": "0s"}, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearConfigEnv(t)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			c, err := loadConfig()
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && c.EscalateNoCVSS != tt.wantEsc {
				t.Fatalf("EscalateNoCVSS = %v, want %v", c.EscalateNoCVSS, tt.wantEsc)
			}
		})
	}
}
