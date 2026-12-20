package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

var errConflict = errors.New("already reviewed")

type apiClient struct {
	base   string
	client *http.Client
}

func newClient(base string) *apiClient {
	return &apiClient{base: strings.TrimRight(base, "/"), client: &http.Client{Timeout: 10 * time.Second}}
}

type AuditItem struct {
	ID          int64    `json:"id"`
	CVE         string   `json:"cve"`
	Description string   `json:"description"`
	CVSSVector  *string  `json:"cvss_vector"`
	CVSSScore   *float64 `json:"cvss_score"`
	CWEs        []string `json:"cwes"`
}

type StratumSummary struct {
	Stratum   int `json:"stratum"`
	Dismissed int `json:"dismissed"`
	Queued    int `json:"queued"`
	Reviewed  int `json:"reviewed"`
	Misses    int `json:"misses"`
	Unclear   int `json:"unclear"`
}

type Estimate struct {
	RateLower float64 `json:"rate_lower"`
	RateUpper float64 `json:"rate_upper"`
}

type Summary struct {
	Strata         []StratumSummary `json:"strata"`
	TotalDismissed int              `json:"total_dismissed"`
	Estimate       *Estimate        `json:"estimate"`
	Note           string           `json:"note"`
}

func (c *apiClient) do(ctx context.Context, method, path string, body, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusConflict {
		return errConflict
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := strings.TrimSpace(string(data))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

func (c *apiClient) queue(ctx context.Context, limit int) ([]AuditItem, error) {
	var items []AuditItem
	err := c.do(ctx, http.MethodGet, fmt.Sprintf("/audit/queue?limit=%d", limit), nil, &items)
	return items, err
}

func (c *apiClient) verdict(ctx context.Context, id int64, verdict, reviewer, note string) error {
	body := map[string]string{"verdict": verdict, "reviewer": reviewer, "note": note}
	return c.do(ctx, http.MethodPost, fmt.Sprintf("/audit/%d/verdict", id), body, nil)
}

func (c *apiClient) summary(ctx context.Context) (Summary, error) {
	var s Summary
	err := c.do(ctx, http.MethodGet, "/audit/summary", nil, &s)
	return s, err
}
