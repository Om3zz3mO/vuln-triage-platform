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

// Scorer scores a finding. It is an interface so tests can use a fake.
type Scorer interface {
	Score(ctx context.Context, f Finding) (ScoreResult, error)
}

// ScorerClient calls the Python scorer's POST /score endpoint.
type ScorerClient struct {
	baseURL string
	client  *http.Client
}

func NewScorerClient(baseURL string, timeout time.Duration) *ScorerClient {
	return &ScorerClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		client:  &http.Client{Timeout: timeout},
	}
}

type scoreRequest struct {
	Description string   `json:"description"`
	CVSSVector  *string  `json:"cvss_vector,omitempty"`
	CVSSScore   *float64 `json:"cvss_score,omitempty"`
	CWEs        []string `json:"cwes"`
}

func (c *ScorerClient) Score(ctx context.Context, f Finding) (ScoreResult, error) {
	cwes := f.CWEs
	if cwes == nil {
		cwes = []string{} // the scorer rejects null
	}
	body, err := json.Marshal(scoreRequest{Description: f.Description, CVSSVector: f.CVSSVector, CVSSScore: f.CVSSScore, CWEs: cwes})
	if err != nil {
		return ScoreResult{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/score", bytes.NewReader(body))
	if err != nil {
		return ScoreResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return ScoreResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return ScoreResult{}, fmt.Errorf("scorer returned HTTP %d", resp.StatusCode)
	}
	var out ScoreResult
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&out); err != nil {
		return ScoreResult{}, fmt.Errorf("decode scorer response: %w", err)
	}
	if out.Percentile < 0 || out.Percentile > 100 || out.Budget <= 0 || out.Budget >= 1 {
		return ScoreResult{}, errors.New("scorer returned out-of-range values")
	}
	return out, nil
}
