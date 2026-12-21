package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

type sender struct {
	base    string
	client  *http.Client
	workers int
	retries int
	backoff time.Duration
}

type SendStats struct {
	Processed  int
	Created    int
	Duplicates int
	Escalated  int
	Dismissed  int
	Rejected   int
	Failed     int
}

type outcome struct {
	kind   string // created, duplicate, rejected, failed
	action string
	err    error
}

func (st *SendStats) add(o outcome) {
	st.Processed++
	switch o.kind {
	case "created":
		st.Created++
		switch o.action {
		case "escalate":
			st.Escalated++
		case "dismiss":
			st.Dismissed++
		}
	case "duplicate":
		st.Duplicates++
	case "rejected":
		st.Rejected++
	default:
		st.Failed++
	}
}

// post sends one finding. Network errors and 5xx are retried with backoff. Retrying is safe because
// triage-api returns the stored decision for a finding it has already seen.
func (s *sender) post(ctx context.Context, f Finding) outcome {
	body, err := json.Marshal(f)
	if err != nil {
		return outcome{kind: "failed", err: err}
	}
	var lastErr error
	for attempt := 0; attempt <= s.retries; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(s.backoff * time.Duration(1<<(attempt-1))):
			case <-ctx.Done():
				return outcome{kind: "failed", err: ctx.Err()}
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.base+"/findings", bytes.NewReader(body))
		if err != nil {
			return outcome{kind: "failed", err: err}
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := s.client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		_ = resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		switch {
		case resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusOK:
			var r struct {
				Action    string `json:"action"`
				Duplicate bool   `json:"duplicate"`
			}
			if err := json.Unmarshal(data, &r); err != nil {
				return outcome{kind: "failed", err: fmt.Errorf("decode response: %w", err)}
			}
			if resp.StatusCode == http.StatusOK || r.Duplicate {
				return outcome{kind: "duplicate", action: r.Action}
			}
			return outcome{kind: "created", action: r.Action}
		case resp.StatusCode >= 400 && resp.StatusCode < 500:
			msg := string(data)
			if len(msg) > 200 {
				msg = msg[:200]
			}
			return outcome{kind: "rejected", err: fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)}
		default:
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
	}
	return outcome{kind: "failed", err: lastErr}
}

// send posts all findings with a small worker pool. Findings not processed because ctx was
// cancelled are the difference between len(findings) and Processed.
func (s *sender) send(ctx context.Context, findings []Finding, logf func(format string, args ...any)) SendStats {
	var (
		st SendStats
		mu sync.Mutex
		wg sync.WaitGroup
	)
	jobs := make(chan Finding)
	for i := 0; i < s.workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range jobs {
				o := s.post(ctx, f)
				mu.Lock()
				st.add(o)
				if o.err != nil {
					logf("%s (%s): %v", f.CVE, f.Target, o.err)
				}
				mu.Unlock()
			}
		}()
	}
feed:
	for _, f := range findings {
		select {
		case jobs <- f:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	return st
}
