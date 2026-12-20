package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const (
	ghsaAPI       = "https://api.github.com"
	traefikPrefix = "github.com/traefik/traefik"
	traefikTarget = "traefik"
	maxPages      = 20
	maxPageBytes  = 32 << 20
	traefikRepo   = "traefik/traefik"
)

var traefikPackages = []string{
	"github.com/traefik/traefik",
	"github.com/traefik/traefik/v2",
	"github.com/traefik/traefik/v3",
}

type ghsaCVSS struct {
	VectorString *string  `json:"vector_string"`
	Score        *float64 `json:"score"`
}

type ghsaAdvisory struct {
	GHSAID         string `json:"ghsa_id"`
	CVEID          string `json:"cve_id"`
	Summary        string `json:"summary"`
	Description    string `json:"description"`
	WithdrawnAt    string `json:"withdrawn_at"`
	CVSS           *ghsaCVSS
	CVSSSeverities *struct {
		V3 *ghsaCVSS `json:"cvss_v3"`
		V4 *ghsaCVSS `json:"cvss_v4"`
	} `json:"cvss_severities"`
	CWEs []struct {
		CWEID string `json:"cwe_id"`
	} `json:"cwes"`
	Vulnerabilities []struct {
		Package *struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
	} `json:"vulnerabilities"`
}

// UnmarshalJSON maps the legacy "cvss" field without clashing with Go's field-name matching.
func (a *ghsaAdvisory) UnmarshalJSON(data []byte) error {
	type plain ghsaAdvisory
	aux := struct {
		*plain
		Legacy *ghsaCVSS `json:"cvss"`
	}{plain: (*plain)(a)}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	a.CVSS = aux.Legacy
	return nil
}

func affectsPrefix(a ghsaAdvisory, prefix string) bool {
	for _, v := range a.Vulnerabilities {
		if v.Package == nil {
			continue
		}
		n := v.Package.Name
		if n == prefix || strings.HasPrefix(n, prefix+"/") {
			return true
		}
	}
	return false
}

// ghsaVector prefers the v3 entry, then the legacy "cvss" field, then v4.
func ghsaVector(a ghsaAdvisory) (*string, *float64) {
	var cands []*ghsaCVSS
	if a.CVSSSeverities != nil {
		cands = append(cands, a.CVSSSeverities.V3)
	}
	cands = append(cands, a.CVSS)
	if a.CVSSSeverities != nil {
		cands = append(cands, a.CVSSSeverities.V4)
	}
	for _, c := range cands {
		if c == nil || c.VectorString == nil {
			continue
		}
		v := strings.TrimSpace(*c.VectorString)
		if !validVector(v) {
			continue
		}
		var score *float64
		if c.Score != nil && *c.Score > 0 && *c.Score <= 10 {
			s := *c.Score
			score = &s
		}
		return &v, score
	}
	return nil, nil
}

func buildGHSA(advs []ghsaAdvisory, prefix, target string) ([]Finding, ParseStats) {
	var st ParseStats
	var raw []Finding
	for _, a := range advs {
		st.Seen++
		if strings.TrimSpace(a.WithdrawnAt) != "" {
			st.SkippedWithdrawn++
			continue
		}
		if !affectsPrefix(a, prefix) {
			st.SkippedUnrelated++
			continue
		}
		cve, ok := normalizeCVE(a.CVEID)
		if !ok {
			st.SkippedNoCVE++
			continue
		}
		desc := osvText(a.Summary, a.Description)
		if desc == "" {
			st.SkippedNoText++
			continue
		}
		var cwes []string
		for _, c := range a.CWEs {
			cwes = append(cwes, c.CWEID)
		}
		vec, score := ghsaVector(a)
		raw = append(raw, Finding{
			CVE: cve, Source: "advisory", Target: target,
			Description: truncate(desc, maxDescription),
			CVSSVector:  vec, CVSSScore: score, CWEs: cleanCWEs(cwes),
		})
	}
	out := dedupe(raw, &st)
	return out, st
}

// parseGHSA reads a saved API response: a JSON array of advisories.
func parseGHSA(r io.Reader, prefix, target string) ([]Finding, ParseStats, error) {
	var st ParseStats
	data, err := readAll(r, maxInputBytes)
	if err != nil {
		return nil, st, err
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '[' {
		return nil, st, errors.New("input must be a JSON array of GitHub advisories")
	}
	var advs []ghsaAdvisory
	if err := json.Unmarshal(data, &advs); err != nil {
		return nil, st, fmt.Errorf("parse advisories: %w", err)
	}
	f, st := buildGHSA(advs, prefix, target)
	return f, st, nil
}

type ghsaClient struct {
	base   string
	token  string
	client *http.Client
}

// nextLink returns the rel="next" URL from a Link header, or "".
func nextLink(h string) string {
	for _, part := range strings.Split(h, ",") {
		segs := strings.Split(part, ";")
		if len(segs) < 2 {
			continue
		}
		u := strings.TrimSpace(segs[0])
		if !strings.HasPrefix(u, "<") || !strings.HasSuffix(u, ">") {
			continue
		}
		for _, p := range segs[1:] {
			if strings.ReplaceAll(strings.TrimSpace(p), " ", "") == `rel="next"` {
				return strings.Trim(u, "<>")
			}
		}
	}
	return ""
}

func sameOrigin(a, b string) bool {
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	return err1 == nil && err2 == nil && ua.Scheme == ub.Scheme && ua.Host == ub.Host
}

func (c *ghsaClient) page(ctx context.Context, u string) ([]ghsaAdvisory, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "vuln-triage-platform-ingestor")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	data, err := readAll(resp.Body, maxPageBytes)
	if err != nil {
		return nil, "", err
	}
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusTooManyRequests ||
		(resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-RateLimit-Remaining") == "0"):
		return nil, "", fmt.Errorf("GitHub API rate limit reached (HTTP %d, resets at unix time %s); set GITHUB_TOKEN or try again later",
			resp.StatusCode, resp.Header.Get("X-RateLimit-Reset"))
	default:
		msg := strings.TrimSpace(string(data))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return nil, "", fmt.Errorf("GitHub API returned HTTP %d: %s", resp.StatusCode, msg)
	}
	var advs []ghsaAdvisory
	if err := json.Unmarshal(data, &advs); err != nil {
		return nil, "", fmt.Errorf("decode advisories: %w", err)
	}
	return advs, nextLink(resp.Header.Get("Link")), nil
}

// fetchURL follows rel="next" links from start. It refuses links to other hosts.
func (c *ghsaClient) fetchURL(ctx context.Context, start string) ([]ghsaAdvisory, error) {
	var all []ghsaAdvisory
	next := start
	for pages := 0; next != ""; pages++ {
		if pages >= maxPages {
			return nil, fmt.Errorf("more than %d pages of advisories", maxPages)
		}
		if !sameOrigin(next, c.base) {
			return nil, fmt.Errorf("refusing to follow a link to another host: %s", next)
		}
		advs, link, err := c.page(ctx, next)
		if err != nil {
			return nil, err
		}
		all = append(all, advs...)
		next = link
	}
	return all, nil
}

// fetch lists the reviewed global advisories that affect one package.
func (c *ghsaClient) fetch(ctx context.Context, pkg string) ([]ghsaAdvisory, error) {
	q := url.Values{}
	q.Set("affects", pkg)
	q.Set("type", "reviewed")
	q.Set("per_page", "100")
	q.Set("sort", "published")
	q.Set("direction", "desc")
	return c.fetchURL(ctx, c.base+"/advisories?"+q.Encode())
}

// fetchRepo lists a repository's published advisories, for example "traefik/traefik".
func (c *ghsaClient) fetchRepo(ctx context.Context, repo string) ([]ghsaAdvisory, error) {
	q := url.Values{}
	q.Set("state", "published")
	q.Set("per_page", "100")
	return c.fetchURL(ctx, c.base+"/repos/"+repo+"/security-advisories?"+q.Encode())
}

// mergeByGHSA concatenates the lists and keeps the first advisory for each GHSA id.
func mergeByGHSA(lists ...[]ghsaAdvisory) []ghsaAdvisory {
	seen := map[string]bool{}
	var out []ghsaAdvisory
	for _, l := range lists {
		for _, a := range l {
			if a.GHSAID != "" {
				if seen[a.GHSAID] {
					continue
				}
				seen[a.GHSAID] = true
			}
			out = append(out, a)
		}
	}
	return out
}

// fetchAll fetches every package from the global database and merges the results by GHSA id.
func (c *ghsaClient) fetchAll(ctx context.Context, pkgs []string) ([]ghsaAdvisory, error) {
	var lists [][]ghsaAdvisory
	for _, p := range pkgs {
		advs, err := c.fetch(ctx, p)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		lists = append(lists, advs)
	}
	return mergeByGHSA(lists...), nil
}

// fetchTraefik combines the repository's published advisories (first, so its copy wins)
// with the reviewed global database entries for the three module paths.
func (c *ghsaClient) fetchTraefik(ctx context.Context) ([]ghsaAdvisory, error) {
	repoAdvs, err := c.fetchRepo(ctx, traefikRepo)
	if err != nil {
		return nil, fmt.Errorf("repository %s: %w", traefikRepo, err)
	}
	globalAdvs, err := c.fetchAll(ctx, traefikPackages)
	if err != nil {
		return nil, err
	}
	return mergeByGHSA(repoAdvs, globalAdvs), nil
}
