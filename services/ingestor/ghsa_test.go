package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const ghsaJSON = `[
 {"ghsa_id":"GHSA-aaaa-aaaa-aaaa","cve_id":"CVE-2024-7001","summary":"Traefik XSS","description":"Details of the XSS.",
  "cvss":{"vector_string":"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N","score":6.1},
  "cvss_severities":{"cvss_v3":{"vector_string":"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N","score":6.1},"cvss_v4":{"vector_string":null,"score":null}},
  "cwes":[{"cwe_id":"CWE-79","name":"XSS"}],
  "vulnerabilities":[{"package":{"ecosystem":"go","name":"github.com/traefik/traefik/v2"}}]},
 {"ghsa_id":"GHSA-bbbb-bbbb-bbbb","cve_id":null,"summary":"No CVE","description":"d",
  "vulnerabilities":[{"package":{"ecosystem":"go","name":"github.com/traefik/traefik/v3"}}]},
 {"ghsa_id":"GHSA-cccc-cccc-cccc","cve_id":"CVE-2024-7003","summary":"Other project",
  "vulnerabilities":[{"package":{"ecosystem":"go","name":"github.com/other/thing"}}]},
 {"ghsa_id":"GHSA-dddd-dddd-dddd","cve_id":"CVE-2024-7004","summary":"Withdrawn","withdrawn_at":"2024-03-01T00:00:00Z",
  "vulnerabilities":[{"package":{"ecosystem":"go","name":"github.com/traefik/traefik"}}]},
 {"ghsa_id":"GHSA-eeee-eeee-eeee","cve_id":"CVE-2024-7005","summary":"Prefix boundary",
  "vulnerabilities":[{"package":{"ecosystem":"go","name":"github.com/traefik/traefik-extra"}}]},
 {"ghsa_id":"GHSA-ffff-ffff-ffff","cve_id":"CVE-2024-7002","summary":"Legacy cvss only",
  "cvss":{"vector_string":"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","score":7.5},
  "vulnerabilities":[{"package":null},{"package":{"ecosystem":"go","name":"github.com/traefik/traefik"}}]}
]`

func TestBuildGHSA(t *testing.T) {
	fs, st, err := parseGHSA(strings.NewReader(ghsaJSON), traefikPrefix, traefikTarget)
	if err != nil {
		t.Fatal(err)
	}
	want := ParseStats{Seen: 6, Kept: 2, SkippedNoCVE: 1, SkippedWithdrawn: 1, SkippedUnrelated: 2}
	if st != want {
		t.Fatalf("stats = %+v, want %+v", st, want)
	}
	a := fs[0]
	if a.CVE != "CVE-2024-7001" || a.Source != "advisory" || a.Target != "traefik" {
		t.Fatalf("unexpected finding: %+v", a)
	}
	if a.Description != "Traefik XSS\n\nDetails of the XSS." || len(a.CWEs) != 1 || a.CWEs[0] != "CWE-79" {
		t.Fatalf("description or CWEs wrong: %q %v", a.Description, a.CWEs)
	}
	if a.CVSSVector == nil || !strings.HasPrefix(*a.CVSSVector, "CVSS:3.1/") || a.CVSSScore == nil || *a.CVSSScore != 6.1 {
		t.Fatalf("cvss wrong: %v %v", a.CVSSVector, a.CVSSScore)
	}
	f := fs[1]
	if f.CVE != "CVE-2024-7002" || f.CVSSVector == nil || !strings.HasPrefix(*f.CVSSVector, "CVSS:3.0/") {
		t.Fatalf("the legacy cvss field must be used when cvss_severities is absent: %+v", f)
	}
}

func TestParseGHSARejectsNonArrays(t *testing.T) {
	for _, in := range []string{"", "{}", `{"message":"Not Found"}`} {
		if _, _, err := parseGHSA(strings.NewReader(in), traefikPrefix, traefikTarget); err == nil {
			t.Fatalf("input %q must be an error", in)
		}
	}
}

func TestNextLink(t *testing.T) {
	both := `<https://api.github.com/advisories?after=abc>; rel="next", <https://api.github.com/advisories?before=xyz>; rel="prev"`
	tests := []struct{ name, in, want string }{
		{"next and prev", both, "https://api.github.com/advisories?after=abc"},
		{"prev only", `<https://api.github.com/advisories?before=xyz>; rel="prev"`, ""},
		{"empty", "", ""},
		{"garbage", "nonsense", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := nextLink(tt.in); got != tt.want {
				t.Fatalf("nextLink = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFetchAllPaginatesDedupesAndSendsHeaders(t *testing.T) {
	var srv *httptest.Server
	var mu sync.Mutex
	requests := 0
	var auth, accept string
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		auth, accept = r.Header.Get("Authorization"), r.Header.Get("Accept")
		mu.Unlock()
		q := r.URL.Query()
		switch {
		case q.Get("affects") == "pkg/a" && q.Get("after") == "":
			w.Header().Set("Link", fmt.Sprintf(`<%s/advisories?affects=pkg%%2Fa&after=c1>; rel="next"`, srv.URL))
			fmt.Fprint(w, `[{"ghsa_id":"GHSA-1"},{"ghsa_id":"GHSA-2"}]`)
		case q.Get("affects") == "pkg/a" && q.Get("after") == "c1":
			fmt.Fprint(w, `[{"ghsa_id":"GHSA-3"}]`)
		case q.Get("affects") == "pkg/b":
			fmt.Fprint(w, `[{"ghsa_id":"GHSA-2"},{"ghsa_id":"GHSA-4"}]`)
		default:
			http.Error(w, "unexpected query", http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	c := &ghsaClient{base: srv.URL, token: "secret", client: srv.Client()}
	advs, err := c.fetchAll(context.Background(), []string{"pkg/a", "pkg/b"})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, a := range advs {
		ids = append(ids, a.GHSAID)
	}
	if strings.Join(ids, ",") != "GHSA-1,GHSA-2,GHSA-3,GHSA-4" {
		t.Fatalf("ids = %v", ids)
	}
	if requests != 3 {
		t.Fatalf("requests = %d, want 3", requests)
	}
	if auth != "Bearer secret" || accept != "application/vnd.github+json" {
		t.Fatalf("headers wrong: auth=%q accept=%q", auth, accept)
	}
}

func TestFetchRefusesForeignNextLink(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Link", `<https://evil.example/advisories?after=x>; rel="next"`)
		fmt.Fprint(w, `[]`)
	}))
	defer srv.Close()
	c := &ghsaClient{base: srv.URL, token: "secret", client: srv.Client()}
	if _, err := c.fetchAll(context.Background(), []string{"pkg"}); err == nil || !strings.Contains(err.Error(), "another host") {
		t.Fatalf("expected a refusal to follow a link to another host, got %v", err)
	}
}

func TestFetchErrors(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		want    string
	}{
		{"rate limited", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.WriteHeader(http.StatusForbidden)
		}, "rate limit"},
		{"too many requests", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }, "rate limit"},
		{"server error", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "boom", http.StatusInternalServerError) }, "HTTP 500"},
		{"not json", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>") }, "decode"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(tt.handler)
			defer srv.Close()
			c := &ghsaClient{base: srv.URL, client: srv.Client()}
			if _, err := c.fetchAll(context.Background(), []string{"pkg"}); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestRunTraefikFromFileAndFromAPI(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"traefik", "-file", "-", "-dry-run"}, strings.NewReader(ghsaJSON), &out, &errOut); code != 0 {
		t.Fatalf("file mode exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "kept 2") || !strings.Contains(out.String(), "Also skipped 2 advisory") {
		t.Fatalf("unexpected output: %s", out.String())
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, ghsaJSON) }))
	defer srv.Close()
	out.Reset()
	errOut.Reset()
	if code := run(context.Background(), []string{"traefik", "-dry-run", "-github-url", srv.URL}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("api mode exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "kept 2") {
		t.Fatalf("the same advisories returned for three packages must be merged by GHSA id: %s", out.String())
	}
}

func TestFetchTraefikMergesRepoAndGlobal(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	var repoQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		if strings.HasPrefix(r.URL.Path, "/repos/") {
			repoQuery = r.URL.RawQuery
		}
		mu.Unlock()
		switch r.URL.Path {
		case "/repos/traefik/traefik/security-advisories":
			fmt.Fprint(w, `[{"ghsa_id":"GHSA-R1"},{"ghsa_id":"GHSA-BOTH","summary":"from repo"}]`)
		case "/advisories":
			fmt.Fprint(w, `[{"ghsa_id":"GHSA-BOTH","summary":"from global"},{"ghsa_id":"GHSA-G1"}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := &ghsaClient{base: srv.URL, client: srv.Client()}
	advs, err := c.fetchTraefik(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, a := range advs {
		ids = append(ids, a.GHSAID)
	}
	if strings.Join(ids, ",") != "GHSA-R1,GHSA-BOTH,GHSA-G1" {
		t.Fatalf("ids = %v", ids)
	}
	if advs[1].Summary != "from repo" {
		t.Fatalf("the repository copy must win over the global copy, got %q", advs[1].Summary)
	}
	if len(paths) != 4 {
		t.Fatalf("expected 1 repository request and 3 global requests, got %v", paths)
	}
	if !strings.Contains(repoQuery, "state=published") || !strings.Contains(repoQuery, "per_page=100") {
		t.Fatalf("repository query wrong: %q", repoQuery)
	}
}
