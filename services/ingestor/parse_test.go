package main

import (
	"strings"
	"testing"
	"unicode/utf8"
)

const trivyObj = `{
  "SchemaVersion": 2,
  "ArtifactName": "example:1.0",
  "Results": [
    {"Target": "example:1.0 (alpine 3.20.3)", "Class": "os-pkgs", "Type": "alpine",
     "Vulnerabilities": [
       {"VulnerabilityID": "CVE-2024-0001", "PkgName": "libfoo", "InstalledVersion": "1.0", "Severity": "HIGH",
        "Title": "libfoo: overflow", "Description": "A heap overflow in libfoo allows code execution.",
        "CweIDs": ["CWE-122", "cwe-122", "not-a-cwe"],
        "CVSS": {"redhat": {"V3Vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L", "V3Score": 5.5},
                 "nvd": {"V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "V3Score": 9.8}}},
       {"VulnerabilityID": "CVE-2024-0001", "PkgName": "libfoo-dev", "InstalledVersion": "1.0", "Severity": "HIGH",
        "Description": "A heap overflow in libfoo allows code execution."},
       {"VulnerabilityID": "CVE-2024-0002", "PkgName": "libbar", "InstalledVersion": "2.0", "Severity": "LOW",
        "Title": "libbar: minor leak"},
       {"VulnerabilityID": "GHSA-xxxx-yyyy-zzzz", "PkgName": "pkg", "InstalledVersion": "3", "Severity": "MEDIUM", "Title": "t"},
       {"VulnerabilityID": "CVE-2024-0003", "PkgName": "nodesc", "InstalledVersion": "1", "Severity": "LOW"}
     ]},
    {"Target": "package-lock.json", "Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": null}
  ]
}`

func TestParseTrivyObject(t *testing.T) {
	fs, st, err := parseTrivy(strings.NewReader(trivyObj))
	if err != nil {
		t.Fatal(err)
	}
	want := ParseStats{Seen: 5, Kept: 2, Duplicates: 1, SkippedNoCVE: 1, SkippedNoText: 1}
	if st != want {
		t.Fatalf("stats = %+v, want %+v", st, want)
	}
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2", len(fs))
	}
	f := fs[0]
	if f.CVE != "CVE-2024-0001" || f.Source != "trivy" || f.Target != "example:1.0 (alpine 3.20.3)" {
		t.Fatalf("unexpected first finding: %+v", f)
	}
	if f.CVSSVector == nil || !strings.Contains(*f.CVSSVector, "AV:N") || f.CVSSScore == nil || *f.CVSSScore != 9.8 {
		t.Fatalf("expected the nvd vector to win over redhat, got %v %v", f.CVSSVector, f.CVSSScore)
	}
	if len(f.CWEs) != 1 || f.CWEs[0] != "CWE-122" {
		t.Fatalf("CWEs not cleaned: %v", f.CWEs)
	}
	if fs[1].Description != "libbar: minor leak" || fs[1].CVSSVector != nil {
		t.Fatalf("title fallback or missing cvss wrong: %+v", fs[1])
	}
}

func TestParseTrivyOldArrayFormat(t *testing.T) {
	in := `[{"Target":"t","Vulnerabilities":[{"VulnerabilityID":"CVE-2018-0001","PkgName":"p","InstalledVersion":"1","Title":"p: bug","Severity":"HIGH"}]},{"Target":"x","Vulnerabilities":null}]`
	fs, st, err := parseTrivy(strings.NewReader(in))
	if err != nil || len(fs) != 1 || st.Kept != 1 {
		t.Fatalf("got %v %+v err %v", fs, st, err)
	}
}

func TestParseTrivyDuplicateMergesMissingCVSS(t *testing.T) {
	in := `{"SchemaVersion":2,"Results":[{"Target":"t","Vulnerabilities":[
	  {"VulnerabilityID":"CVE-2024-0009","Description":"d"},
	  {"VulnerabilityID":"CVE-2024-0009","Description":"d","CVSS":{"nvd":{"V3Vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","V3Score":9.8}}}]}]}`
	fs, st, err := parseTrivy(strings.NewReader(in))
	if err != nil || len(fs) != 1 || st.Duplicates != 1 || fs[0].CVSSVector == nil {
		t.Fatalf("got %+v %+v err %v", fs, st, err)
	}
}

func TestParseTrivyErrors(t *testing.T) {
	tests := []struct{ name, in string }{
		{"empty", "  "},
		{"invalid json", `{"SchemaVersion": 2,`},
		{"not a trivy report", `{"foo": 1}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, _, err := parseTrivy(strings.NewReader(tt.in)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestParseTrivyLimits(t *testing.T) {
	long := strings.Repeat("é", 25000) // 2 bytes per character
	in := `{"SchemaVersion":2,"Results":[{"Target":"` + strings.Repeat("t", 900) +
		`","Vulnerabilities":[{"VulnerabilityID":"cve-2024-0001","Description":"` + long + `"}]}]}`
	fs, _, err := parseTrivy(strings.NewReader(in))
	if err != nil || len(fs) != 1 {
		t.Fatalf("err %v, findings %d", err, len(fs))
	}
	if len(fs[0].Description) > maxDescription || !utf8.ValidString(fs[0].Description) {
		t.Fatalf("description not truncated safely: %d bytes, valid=%v", len(fs[0].Description), utf8.ValidString(fs[0].Description))
	}
	if len(fs[0].Target) > maxTarget || fs[0].CVE != "CVE-2024-0001" {
		t.Fatalf("target or cve not normalized: %q %q", fs[0].CVE, fs[0].Target[:10])
	}
}

const osvArr = `[
 {"id":"GHSA-aaaa-bbbb-cccc","aliases":["CVE-2024-1111"],"summary":"Short summary","details":"Longer details.",
  "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
  "database_specific":{"cwe_ids":["CWE-79"]}},
 {"id":"CVE-2024-2222","summary":"Only a summary"},
 {"id":"GHSA-dddd-eeee-ffff","aliases":["PYSEC-2024-1"],"summary":"no cve"},
 {"id":"CVE-2024-3333","withdrawn":"2024-02-01T00:00:00Z","summary":"withdrawn"}
]`

func TestParseOSVArray(t *testing.T) {
	fs, st, err := parseOSV(strings.NewReader(osvArr), "my-project")
	if err != nil {
		t.Fatal(err)
	}
	want := ParseStats{Seen: 4, Kept: 2, SkippedNoCVE: 1, SkippedWithdrawn: 1}
	if st != want {
		t.Fatalf("stats = %+v, want %+v", st, want)
	}
	f := fs[0]
	if f.CVE != "CVE-2024-1111" || f.Source != "osv" || f.Target != "my-project" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if f.Description != "Short summary\n\nLonger details." || f.CVSSVector == nil || f.CVSSScore != nil {
		t.Fatalf("description or cvss wrong: %q %v %v", f.Description, f.CVSSVector, f.CVSSScore)
	}
	if len(f.CWEs) != 1 || f.CWEs[0] != "CWE-79" {
		t.Fatalf("CWEs: %v", f.CWEs)
	}
	if fs[1].CVE != "CVE-2024-2222" || fs[1].CVSSVector != nil || fs[1].Description != "Only a summary" {
		t.Fatalf("second finding wrong: %+v", fs[1])
	}
}

func TestParseOSVShapes(t *testing.T) {
	one := `{"id":"CVE-2024-4444","details":"d"}`
	wrapped := `{"vulns":[{"id":"CVE-2024-5555","summary":"s"},{"id":"CVE-2024-6666","summary":"s"}]}`
	for _, tt := range []struct {
		name, in string
		want     int
	}{{"single record", one, 1}, {"api response", wrapped, 2}} {
		t.Run(tt.name, func(t *testing.T) {
			fs, _, err := parseOSV(strings.NewReader(tt.in), "x")
			if err != nil || len(fs) != tt.want {
				t.Fatalf("got %d findings, err %v", len(fs), err)
			}
		})
	}
	if _, _, err := parseOSV(strings.NewReader(`{"foo":1}`), "x"); err == nil {
		t.Fatal("a non-OSV object must be an error")
	}
	if _, _, err := parseOSV(strings.NewReader(one), "  "); err == nil {
		t.Fatal("a blank target must be an error")
	}
}
