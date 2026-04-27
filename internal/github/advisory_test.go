package github

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFetchAdvisoryWithVulnerableFunctions(t *testing.T) {
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()

	mux.HandleFunc("/advisories/GHSA-72xf-g2v4-qvf3", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(readFixture(t, "advisory_GHSA_example.json"))
	})

	c := NewClient("tok", WithBaseURL(srv.URL))
	adv, err := FetchAdvisory(context.Background(), c, "GHSA-72xf-g2v4-qvf3", "tough-cookie", "npm")
	if err != nil {
		t.Fatalf("FetchAdvisory() error: %v", err)
	}

	if adv.GHSAID != "GHSA-72xf-g2v4-qvf3" {
		t.Errorf("GHSAID = %q, want GHSA-72xf-g2v4-qvf3", adv.GHSAID)
	}
	if adv.CVEID != "CVE-2023-26136" {
		t.Errorf("CVEID = %q, want CVE-2023-26136", adv.CVEID)
	}
	if adv.Package != "tough-cookie" {
		t.Errorf("Package = %q, want tough-cookie", adv.Package)
	}
	if adv.Ecosystem != "npm" {
		t.Errorf("Ecosystem = %q, want npm", adv.Ecosystem)
	}
	if adv.Severity != SeverityCritical {
		t.Errorf("Severity = %q, want critical", adv.Severity)
	}
	if adv.AdvisoryURL != "https://github.com/advisories/GHSA-72xf-g2v4-qvf3" {
		t.Errorf("AdvisoryURL = %q", adv.AdvisoryURL)
	}

	// Should have 2 vulnerable functions from the fixture
	if len(adv.VulnerableFunctions) != 2 {
		t.Fatalf("VulnerableFunctions count = %d, want 2", len(adv.VulnerableFunctions))
	}
	if adv.VulnerableFunctions[0] != "Cookie.parse" {
		t.Errorf("VulnerableFunctions[0] = %q, want Cookie.parse", adv.VulnerableFunctions[0])
	}
	if adv.VulnerableFunctions[1] != "CookieJar.setCookie" {
		t.Errorf("VulnerableFunctions[1] = %q, want CookieJar.setCookie", adv.VulnerableFunctions[1])
	}

	// Should have 2 references
	if len(adv.References) != 2 {
		t.Errorf("References count = %d, want 2", len(adv.References))
	}
}

func TestFetchAdvisoryWithoutVulnerableFunctions(t *testing.T) {
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()

	mux.HandleFunc("/advisories/GHSA-jf85-cpcp-j695", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(readFixture(t, "advisory_GHSA_no_funcs.json"))
	})

	c := NewClient("tok", WithBaseURL(srv.URL))
	adv, err := FetchAdvisory(context.Background(), c, "GHSA-jf85-cpcp-j695", "lodash", "npm")
	if err != nil {
		t.Fatalf("FetchAdvisory() error: %v", err)
	}

	if adv.GHSAID != "GHSA-jf85-cpcp-j695" {
		t.Errorf("GHSAID = %q", adv.GHSAID)
	}
	// Empty vulnerable_functions → empty slice (not nil necessarily, but length 0)
	if len(adv.VulnerableFunctions) != 0 {
		t.Errorf("VulnerableFunctions = %v, want empty", adv.VulnerableFunctions)
	}
	if adv.Package != "lodash" {
		t.Errorf("Package = %q, want lodash", adv.Package)
	}
}

func TestFetchAdvisoryMultipleVulnEntriesDedup(t *testing.T) {
	// Test that vulnerable_functions are deduplicated across multiple
	// vulnerability entries in a single advisory.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{
			"ghsa_id": "GHSA-test-dedup",
			"cve_id": "CVE-2024-99999",
			"summary": "Test dedup",
			"severity": "high",
			"description": "Test advisory with duplicate functions across vuln entries.",
			"vulnerabilities": [
				{
					"package": {"ecosystem": "npm", "name": "test-pkg"},
					"vulnerable_version_range": "< 2.0.0",
					"vulnerable_functions": ["foo", "bar"]
				},
				{
					"package": {"ecosystem": "npm", "name": "test-pkg"},
					"vulnerable_version_range": ">= 3.0.0 < 3.1.0",
					"vulnerable_functions": ["bar", "baz"]
				}
			],
			"references": [],
			"published_at": "2024-01-01T00:00:00Z",
			"html_url": "https://github.com/advisories/GHSA-test-dedup"
		}`))
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL))
	adv, err := FetchAdvisory(context.Background(), c, "GHSA-test-dedup", "test-pkg", "npm")
	if err != nil {
		t.Fatalf("FetchAdvisory() error: %v", err)
	}

	// "bar" appears in both entries but should be deduplicated → 3 unique functions
	if len(adv.VulnerableFunctions) != 3 {
		t.Errorf("VulnerableFunctions = %v, want [foo bar baz]", adv.VulnerableFunctions)
	}

	want := map[string]bool{"foo": true, "bar": true, "baz": true}
	for _, fn := range adv.VulnerableFunctions {
		if !want[fn] {
			t.Errorf("unexpected function %q", fn)
		}
	}
}

func TestFetchAdvisoryFiltersVulnerableFunctionsByPackage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{
			"ghsa_id": "GHSA-test-multi-pkg",
			"cve_id": "CVE-2024-99998",
			"summary": "Test multi package advisory",
			"severity": "high",
			"description": "Test advisory with different symbols per package.",
			"vulnerabilities": [
				{
					"package": {"ecosystem": "npm", "name": "pkg-a"},
					"vulnerable_version_range": "< 2.0.0",
					"vulnerable_functions": ["alpha"]
				},
				{
					"package": {"ecosystem": "npm", "name": "pkg-b"},
					"vulnerable_version_range": "< 3.0.0",
					"vulnerable_functions": ["beta"]
				}
			],
			"references": [],
			"published_at": "2024-01-01T00:00:00Z",
			"html_url": "https://github.com/advisories/GHSA-test-multi-pkg"
		}`))
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL))
	adv, err := FetchAdvisory(context.Background(), c, "GHSA-test-multi-pkg", "pkg-b", "npm")
	if err != nil {
		t.Fatalf("FetchAdvisory() error: %v", err)
	}

	if adv.Package != "pkg-b" {
		t.Errorf("Package = %q, want pkg-b", adv.Package)
	}
	if len(adv.VulnerableFunctions) != 1 || adv.VulnerableFunctions[0] != "beta" {
		t.Errorf("VulnerableFunctions = %v, want [beta]", adv.VulnerableFunctions)
	}
}

func TestFetchAdvisory404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"message":"Not Found"}`))
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL))
	_, err := FetchAdvisory(context.Background(), c, "GHSA-nonexistent", "pkg", "npm")
	if err == nil {
		t.Fatal("expected error on 404")
	}
}
