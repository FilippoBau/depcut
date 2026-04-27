package github

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// testdataDir returns the absolute path to the testdata/http directory.
func testdataDir() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "testdata", "http")
}

// readFixture reads a JSON fixture file from testdata/http/.
func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(testdataDir(), name))
	if err != nil {
		t.Fatalf("reading fixture %s: %v", name, err)
	}
	return data
}

func TestFetchOrgAlertsTwoPages(t *testing.T) {
	page1Query := "per_page=100&state=open&sort=created&direction=asc"
	page2Query := "per_page=100&state=open&sort=created&direction=asc&page=2"

	// Use a raw handler because http.ServeMux doesn't dispatch on query strings.
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.RawQuery {
		case page1Query:
			page2Full := srvURL + "/orgs/acme/dependabot/alerts?" + page2Query
			w.Header().Set("Link", `<`+page2Full+`>; rel="next"`)
			w.Write(readFixture(t, "org_alerts_page1.json"))
		case page2Query:
			w.Write(readFixture(t, "org_alerts_page2.json"))
		default:
			t.Errorf("unexpected query: %s", r.URL.RawQuery)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	c := NewClient("tok", WithBaseURL(srv.URL))
	result, err := FetchOrgAlerts(context.Background(), c, "acme")
	if err != nil {
		t.Fatalf("FetchOrgAlerts() error: %v", err)
	}

	// 3 alerts on page 1 + 2 on page 2 = 5 total
	if result.TotalAlerts != 5 {
		t.Errorf("TotalAlerts = %d, want 5", result.TotalAlerts)
	}

	// Three repos: acme/frontend (2 alerts), acme/backend (1), acme/api-server (2)
	if len(result.AlertsByRepo) != 3 {
		t.Errorf("repos = %d, want 3", len(result.AlertsByRepo))
	}
	if got := len(result.AlertsByRepo["acme/frontend"]); got != 2 {
		t.Errorf("acme/frontend alerts = %d, want 2", got)
	}
	if got := len(result.AlertsByRepo["acme/api-server"]); got != 2 {
		t.Errorf("acme/api-server alerts = %d, want 2", got)
	}
	if got := len(result.AlertsByRepo["acme/backend"]); got != 1 {
		t.Errorf("acme/backend alerts = %d, want 1", got)
	}

	// Deduplication: 3 unique GHSA IDs across 5 alerts
	if len(result.Advisories) != 3 {
		t.Errorf("unique advisories = %d, want 3", len(result.Advisories))
	}

	tc := result.Advisories[NewAdvisoryKey("GHSA-72xf-g2v4-qvf3", "tough-cookie")]
	if tc == nil {
		t.Fatal("missing advisory GHSA-72xf-g2v4-qvf3")
	}
	if tc.AlertCount != 2 {
		t.Errorf("tough-cookie AlertCount = %d, want 2", tc.AlertCount)
	}
	if tc.Severity != SeverityCritical {
		t.Errorf("tough-cookie Severity = %q, want critical", tc.Severity)
	}
	if tc.Package != "tough-cookie" {
		t.Errorf("tough-cookie Package = %q, want tough-cookie", tc.Package)
	}

	lodash := result.Advisories[NewAdvisoryKey("GHSA-jf85-cpcp-j695", "lodash")]
	if lodash == nil {
		t.Fatal("missing advisory GHSA-jf85-cpcp-j695")
	}
	if lodash.AlertCount != 2 {
		t.Errorf("lodash AlertCount = %d, want 2", lodash.AlertCount)
	}

	express := result.Advisories[NewAdvisoryKey("GHSA-rv95-896h-c2yt", "express")]
	if express == nil {
		t.Fatal("missing advisory GHSA-rv95-896h-c2yt")
	}
	if express.AlertCount != 1 {
		t.Errorf("express AlertCount = %d, want 1", express.AlertCount)
	}
}

func TestFetchOrgAlertsFieldMapping(t *testing.T) {
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()

	mux.HandleFunc("/orgs/acme/dependabot/alerts", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(readFixture(t, "org_alerts_page1.json"))
	})

	c := NewClient("tok", WithBaseURL(srv.URL))
	result, err := FetchOrgAlerts(context.Background(), c, "acme")
	if err != nil {
		t.Fatalf("FetchOrgAlerts() error: %v", err)
	}

	alerts := result.AlertsByRepo["acme/frontend"]
	if len(alerts) == 0 {
		t.Fatal("no alerts for acme/frontend")
	}

	a := alerts[0]
	if a.Number != 1 {
		t.Errorf("Number = %d, want 1", a.Number)
	}
	if a.State != AlertStateOpen {
		t.Errorf("State = %q, want open", a.State)
	}
	if a.Repository != "acme/frontend" {
		t.Errorf("Repository = %q, want acme/frontend", a.Repository)
	}
	if a.GHSAID != "GHSA-72xf-g2v4-qvf3" {
		t.Errorf("GHSAID = %q, want GHSA-72xf-g2v4-qvf3", a.GHSAID)
	}
	if a.Package != "tough-cookie" {
		t.Errorf("Package = %q, want tough-cookie", a.Package)
	}
	if a.Ecosystem != "npm" {
		t.Errorf("Ecosystem = %q, want npm", a.Ecosystem)
	}
	if a.Severity != SeverityCritical {
		t.Errorf("Severity = %q, want critical", a.Severity)
	}
	if a.ManifestPath != "package-lock.json" {
		t.Errorf("ManifestPath = %q, want package-lock.json", a.ManifestPath)
	}
	if a.Scope != DependencyScopeRuntime {
		t.Errorf("Scope = %q, want runtime", a.Scope)
	}
	if a.HTMLURL != "https://github.com/acme/frontend/security/depcut/1" {
		t.Errorf("HTMLURL = %q", a.HTMLURL)
	}
	if a.VulnerableVersionRange != "< 4.1.3" {
		t.Errorf("VulnerableVersionRange = %q, want '< 4.1.3'", a.VulnerableVersionRange)
	}
}

func TestFetchOrgAlertsNullScope(t *testing.T) {
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()

	mux.HandleFunc("/orgs/acme/dependabot/alerts", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(readFixture(t, "org_alerts_page2.json"))
	})

	c := NewClient("tok", WithBaseURL(srv.URL))
	result, err := FetchOrgAlerts(context.Background(), c, "acme")
	if err != nil {
		t.Fatalf("FetchOrgAlerts() error: %v", err)
	}

	alerts := result.AlertsByRepo["acme/api-server"]
	var expressAlert *Alert
	for i := range alerts {
		if alerts[i].Package == "express" {
			expressAlert = &alerts[i]
			break
		}
	}
	if expressAlert == nil {
		t.Fatal("express alert not found")
	}
	// null scope should map to empty DependencyScope
	if expressAlert.Scope != "" {
		t.Errorf("Scope = %q, want empty string for null scope", expressAlert.Scope)
	}
}

func TestFetchOrgAlertsEmpty(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL))
	result, err := FetchOrgAlerts(context.Background(), c, "empty-org")
	if err != nil {
		t.Fatalf("FetchOrgAlerts() error: %v", err)
	}
	if result.TotalAlerts != 0 {
		t.Errorf("TotalAlerts = %d, want 0", result.TotalAlerts)
	}
	if len(result.Advisories) != 0 {
		t.Errorf("Advisories = %d, want 0", len(result.Advisories))
	}
	if len(result.AlertsByRepo) != 0 {
		t.Errorf("AlertsByRepo = %d, want 0", len(result.AlertsByRepo))
	}
}

func TestFetchOrgAlertsAdvisoryReferences(t *testing.T) {
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()

	mux.HandleFunc("/orgs/acme/dependabot/alerts", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(readFixture(t, "org_alerts_page1.json"))
	})

	c := NewClient("tok", WithBaseURL(srv.URL))
	result, err := FetchOrgAlerts(context.Background(), c, "acme")
	if err != nil {
		t.Fatalf("FetchOrgAlerts() error: %v", err)
	}

	// Lodash advisory has 2 references
	lodash := result.Advisories[NewAdvisoryKey("GHSA-jf85-cpcp-j695", "lodash")]
	if lodash == nil {
		t.Fatal("missing lodash advisory")
	}
	if len(lodash.References) != 2 {
		t.Errorf("lodash references = %d, want 2", len(lodash.References))
	}
}

func TestProcessAlertBatch_SkipsNonNpm(t *testing.T) {
	raw := []rawAlert{
		{
			Number: 1,
			State:  AlertStateOpen,
		},
		{
			Number: 2,
			State:  AlertStateOpen,
		},
	}
	// npm alert
	raw[0].Dependency.Package.Ecosystem = "npm"
	raw[0].Dependency.Package.Name = "lodash"
	raw[0].SecurityAdvisory.GHSAID = "GHSA-aaaa-bbbb-cccc"
	raw[0].SecurityAdvisory.Severity = SeverityHigh
	raw[0].Repository.FullName = "org/repo"
	// pip alert
	raw[1].Dependency.Package.Ecosystem = "pip"
	raw[1].Dependency.Package.Name = "django"
	raw[1].SecurityAdvisory.GHSAID = "GHSA-dddd-eeee-ffff"
	raw[1].SecurityAdvisory.Severity = SeverityCritical
	raw[1].Repository.FullName = "org/repo"

	result := &IngestResult{
		Advisories:   make(map[AdvisoryKey]*Advisory),
		AlertsByRepo: make(map[string][]Alert),
	}
	processAlertBatch(raw, result)

	if result.TotalAlerts != 1 {
		t.Errorf("TotalAlerts = %d, want 1 (only npm)", result.TotalAlerts)
	}
	if result.SkippedAlerts != 1 {
		t.Errorf("SkippedAlerts = %d, want 1", result.SkippedAlerts)
	}
	if len(result.Advisories) != 1 {
		t.Errorf("Advisories = %d, want 1 (only npm)", len(result.Advisories))
	}
	if _, ok := result.Advisories[NewAdvisoryKey("GHSA-dddd-eeee-ffff", "django")]; ok {
		t.Error("pip advisory should not be in Advisories map")
	}

	alerts := result.AlertsByRepo["org/repo"]
	if len(alerts) != 1 {
		t.Fatalf("alerts = %d, want 1", len(alerts))
	}
	if alerts[0].Package != "lodash" {
		t.Errorf("expected lodash alert, got %s", alerts[0].Package)
	}
}

func TestProcessAlertBatch_DeduplicatesByGHSAAndPackage(t *testing.T) {
	raw := []rawAlert{
		{Number: 1, State: AlertStateOpen},
		{Number: 2, State: AlertStateOpen},
		{Number: 3, State: AlertStateOpen},
	}
	for i := range raw {
		raw[i].Dependency.Package.Ecosystem = "npm"
		raw[i].SecurityAdvisory.GHSAID = "GHSA-same-advisory"
		raw[i].SecurityAdvisory.Severity = SeverityHigh
		raw[i].Repository.FullName = "org/repo"
	}
	raw[0].Dependency.Package.Name = "pkg-a"
	raw[1].Dependency.Package.Name = "pkg-b"
	raw[2].Dependency.Package.Name = "pkg-a"

	result := &IngestResult{
		Advisories:   make(map[AdvisoryKey]*Advisory),
		AlertsByRepo: make(map[string][]Alert),
	}
	processAlertBatch(raw, result)

	if len(result.Advisories) != 2 {
		t.Fatalf("Advisories = %d, want 2 package-scoped entries", len(result.Advisories))
	}
	pkgA := result.Advisories[NewAdvisoryKey("GHSA-same-advisory", "pkg-a")]
	if pkgA == nil {
		t.Fatal("missing pkg-a advisory")
	}
	if pkgA.AlertCount != 2 {
		t.Errorf("pkg-a AlertCount = %d, want 2", pkgA.AlertCount)
	}
	pkgB := result.Advisories[NewAdvisoryKey("GHSA-same-advisory", "pkg-b")]
	if pkgB == nil {
		t.Fatal("missing pkg-b advisory")
	}
	if pkgB.AlertCount != 1 {
		t.Errorf("pkg-b AlertCount = %d, want 1", pkgB.AlertCount)
	}
}

func TestFetchRepoAlerts_SkipsNonNpmEcosystem(t *testing.T) {
	// Build a fixture with mixed ecosystems inline.
	mixed := []rawAlert{
		{Number: 1, State: AlertStateOpen},
		{Number: 2, State: AlertStateOpen},
	}
	mixed[0].Dependency.Package.Ecosystem = "npm"
	mixed[0].Dependency.Package.Name = "express"
	mixed[0].Dependency.ManifestPath = "package-lock.json"
	mixed[0].SecurityAdvisory.GHSAID = "GHSA-1111-2222-3333"
	mixed[0].SecurityAdvisory.Severity = SeverityHigh
	mixed[0].SecurityVulnerability.VulnerableVersionRange = "< 5.0.0"
	mixed[1].Dependency.Package.Ecosystem = "maven"
	mixed[1].Dependency.Package.Name = "org.apache.logging.log4j:log4j-core"
	mixed[1].Dependency.ManifestPath = "pom.xml"
	mixed[1].SecurityAdvisory.GHSAID = "GHSA-4444-5555-6666"
	mixed[1].SecurityAdvisory.Severity = SeverityCritical
	mixed[1].SecurityVulnerability.VulnerableVersionRange = "< 2.17.0"

	fixture, _ := json.Marshal(mixed)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(fixture)
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL))
	result, err := FetchRepoAlerts(context.Background(), c, "org", "repo")
	if err != nil {
		t.Fatalf("FetchRepoAlerts() error: %v", err)
	}

	if result.TotalAlerts != 1 {
		t.Errorf("TotalAlerts = %d, want 1", result.TotalAlerts)
	}
	if result.SkippedAlerts != 1 {
		t.Errorf("SkippedAlerts = %d, want 1", result.SkippedAlerts)
	}
	if len(result.Advisories) != 1 {
		t.Errorf("Advisories = %d, want 1", len(result.Advisories))
	}
}
