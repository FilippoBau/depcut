package github

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFetchRepoAlerts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/acme/web-app/dependabot/alerts" {
			t.Errorf("unexpected path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(readFixture(t, "repo_alerts_page1.json"))
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL))
	result, err := FetchRepoAlerts(context.Background(), c, "acme", "web-app")
	if err != nil {
		t.Fatalf("FetchRepoAlerts() error: %v", err)
	}

	if result.TotalAlerts != 2 {
		t.Errorf("TotalAlerts = %d, want 2", result.TotalAlerts)
	}

	// All alerts belong to acme/web-app.
	if len(result.AlertsByRepo) != 1 {
		t.Errorf("repos = %d, want 1", len(result.AlertsByRepo))
	}
	if got := len(result.AlertsByRepo["acme/web-app"]); got != 2 {
		t.Errorf("acme/web-app alerts = %d, want 2", got)
	}

	// Two unique advisories.
	if len(result.Advisories) != 2 {
		t.Errorf("unique advisories = %d, want 2", len(result.Advisories))
	}

	tc := result.Advisories[NewAdvisoryKey("GHSA-72xf-g2v4-qvf3", "tough-cookie")]
	if tc == nil {
		t.Fatal("missing advisory GHSA-72xf-g2v4-qvf3")
	}
	if tc.Package != "tough-cookie" {
		t.Errorf("tough-cookie Package = %q, want tough-cookie", tc.Package)
	}
	if tc.Severity != SeverityCritical {
		t.Errorf("tough-cookie Severity = %q, want critical", tc.Severity)
	}

	express := result.Advisories[NewAdvisoryKey("GHSA-rv95-896h-c2yt", "express")]
	if express == nil {
		t.Fatal("missing advisory GHSA-rv95-896h-c2yt")
	}
	if express.Package != "express" {
		t.Errorf("express Package = %q, want express", express.Package)
	}
}

func TestFetchRepoAlertsEmpty(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL))
	result, err := FetchRepoAlerts(context.Background(), c, "acme", "empty-repo")
	if err != nil {
		t.Fatalf("FetchRepoAlerts() error: %v", err)
	}
	if result.TotalAlerts != 0 {
		t.Errorf("TotalAlerts = %d, want 0", result.TotalAlerts)
	}
	if len(result.Advisories) != 0 {
		t.Errorf("Advisories = %d, want 0", len(result.Advisories))
	}
}

func TestFetchRepoAlertsNullScope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(readFixture(t, "repo_alerts_page1.json"))
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL))
	result, err := FetchRepoAlerts(context.Background(), c, "acme", "web-app")
	if err != nil {
		t.Fatalf("FetchRepoAlerts() error: %v", err)
	}

	alerts := result.AlertsByRepo["acme/web-app"]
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
	// null scope should map to empty DependencyScope.
	if expressAlert.Scope != "" {
		t.Errorf("Scope = %q, want empty string for null scope", expressAlert.Scope)
	}
}
