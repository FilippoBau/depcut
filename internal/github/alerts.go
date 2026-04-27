package github

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

const alertsPerPage = 100

// rawAlert maps directly to the JSON shape returned by the GitHub REST API
// for org-wide depcut alerts. Only fields we consume are included.
type rawAlert struct {
	Number int        `json:"number"`
	State  AlertState `json:"state"`

	Dependency struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		ManifestPath string  `json:"manifest_path"`
		Scope        *string `json:"scope"` // nullable
	} `json:"dependency"`

	SecurityAdvisory struct {
		GHSAID      string   `json:"ghsa_id"`
		CVEID       string   `json:"cve_id"`
		Summary     string   `json:"summary"`
		Severity    Severity `json:"severity"`
		Description string   `json:"description"`
		References  []struct {
			URL string `json:"url"`
		} `json:"references"`
		PublishedAt time.Time `json:"published_at"`
	} `json:"security_advisory"`

	SecurityVulnerability struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		VulnerableVersionRange string `json:"vulnerable_version_range"`
	} `json:"security_vulnerability"`

	HTMLURL    string `json:"html_url"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
	CreatedAt time.Time `json:"created_at"`
}

// FetchOrgAlerts fetches all open depcut alerts for an org, deduplicates
// advisories by GHSA ID and package, and groups alerts by repository.
func FetchOrgAlerts(ctx context.Context, c *Client, org string) (*IngestResult, error) {
	result := &IngestResult{
		Advisories:   make(map[AdvisoryKey]*Advisory),
		AlertsByRepo: make(map[string][]Alert),
	}

	path := fmt.Sprintf("/orgs/%s/dependabot/alerts?per_page=%d&state=open&sort=created&direction=asc",
		org, alertsPerPage)

	for {
		raw, nextPath, err := fetchAlertPage(ctx, c, path)
		if err != nil {
			return nil, err
		}

		processAlertBatch(raw, result)
		slog.Info("ingested alert page",
			"org", org, "page_size", len(raw), "total", result.TotalAlerts)

		if nextPath == "" {
			break
		}
		path = nextPath
	}

	slog.Info("alert ingestion complete",
		"org", org,
		"total_alerts", result.TotalAlerts,
		"unique_advisories", len(result.Advisories),
		"repos", len(result.AlertsByRepo))

	return result, nil
}

// fetchAlertPage fetches a single page of alerts and returns the parsed alerts
// plus the next page path (empty string if no more pages).
func fetchAlertPage(ctx context.Context, c *Client, path string) ([]rawAlert, string, error) {
	resp, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, "", fmt.Errorf("fetching alerts page: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, "", fmt.Errorf("GET %s: status %d: %s", path, resp.StatusCode, body)
	}

	var raw []rawAlert
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, "", fmt.Errorf("decoding alerts page: %w", err)
	}

	nextURL, hasMore := parseLinkHeader(resp.Header.Get("Link"))
	if !hasMore {
		return raw, "", nil
	}

	// The Link header contains a full URL; extract just the path+query
	// by stripping the base URL prefix if present.
	nextPath := extractPath(nextURL, c.baseURL)
	return raw, nextPath, nil
}

// processAlertBatch converts raw JSON alerts into typed Alert structs,
// populates the per-repo map, and deduplicates advisories by GHSA ID/package.
const supportedEcosystem = "npm"

func processAlertBatch(raw []rawAlert, result *IngestResult) {
	for i := range raw {
		r := &raw[i]

		if r.Dependency.Package.Ecosystem != supportedEcosystem {
			slog.Debug("skipping non-npm alert",
				"ecosystem", r.Dependency.Package.Ecosystem,
				"package", r.Dependency.Package.Name)
			result.SkippedAlerts++
			continue
		}

		alert := convertRawAlert(r)

		repo := r.Repository.FullName
		result.AlertsByRepo[repo] = append(result.AlertsByRepo[repo], alert)
		result.TotalAlerts++

		deduplicateAdvisory(r, result.Advisories)
	}
}

// convertRawAlert maps a raw JSON alert to the typed Alert struct.
func convertRawAlert(r *rawAlert) Alert {
	var scope DependencyScope
	if r.Dependency.Scope != nil {
		scope = DependencyScope(*r.Dependency.Scope)
	}

	return Alert{
		Number:                 r.Number,
		State:                  r.State,
		Repository:             r.Repository.FullName,
		GHSAID:                 r.SecurityAdvisory.GHSAID,
		CVEID:                  r.SecurityAdvisory.CVEID,
		Package:                r.Dependency.Package.Name,
		Ecosystem:              r.Dependency.Package.Ecosystem,
		VulnerableVersionRange: r.SecurityVulnerability.VulnerableVersionRange,
		Severity:               r.SecurityAdvisory.Severity,
		ManifestPath:           r.Dependency.ManifestPath,
		Scope:                  scope,
		CreatedAt:              r.CreatedAt,
		HTMLURL:                r.HTMLURL,
	}
}

// deduplicateAdvisory ensures each GHSA/package pair appears once in the map,
// incrementing AlertCount for duplicates.
func deduplicateAdvisory(r *rawAlert, advisories map[AdvisoryKey]*Advisory) {
	ghsaID := r.SecurityAdvisory.GHSAID
	pkg := r.Dependency.Package.Name
	key := NewAdvisoryKey(ghsaID, pkg)
	if adv, ok := advisories[key]; ok {
		adv.AlertCount++
		return
	}

	refs := make([]string, 0, len(r.SecurityAdvisory.References))
	for _, ref := range r.SecurityAdvisory.References {
		refs = append(refs, ref.URL)
	}

	advisories[key] = &Advisory{
		GHSAID:                 ghsaID,
		CVEID:                  r.SecurityAdvisory.CVEID,
		Package:                pkg,
		Ecosystem:              r.Dependency.Package.Ecosystem,
		VulnerableVersionRange: r.SecurityVulnerability.VulnerableVersionRange,
		Severity:               r.SecurityAdvisory.Severity,
		Summary:                r.SecurityAdvisory.Summary,
		Description:            r.SecurityAdvisory.Description,
		References:             refs,
		PublishedAt:            r.SecurityAdvisory.PublishedAt,
		AlertCount:             1,
	}
}

// parseLinkHeader extracts the "next" URL from an RFC 8288 Link header.
// Returns the URL and whether a next page exists.
func parseLinkHeader(header string) (string, bool) {
	if header == "" {
		return "", false
	}

	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if !strings.Contains(part, `rel="next"`) {
			continue
		}
		start := strings.Index(part, "<")
		end := strings.Index(part, ">")
		if start >= 0 && end > start {
			return part[start+1 : end], true
		}
	}
	return "", false
}

// extractPath strips a base URL prefix from a full URL, returning the path+query.
// If the URL doesn't start with the base, it's returned as-is.
func extractPath(fullURL, baseURL string) string {
	if strings.HasPrefix(fullURL, baseURL) {
		return fullURL[len(baseURL):]
	}
	return fullURL
}
