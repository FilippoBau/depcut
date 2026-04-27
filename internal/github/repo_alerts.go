package github

import (
	"context"
	"fmt"
	"log/slog"
)

// FetchRepoAlerts fetches all open depcut alerts for a single repository,
// deduplicates advisories by GHSA ID and package, and groups alerts by repository.
// Uses the same pagination and processing logic as FetchOrgAlerts.
func FetchRepoAlerts(ctx context.Context, c *Client, owner, repo string) (*IngestResult, error) {
	result := &IngestResult{
		Advisories:   make(map[AdvisoryKey]*Advisory),
		AlertsByRepo: make(map[string][]Alert),
	}

	fullName := owner + "/" + repo
	path := fmt.Sprintf("/repos/%s/dependabot/alerts?per_page=%d&state=open&sort=created&direction=asc",
		fullName, alertsPerPage)

	for {
		raw, nextPath, err := fetchAlertPage(ctx, c, path)
		if err != nil {
			return nil, fmt.Errorf("fetching repo alerts for %s: %w", fullName, err)
		}

		processAlertBatch(raw, result)
		slog.Info("ingested alert page",
			"repo", fullName, "page_size", len(raw), "total", result.TotalAlerts)

		if nextPath == "" {
			break
		}
		path = nextPath
	}

	// The repo-level alerts endpoint omits repository.full_name from the
	// response (unlike the org-level endpoint). Alerts end up keyed under ""
	// in AlertsByRepo. Move them to the correct key and patch each alert.
	if alerts, ok := result.AlertsByRepo[""]; ok && len(alerts) > 0 {
		for i := range alerts {
			alerts[i].Repository = fullName
		}
		result.AlertsByRepo[fullName] = alerts
		delete(result.AlertsByRepo, "")
	}

	slog.Info("repo alert ingestion complete",
		"repo", fullName,
		"total_alerts", result.TotalAlerts,
		"unique_advisories", len(result.Advisories))

	return result, nil
}
