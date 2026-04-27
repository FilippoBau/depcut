package github

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
)

// FetchCommitDiff fetches a commit's diff in unified diff format from the
// GitHub API. This is used by the patch diff extraction layer (Layer 3) to
// identify modified function signatures in fix commits.
func FetchCommitDiff(ctx context.Context, c *Client, owner, repo, sha string) (string, error) {
	path := fmt.Sprintf("/repos/%s/%s/commits/%s", owner, repo, sha)

	resp, err := c.doWithAccept(ctx, http.MethodGet, path, "application/vnd.github.diff")
	if err != nil {
		return "", fmt.Errorf("fetching diff for %s/%s@%s: %w", owner, repo, sha, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("GET %s: status %d: %s", path, resp.StatusCode, body)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("reading diff body for %s/%s@%s: %w", owner, repo, sha, err)
	}

	slog.Debug("fetched commit diff", "owner", owner, "repo", repo, "sha", sha, "bytes", len(data))
	return string(data), nil
}

// doWithAccept is like do but overrides the Accept header. Used for endpoints
// that support content negotiation (e.g., commit diffs returned as text/plain).
func (c *Client) doWithAccept(ctx context.Context, method, path, accept string) (*http.Response, error) {
	url := c.baseURL + path

	for attempt := range maxRetries {
		if err := c.waitForRateLimit(ctx); err != nil {
			return nil, fmt.Errorf("waiting for rate limit: %w", err)
		}

		req, err := http.NewRequestWithContext(ctx, method, url, nil)
		if err != nil {
			return nil, fmt.Errorf("creating request: %w", err)
		}

		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Accept", accept)
		req.Header.Set("X-GitHub-Api-Version", apiVersion)
		req.Header.Set("User-Agent", defaultUserAgent)

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("executing request: %w", err)
		}

		c.updateRateLimit(resp)

		if !shouldRetry(resp.StatusCode) {
			return resp, nil
		}

		resp.Body.Close()
		wait := c.backoffFn(attempt)
		slog.Warn("retrying GitHub API request",
			"path", path, "status", resp.StatusCode,
			"attempt", attempt+1, "backoff", wait)

		if err := waitForBackoff(ctx, wait); err != nil {
			return nil, fmt.Errorf("backoff interrupted: %w", err)
		}
	}

	return nil, fmt.Errorf("GitHub API %s %s: exhausted %d retries", method, path, maxRetries)
}
