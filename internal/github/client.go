package github

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	defaultBaseURL     = "https://api.github.com"
	defaultUserAgent   = "depcut/0.1"
	maxRetries         = 5
	baseBackoff        = 1 * time.Second
	maxBackoff         = 2 * time.Minute
	defaultHTTPTimeout = 30 * time.Second
	apiVersion         = "2022-11-28"
)

// Client is a GitHub REST API client with automatic rate limit handling
// and retry logic. It is safe for concurrent use by multiple goroutines.
type Client struct {
	token      string
	baseURL    string
	httpClient *http.Client
	backoffFn  func(attempt int) time.Duration // overridable for tests

	mu             sync.Mutex
	rateLimitRem   int
	rateLimitReset time.Time
}

// ClientOption configures a Client.
type ClientOption func(*Client)

// WithBaseURL overrides the GitHub API base URL (useful for testing).
func WithBaseURL(url string) ClientOption {
	return func(c *Client) { c.baseURL = url }
}

// WithHTTPClient overrides the default HTTP client.
func WithHTTPClient(hc *http.Client) ClientOption {
	return func(c *Client) { c.httpClient = hc }
}

// withBackoff overrides the backoff function (used in tests to avoid real delays).
func withBackoff(fn func(int) time.Duration) ClientOption {
	return func(c *Client) { c.backoffFn = fn }
}

// NewClient creates a GitHub API client authenticated with the given PAT.
func NewClient(token string, opts ...ClientOption) *Client {
	c := &Client{
		token:        token,
		baseURL:      defaultBaseURL,
		httpClient:   &http.Client{Timeout: defaultHTTPTimeout},
		backoffFn:    backoffDuration,
		rateLimitRem: -1, // unknown until first response
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// do executes an HTTP request against the GitHub API, handling auth headers,
// rate limit pre-checks, and retries with exponential backoff.
func (c *Client) do(ctx context.Context, method, path string, body io.Reader) (*http.Response, error) {
	url := c.baseURL + path

	for attempt := range maxRetries {
		if err := c.waitForRateLimit(ctx); err != nil {
			return nil, fmt.Errorf("waiting for rate limit: %w", err)
		}

		resp, err := c.executeRequest(ctx, method, url, body)
		if err != nil {
			return nil, err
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

// executeRequest builds and sends a single HTTP request with GitHub headers.
func (c *Client) executeRequest(ctx context.Context, method, url string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	req.Header.Set("User-Agent", defaultUserAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("executing request: %w", err)
	}
	return resp, nil
}

// doJSON executes a GET request and unmarshals the JSON response into target.
func (c *Client) doJSON(ctx context.Context, path string, target any) error {
	resp, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("GET %s: status %d: %s", path, resp.StatusCode, body)
	}

	if err := json.NewDecoder(resp.Body).Decode(target); err != nil {
		return fmt.Errorf("decoding response for %s: %w", path, err)
	}
	return nil
}

// waitForRateLimit blocks until the rate limit resets if we know it's exhausted.
func (c *Client) waitForRateLimit(ctx context.Context) error {
	c.mu.Lock()
	rem := c.rateLimitRem
	reset := c.rateLimitReset
	c.mu.Unlock()

	if rem != 0 {
		return nil
	}

	wait := time.Until(reset)
	if wait <= 0 {
		return nil
	}

	slog.Info("rate limit exhausted, waiting for reset", "wait", wait)
	return waitForBackoff(ctx, wait)
}

// updateRateLimit extracts rate limit state from response headers.
func (c *Client) updateRateLimit(resp *http.Response) {
	remStr := resp.Header.Get("X-RateLimit-Remaining")
	resetStr := resp.Header.Get("X-RateLimit-Reset")
	if remStr == "" || resetStr == "" {
		return
	}

	rem, err := strconv.Atoi(remStr)
	if err != nil {
		return
	}

	resetUnix, err := strconv.ParseInt(resetStr, 10, 64)
	if err != nil {
		return
	}

	c.mu.Lock()
	c.rateLimitRem = rem
	c.rateLimitReset = time.Unix(resetUnix, 0)
	c.mu.Unlock()
}

// shouldRetry returns true for status codes that warrant a retry.
func shouldRetry(statusCode int) bool {
	if statusCode == http.StatusTooManyRequests {
		return true
	}
	if statusCode == http.StatusForbidden {
		// GitHub returns 403 for secondary rate limits
		return true
	}
	return statusCode >= 500
}

// backoffDuration computes exponential backoff with 25% jitter, capped at maxBackoff.
func backoffDuration(attempt int) time.Duration {
	base := float64(baseBackoff) * math.Pow(2, float64(attempt))
	if base > float64(maxBackoff) {
		base = float64(maxBackoff)
	}
	// Add 0-25% jitter using crypto/rand
	var b [8]byte
	_, _ = rand.Read(b[:])
	r := float64(binary.LittleEndian.Uint64(b[:])) / float64(^uint64(0))
	jitter := base * 0.25 * r
	return time.Duration(base + jitter)
}

// waitForBackoff sleeps for the given duration, respecting context cancellation.
func waitForBackoff(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
