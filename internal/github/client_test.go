package github

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// noDelay returns a backoff function that always returns zero duration.
func noDelay() ClientOption {
	return withBackoff(func(int) time.Duration { return 0 })
}

func TestDefaultHTTPClientHasTimeout(t *testing.T) {
	c := NewClient("tok")
	if c.httpClient.Timeout != defaultHTTPTimeout {
		t.Errorf("default timeout = %v, want %v", c.httpClient.Timeout, defaultHTTPTimeout)
	}
}

func TestWithHTTPClientOverridesTimeout(t *testing.T) {
	custom := &http.Client{Timeout: 123 * time.Millisecond}
	c := NewClient("tok", WithHTTPClient(custom))
	if c.httpClient != custom {
		t.Fatal("expected custom HTTP client to be installed")
	}
	if c.httpClient.Timeout != 123*time.Millisecond {
		t.Errorf("custom timeout = %v, want 123ms", c.httpClient.Timeout)
	}
}

func TestAuthHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer test-token-123" {
			t.Errorf("Authorization = %q, want Bearer test-token-123", got)
		}
		if got := r.Header.Get("Accept"); got != "application/vnd.github+json" {
			t.Errorf("Accept = %q, want application/vnd.github+json", got)
		}
		if got := r.Header.Get("X-GitHub-Api-Version"); got != apiVersion {
			t.Errorf("X-GitHub-Api-Version = %q, want %s", got, apiVersion)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient("test-token-123", WithBaseURL(srv.URL))
	resp, err := c.do(context.Background(), http.MethodGet, "/test", nil)
	if err != nil {
		t.Fatalf("do() error: %v", err)
	}
	resp.Body.Close()
}

func TestRateLimitHeaderParsing(t *testing.T) {
	resetTime := time.Now().Add(10 * time.Minute).Unix()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "42")
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(resetTime, 10))
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL))
	resp, err := c.do(context.Background(), http.MethodGet, "/test", nil)
	if err != nil {
		t.Fatalf("do() error: %v", err)
	}
	resp.Body.Close()

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.rateLimitRem != 42 {
		t.Errorf("rateLimitRem = %d, want 42", c.rateLimitRem)
	}
	if c.rateLimitReset.Unix() != resetTime {
		t.Errorf("rateLimitReset = %d, want %d", c.rateLimitReset.Unix(), resetTime)
	}
}

func TestRetryOn429(t *testing.T) {
	var attempts atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n < 3 {
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte(`{"message":"rate limit"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL), noDelay())
	resp, err := c.do(context.Background(), http.MethodGet, "/test", nil)
	if err != nil {
		t.Fatalf("do() error: %v", err)
	}
	resp.Body.Close()

	if got := attempts.Load(); got != 3 {
		t.Errorf("attempts = %d, want 3", got)
	}
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
}

func TestRetryOn5xx(t *testing.T) {
	var attempts atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n < 2 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL), noDelay())
	resp, err := c.do(context.Background(), http.MethodGet, "/test", nil)
	if err != nil {
		t.Fatalf("do() error: %v", err)
	}
	resp.Body.Close()

	if got := attempts.Load(); got != 2 {
		t.Errorf("attempts = %d, want 2", got)
	}
}

func TestExhaustedRetriesReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL), noDelay())
	_, err := c.do(context.Background(), http.MethodGet, "/test", nil)
	if err == nil {
		t.Fatal("expected error after exhausted retries")
	}
}

func TestContextCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	c := NewClient("tok", WithBaseURL(srv.URL))
	_, err := c.do(ctx, http.MethodGet, "/test", nil)
	if err == nil {
		t.Fatal("expected error on cancelled context")
	}
}

func TestDoJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"name":"test-repo","count":42}`))
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL))

	var result struct {
		Name  string `json:"name"`
		Count int    `json:"count"`
	}
	if err := c.doJSON(context.Background(), "/test", &result); err != nil {
		t.Fatalf("doJSON() error: %v", err)
	}
	if result.Name != "test-repo" {
		t.Errorf("Name = %q, want test-repo", result.Name)
	}
	if result.Count != 42 {
		t.Errorf("Count = %d, want 42", result.Count)
	}
}

func TestDoJSONNon200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"message":"Not Found"}`))
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL))
	var result map[string]any
	err := c.doJSON(context.Background(), "/missing", &result)
	if err == nil {
		t.Fatal("expected error on 404")
	}
}

func TestBackoffDuration(t *testing.T) {
	tests := []struct {
		attempt int
		minMs   int64
		maxMs   int64
	}{
		{0, 1000, 1250},      // 1s base + up to 25% jitter
		{1, 2000, 2500},      // 2s + jitter
		{2, 4000, 5000},      // 4s + jitter
		{3, 8000, 10000},     // 8s + jitter
		{4, 16000, 20000},    // 16s + jitter
		{10, 120000, 150000}, // capped at 2min + jitter
	}

	for _, tt := range tests {
		t.Run("attempt_"+strconv.Itoa(tt.attempt), func(t *testing.T) {
			for range 20 {
				d := backoffDuration(tt.attempt)
				ms := d.Milliseconds()
				if ms < tt.minMs || ms > tt.maxMs {
					t.Errorf("attempt %d: duration %dms not in [%d, %d]",
						tt.attempt, ms, tt.minMs, tt.maxMs)
				}
			}
		})
	}
}

func TestShouldRetry(t *testing.T) {
	tests := []struct {
		status int
		want   bool
	}{
		{200, false},
		{201, false},
		{400, false},
		{401, false},
		{404, false},
		{403, true}, // secondary rate limit
		{429, true}, // primary rate limit
		{500, true},
		{502, true},
		{503, true},
	}

	for _, tt := range tests {
		t.Run(strconv.Itoa(tt.status), func(t *testing.T) {
			if got := shouldRetry(tt.status); got != tt.want {
				t.Errorf("shouldRetry(%d) = %v, want %v", tt.status, got, tt.want)
			}
		})
	}
}

func TestParseLinkHeader(t *testing.T) {
	tests := []struct {
		name     string
		header   string
		wantURL  string
		wantMore bool
	}{
		{
			name:     "next and last",
			header:   `<https://api.github.com/orgs/foo/dependabot/alerts?page=2>; rel="next", <https://api.github.com/orgs/foo/dependabot/alerts?page=5>; rel="last"`,
			wantURL:  "https://api.github.com/orgs/foo/dependabot/alerts?page=2",
			wantMore: true,
		},
		{
			name:     "only last (final page)",
			header:   `<https://api.github.com/orgs/foo/dependabot/alerts?page=1>; rel="first"`,
			wantURL:  "",
			wantMore: false,
		},
		{
			name:     "empty",
			header:   "",
			wantURL:  "",
			wantMore: false,
		},
		{
			name:     "next only",
			header:   `<https://api.github.com/orgs/foo/dependabot/alerts?per_page=100&page=3>; rel="next"`,
			wantURL:  "https://api.github.com/orgs/foo/dependabot/alerts?per_page=100&page=3",
			wantMore: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotURL, gotMore := parseLinkHeader(tt.header)
			if gotURL != tt.wantURL {
				t.Errorf("url = %q, want %q", gotURL, tt.wantURL)
			}
			if gotMore != tt.wantMore {
				t.Errorf("hasMore = %v, want %v", gotMore, tt.wantMore)
			}
		})
	}
}
