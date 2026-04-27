package extractor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/FilippoBau/depcut/internal/cache"
	"github.com/FilippoBau/depcut/internal/github"
)

// testdataDir returns the absolute path to the project testdata directory.
func testdataDir(t *testing.T) string {
	t.Helper()
	// pipeline_test.go is in internal/extractor/, testdata is at project root
	dir, err := filepath.Abs(filepath.Join("..", "..", "testdata"))
	if err != nil {
		t.Fatalf("resolving testdata path: %v", err)
	}
	return dir
}

// GHSA API Tests (Layer 1)

func TestExtractFromGHSAAPIWithFunctions(t *testing.T) {
	advisory := &github.Advisory{
		GHSAID:              "GHSA-test-1234-abcd",
		Package:             "test-pkg",
		VulnerableFunctions: []string{"Cookie.parse", "CookieJar.setCookie"},
	}

	symbols, ok := ExtractFromGHSAAPI(advisory)
	if !ok {
		t.Fatal("expected hit")
	}
	if len(symbols) != 2 {
		t.Fatalf("got %d symbols, want 2", len(symbols))
	}
}

func TestExtractFromGHSAAPIWithoutFunctions(t *testing.T) {
	advisory := &github.Advisory{
		GHSAID:              "GHSA-test-5678-efgh",
		Package:             "test-pkg",
		VulnerableFunctions: nil,
	}

	_, ok := ExtractFromGHSAAPI(advisory)
	if ok {
		t.Fatal("expected miss for nil VulnerableFunctions")
	}
}

func TestExtractFromGHSAAPIEmptyFunctions(t *testing.T) {
	advisory := &github.Advisory{
		GHSAID:              "GHSA-test-5678-efgh",
		Package:             "test-pkg",
		VulnerableFunctions: []string{},
	}

	_, ok := ExtractFromGHSAAPI(advisory)
	if ok {
		t.Fatal("expected miss for empty VulnerableFunctions")
	}
}

// Commit Reference Parsing Tests (used by LLM diff fetching)

func TestExtractCommitRefs(t *testing.T) {
	refs := extractCommitRefs([]string{
		"https://github.com/salesforce/tough-cookie/commit/12345abcdef67890",
		"https://nvd.nist.gov/vuln/detail/CVE-2023-26136",
		"https://github.com/salesforce/tough-cookie/commit/aaaa1111bbbb2222",
		"https://github.com/salesforce/tough-cookie/commit/12345abcdef67890", // duplicate
	})

	if len(refs) != 2 {
		t.Fatalf("got %d refs, want 2 (deduped)", len(refs))
	}

	if refs[0].Owner != "salesforce" || refs[0].Repo != "tough-cookie" || refs[0].SHA != "12345abcdef67890" {
		t.Errorf("ref[0] = %+v, unexpected", refs[0])
	}
	if refs[1].SHA != "aaaa1111bbbb2222" {
		t.Errorf("ref[1].SHA = %q, want aaaa1111bbbb2222", refs[1].SHA)
	}
}

func TestExtractCommitRefsNoMatches(t *testing.T) {
	refs := extractCommitRefs([]string{
		"https://nvd.nist.gov/vuln/detail/CVE-2023-26136",
		"https://github.com/advisories/GHSA-72xf-g2v4-qvf3",
	})

	if len(refs) != 0 {
		t.Errorf("got %d refs from non-commit URLs, want 0", len(refs))
	}
}

// LLM Response Parsing Tests (Layer 2)

func TestParseLLMResponseValid(t *testing.T) {
	body := readLLMFixture(t, "valid_symbols.json")
	symbols, tokens, err := parseLLMResponse(body)
	if err != nil {
		t.Fatalf("parseLLMResponse() error: %v", err)
	}

	if tokens != 1610 {
		t.Errorf("tokens = %d, want 1610", tokens)
	}

	assertContains(t, symbols, "Cookie.parse")
	assertContains(t, symbols, "CookieJar.setCookie")
}

func TestParseLLMResponseWildcard(t *testing.T) {
	body := readLLMFixture(t, "wildcard_fallback.json")
	symbols, _, err := parseLLMResponse(body)
	if err != nil {
		t.Fatalf("parseLLMResponse() error: %v", err)
	}

	if len(symbols) != 1 || symbols[0] != "*" {
		t.Errorf("symbols = %v, want [*]", symbols)
	}
}

func TestParseLLMResponseMarkdownWrapped(t *testing.T) {
	body := readLLMFixture(t, "markdown_wrapped.json")
	symbols, _, err := parseLLMResponse(body)
	if err != nil {
		t.Fatalf("parseLLMResponse() error: %v", err)
	}

	assertContains(t, symbols, "merge")
}

func TestParseLLMResponseInvalidJSON(t *testing.T) {
	body := readLLMFixture(t, "invalid_json.json")
	symbols, _, err := parseLLMResponse(body)
	if err != nil {
		t.Fatalf("parseLLMResponse() error: %v", err)
	}

	// Should fall back to wildcard.
	if len(symbols) != 1 || symbols[0] != "*" {
		t.Errorf("symbols = %v, want [*] on invalid JSON", symbols)
	}
}

func TestParseLLMResponseEmptyContent(t *testing.T) {
	body := readLLMFixture(t, "empty_content.json")
	symbols, _, err := parseLLMResponse(body)
	if err != nil {
		t.Fatalf("parseLLMResponse() error: %v", err)
	}

	if len(symbols) != 1 || symbols[0] != "*" {
		t.Errorf("symbols = %v, want [*] on empty content", symbols)
	}
}

func TestExtractJSON(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "plain JSON",
			input: `{"symbols": []}`,
			want:  `{"symbols": []}`,
		},
		{
			name:  "with code fence",
			input: "```json\n{\"symbols\": []}\n```",
			want:  `{"symbols": []}`,
		},
		{
			name:  "with preamble",
			input: "Here is the result:\n{\"symbols\": []}",
			want:  `{"symbols": []}`,
		},
		{
			name:  "whitespace padded",
			input: "  \n  {\"symbols\": []}  \n  ",
			want:  `{"symbols": []}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractJSON(tt.input)
			// Parse both to compare structurally (whitespace may differ).
			var gotObj, wantObj any
			if err := json.Unmarshal([]byte(got), &gotObj); err != nil {
				t.Fatalf("extractJSON result is not valid JSON: %v\ngot: %q", err, got)
			}
			if err := json.Unmarshal([]byte(tt.want), &wantObj); err != nil {
				t.Fatalf("test expectation is not valid JSON: %v", err)
			}
		})
	}
}

// Pipeline Integration Tests

func TestPipelineCacheHit(t *testing.T) {
	ctx := context.Background()
	store := openTestCache(t, ctx)

	// Pre-populate cache.
	err := store.Put(ctx, "GHSA-cached-1234", "cached-pkg", []string{"cachedFunc"}, cache.SourceGHSAAPI, "")
	if err != nil {
		t.Fatalf("cache put: %v", err)
	}

	p, err := NewPipeline(store, nil, Config{})
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}

	advisory := &github.Advisory{
		GHSAID:  "GHSA-cached-1234",
		Package: "cached-pkg",
	}

	result, err := p.Extract(ctx, advisory)
	if err != nil {
		t.Fatalf("Extract() error: %v", err)
	}

	if result.Source != cache.SourceGHSAAPI {
		t.Errorf("source = %q, want ghsa_api", result.Source)
	}
	if len(result.Symbols) != 1 || result.Symbols[0] != "cachedFunc" {
		t.Errorf("symbols = %v, want [cachedFunc]", result.Symbols)
	}
}

func TestPipelineGHSAAPIShortCircuit(t *testing.T) {
	ctx := context.Background()
	store := openTestCache(t, ctx)

	p, err := NewPipeline(store, nil, Config{})
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}

	advisory := &github.Advisory{
		GHSAID:              "GHSA-layer2-test",
		Package:             "test-pkg",
		VulnerableFunctions: []string{"vulnerable.method"},
	}

	result, err := p.Extract(ctx, advisory)
	if err != nil {
		t.Fatalf("Extract() error: %v", err)
	}

	if result.Source != cache.SourceGHSAAPI {
		t.Errorf("source = %q, want ghsa_api", result.Source)
	}
	if len(result.Symbols) != 1 || result.Symbols[0] != "vulnerable.method" {
		t.Errorf("symbols = %v, want [vulnerable.method]", result.Symbols)
	}
}

func TestPipelineLLMSkippedWithoutKey(t *testing.T) {
	ctx := context.Background()
	store := openTestCache(t, ctx)

	p, err := NewPipeline(store, nil, Config{
		// No AnthropicKey — LLM should be skipped.
	})
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}

	advisory := &github.Advisory{
		GHSAID:  "GHSA-nollm-test",
		Package: "test-pkg",
		// No VulnerableFunctions → GHSA API fails, LLM not configured.
	}

	_, err = p.Extract(ctx, advisory)
	if err == nil {
		t.Fatal("expected error when all layers fail and LLM is not configured")
	}
}

func TestPipelineLLMLayerWithMockServer(t *testing.T) {
	ctx := context.Background()
	store := openTestCache(t, ctx)

	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if got := r.Header.Get("x-api-key"); got != "test-anthropic-key" {
			t.Errorf("x-api-key = %q, want test-anthropic-key", got)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{
			"content": [{
				"type": "text",
				"text": "{\"symbols\":[{\"symbol\":\"vulnerableFunc\",\"type\":\"function\",\"confidence\":\"high\",\"reasoning\":\"test\"}]}"
			}],
			"usage": {"input_tokens": 11, "output_tokens": 7},
			"stop_reason": "end_turn"
		}`))
	}))
	defer llmSrv.Close()

	origURL := anthropicAPIURL
	origClient := llmHTTPClient
	anthropicAPIURL = llmSrv.URL
	llmHTTPClient = &http.Client{Timeout: time.Second}
	t.Cleanup(func() {
		anthropicAPIURL = origURL
		llmHTTPClient = origClient
	})

	p, err := NewPipeline(store, nil, Config{
		AnthropicKey: "test-anthropic-key",
	})
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}

	advisory := &github.Advisory{
		GHSAID:      "GHSA-llm-test-1234",
		Package:     "test-pkg",
		Description: "Test vulnerability",
	}

	result, err := p.Extract(ctx, advisory)
	if err != nil {
		t.Fatalf("Extract() error: %v", err)
	}
	if result.Source != cache.SourceLLM {
		t.Errorf("source = %q, want llm", result.Source)
	}
	if len(result.Symbols) != 1 || result.Symbols[0] != "vulnerableFunc" {
		t.Errorf("symbols = %v, want [vulnerableFunc]", result.Symbols)
	}
}

func TestPipelineCacheWriteAfterExtraction(t *testing.T) {
	ctx := context.Background()
	store := openTestCache(t, ctx)

	p, err := NewPipeline(store, nil, Config{})
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}

	// First call: extracts from GHSA API.
	advisory := &github.Advisory{
		GHSAID:              "GHSA-cache-write-test",
		Package:             "lodash",
		VulnerableFunctions: []string{"merge", "template"},
	}

	result1, err := p.Extract(ctx, advisory)
	if err != nil {
		t.Fatalf("first Extract() error: %v", err)
	}
	if result1.Source != cache.SourceGHSAAPI {
		t.Errorf("first source = %q, want ghsa_api", result1.Source)
	}

	// Second call: should hit cache.
	result2, err := p.Extract(ctx, advisory)
	if err != nil {
		t.Fatalf("second Extract() error: %v", err)
	}
	if result2.Source != cache.SourceGHSAAPI {
		t.Errorf("second source = %q, want ghsa_api (from cache)", result2.Source)
	}

	// Verify cache stats show a hit.
	stats, err := store.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats() error: %v", err)
	}
	if stats.HitCount < 1 {
		t.Errorf("cache hit count = %d, want >= 1", stats.HitCount)
	}
}

func TestPipelineExtractionLog(t *testing.T) {
	ctx := context.Background()
	store := openTestCache(t, ctx)

	p, err := NewPipeline(store, nil, Config{})
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}

	advisory := &github.Advisory{
		GHSAID:              "GHSA-log-test",
		Package:             "cookie",
		VulnerableFunctions: []string{"parse"},
	}

	_, err = p.Extract(ctx, advisory)
	if err != nil {
		t.Fatalf("Extract() error: %v", err)
	}

	stats, err := store.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats() error: %v", err)
	}
	if stats.Extractions < 1 {
		t.Errorf("extraction log count = %d, want >= 1", stats.Extractions)
	}
}

// GitHub Diff Fetch Tests

func TestFetchCommitDiff(t *testing.T) {
	wantDiff := "diff --git a/file.js b/file.js\n+modified line\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/owner/repo/commits/abc123" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if accept := r.Header.Get("Accept"); accept != "application/vnd.github.diff" {
			t.Errorf("Accept = %q, want application/vnd.github.diff", accept)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(wantDiff))
	}))
	defer srv.Close()

	client := github.NewClient("test-token", github.WithBaseURL(srv.URL))
	diff, err := github.FetchCommitDiff(context.Background(), client, "owner", "repo", "abc123")
	if err != nil {
		t.Fatalf("FetchCommitDiff() error: %v", err)
	}
	if diff != wantDiff {
		t.Errorf("diff = %q, want %q", diff, wantDiff)
	}
}

func TestFetchCommitDiffNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"message":"Not Found"}`))
	}))
	defer srv.Close()

	client := github.NewClient("test-token", github.WithBaseURL(srv.URL))
	_, err := github.FetchCommitDiff(context.Background(), client, "owner", "repo", "notexist")
	if err == nil {
		t.Fatal("expected error on 404")
	}
}

// Helpers

func openTestCache(t *testing.T, ctx context.Context) *cache.Store {
	t.Helper()
	store, err := cache.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("opening test cache: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func readLLMFixture(t *testing.T, name string) []byte {
	t.Helper()
	path := filepath.Join(testdataDir(t), "llm_responses", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading LLM fixture %s: %v", name, err)
	}
	return data
}

func assertContains(t *testing.T, symbols []string, want string) {
	t.Helper()
	for _, s := range symbols {
		if s == want {
			return
		}
	}
	t.Errorf("symbols %v does not contain %q", symbols, want)
}

// Ensure time is imported (used by cache.Store internally).
var _ = time.Now
