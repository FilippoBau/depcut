package extractor

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// validLLMResponse returns a minimal Anthropic Messages API JSON response.
func validLLMResponse() string {
	return `{
		"content": [{"type": "text", "text": "{\"symbols\":[{\"symbol\":\"parse\",\"type\":\"function\",\"confidence\":\"high\",\"reasoning\":\"test\"}]}"}],
		"usage": {"input_tokens": 100, "output_tokens": 50},
		"stop_reason": "end_turn"
	}`
}

func TestExtractViaLLMRaw_Retry429(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n <= 2 {
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, `{"error":"rate_limited"}`)
			return
		}
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, validLLMResponse())
	}))
	defer srv.Close()

	// Override the API URL for testing.
	origURL := anthropicAPIURL
	anthropicAPIURL = srv.URL
	defer func() { anthropicAPIURL = origURL }()

	cfg := &Config{AnthropicKey: "test-key"}
	symbols, tokens, err := extractViaLLMRaw(context.Background(), cfg, "test-pkg", "test advisory", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(symbols) != 1 || symbols[0] != "parse" {
		t.Errorf("expected [parse], got %v", symbols)
	}
	if tokens != 150 {
		t.Errorf("expected 150 tokens, got %d", tokens)
	}
	if calls.Load() != 3 {
		t.Errorf("expected 3 calls (2 retries + 1 success), got %d", calls.Load())
	}
}

func TestDefaultLLMHTTPClientHasTimeout(t *testing.T) {
	if llmHTTPClient.Timeout != defaultLLMHTTPTimeout {
		t.Errorf("LLM HTTP timeout = %v, want %v", llmHTTPClient.Timeout, defaultLLMHTTPTimeout)
	}
}

func TestExtractViaLLMRaw_RetryRespectsRetryAfter(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			w.Header().Set("retry-after", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, `{"error":"rate_limited"}`)
			return
		}
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, validLLMResponse())
	}))
	defer srv.Close()

	origURL := anthropicAPIURL
	anthropicAPIURL = srv.URL
	defer func() { anthropicAPIURL = origURL }()

	cfg := &Config{AnthropicKey: "test-key"}
	start := time.Now()
	_, _, err := extractViaLLMRaw(context.Background(), cfg, "test-pkg", "test advisory", "")
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// retry-after: 1 should cause ~1s delay.
	if elapsed < 900*time.Millisecond {
		t.Errorf("expected ≥1s backoff from retry-after header, got %v", elapsed)
	}
}

func TestExtractViaLLMRaw_MaxRetriesExhausted(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, `{"error":"rate_limited"}`)
	}))
	defer srv.Close()

	origURL := anthropicAPIURL
	anthropicAPIURL = srv.URL
	defer func() { anthropicAPIURL = origURL }()

	cfg := &Config{AnthropicKey: "test-key"}
	_, _, err := extractViaLLMRaw(context.Background(), cfg, "test-pkg", "test advisory", "")
	if err == nil {
		t.Fatal("expected error after retries exhausted")
	}
	if calls.Load() != int32(llmMaxRetries) {
		t.Errorf("expected %d calls, got %d", llmMaxRetries, calls.Load())
	}
}

func TestExtractViaLLMRaw_NoRetryOn400(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"bad_request"}`)
	}))
	defer srv.Close()

	origURL := anthropicAPIURL
	anthropicAPIURL = srv.URL
	defer func() { anthropicAPIURL = origURL }()

	cfg := &Config{AnthropicKey: "test-key"}
	_, _, err := extractViaLLMRaw(context.Background(), cfg, "test-pkg", "test advisory", "")
	if err == nil {
		t.Fatal("expected error on 400")
	}
	if calls.Load() != 1 {
		t.Errorf("expected 1 call (no retry on 400), got %d", calls.Load())
	}
}

func TestLLMBackoff_ExponentialDefault(t *testing.T) {
	h := http.Header{}
	if d := llmBackoff(0, h); d != 2*time.Second {
		t.Errorf("attempt 0: expected 2s, got %v", d)
	}
	if d := llmBackoff(1, h); d != 4*time.Second {
		t.Errorf("attempt 1: expected 4s, got %v", d)
	}
	if d := llmBackoff(2, h); d != 8*time.Second {
		t.Errorf("attempt 2: expected 8s, got %v", d)
	}
}

func TestLLMBackoff_RetryAfterHeader(t *testing.T) {
	h := http.Header{}
	h.Set("retry-after", "5")
	if d := llmBackoff(0, h); d != 5*time.Second {
		t.Errorf("expected 5s from retry-after, got %v", d)
	}
}
