package extractor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	anthropicAPIVersion   = "2023-06-01"
	defaultLLMModel       = "claude-sonnet-4-5-20250929"
	maxOutputTokens       = 2048
	llmMaxRetries         = 3
	llmBaseBackoff        = 2 * time.Second
	defaultLLMHTTPTimeout = 30 * time.Second
	temperature           = 0.0
)

// anthropicAPIURL and llmHTTPClient are vars so tests can use httptest
// without making real network calls.
var (
	anthropicAPIURL = "https://api.anthropic.com/v1/messages"
	llmHTTPClient   = &http.Client{Timeout: defaultLLMHTTPTimeout}
)

// llmRequest is the request body for the Anthropic Messages API.
type llmRequest struct {
	Model       string       `json:"model"`
	MaxTokens   int          `json:"max_tokens"`
	Temperature float64      `json:"temperature"`
	System      string       `json:"system"`
	Messages    []llmMessage `json:"messages"`
}

type llmMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// llmResponse is the response from the Anthropic Messages API.
type llmResponse struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	Usage struct {
		InputTokens  int64 `json:"input_tokens"`
		OutputTokens int64 `json:"output_tokens"`
	} `json:"usage"`
	StopReason string `json:"stop_reason"`
}

// llmSymbolResult is the expected JSON output from the LLM.
type llmSymbolResult struct {
	Symbols []struct {
		Symbol     string `json:"symbol"`
		Type       string `json:"type"`
		Confidence string `json:"confidence"`
		Reasoning  string `json:"reasoning"`
	} `json:"symbols"`
}

const systemPrompt = `You are a security vulnerability analysis assistant. Your task is to identify the specific PUBLIC API symbols exported by a package that are affected by a security vulnerability.

These symbols will be matched against import statements in consuming code to determine whether the vulnerable symbol is actually used. Examples for JavaScript/TypeScript:
- Named imports: import { symbolName } from 'package'
- Destructured require: const { symbolName } = require('package')
- Namespace member access: const pkg = require('package'); pkg.symbolName()

Output ONLY valid JSON matching this schema:
{
  "symbols": [
    {
      "symbol": "symbolName",
      "type": "method|function|class|property|default_export",
      "confidence": "high|medium|low",
      "reasoning": "brief explanation"
    }
  ]
}

Rules:
- List ONLY symbols that are part of the package's public API (exported). Do NOT include internal or private functions that consumers cannot import.
- For methods on exported classes, use dot notation: ClassName.methodName (e.g. Cookie.parse, NOT tough-cookie.Cookie.parse).
- Do NOT prefix symbols with the package name or common aliases. Wrong: "jwt.verify". Correct: "verify". Wrong: "_.merge". Correct: "merge".
- If the vulnerability is in the default export itself (e.g. calling minimist(args) or express() directly), use: {"symbol": "default", "type": "default_export", ...}
- If the vulnerability affects an entire class, list the class name.
- If you cannot determine specific symbols, return {"symbols": [{"symbol": "*", "type": "unknown", "confidence": "low", "reasoning": "could not determine specific vulnerable symbols"}]}
- Do NOT include symbols from unrelated code changes.
- Prefer fewer, more confident symbols over many uncertain ones.`

// extractViaLLMRaw sends the advisory details and optional diff to Claude for
// structured symbol extraction. This is Layer 4 — the fallback when
// deterministic methods fail. Retries on 429/5xx with exponential backoff.
// Returns symbols, total tokens used, and error.
func extractViaLLMRaw(ctx context.Context, cfg *Config, pkg, description, diff string) ([]string, int64, error) {
	model := cfg.LLMModel
	if model == "" {
		model = defaultLLMModel
	}

	userMsg := buildUserMessage(pkg, description, diff)

	reqBody := llmRequest{
		Model:       model,
		MaxTokens:   maxOutputTokens,
		System:      systemPrompt,
		Temperature: temperature,
		Messages: []llmMessage{
			{Role: "user", Content: userMsg},
		},
	}

	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return nil, 0, fmt.Errorf("marshaling LLM request: %w", err)
	}

	var lastErr error
	for attempt := range llmMaxRetries {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, anthropicAPIURL, bytes.NewReader(bodyBytes))
		if err != nil {
			return nil, 0, fmt.Errorf("creating LLM request: %w", err)
		}

		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("x-api-key", cfg.AnthropicKey)
		req.Header.Set("anthropic-version", anthropicAPIVersion)

		resp, err := llmHTTPClient.Do(req)
		if err != nil {
			return nil, 0, fmt.Errorf("executing LLM request: %w", err)
		}

		respBody, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return nil, 0, fmt.Errorf("reading LLM response: %w", err)
		}

		if resp.StatusCode == http.StatusOK {
			return parseLLMResponse(respBody)
		}

		if !llmShouldRetry(resp.StatusCode) {
			return nil, 0, fmt.Errorf("LLM API returned status %d: %s", resp.StatusCode, respBody)
		}

		lastErr = fmt.Errorf("LLM API returned status %d: %s", resp.StatusCode, respBody)

		if attempt == llmMaxRetries-1 {
			break // no more retries, don't sleep
		}

		wait := llmBackoff(attempt, resp.Header)
		slog.Warn("LLM API rate limited, retrying",
			"status", resp.StatusCode,
			"attempt", attempt+1,
			"max_retries", llmMaxRetries,
			"backoff", wait,
		)

		if err := waitForLLMBackoff(ctx, wait); err != nil {
			return nil, 0, fmt.Errorf("LLM retry cancelled: %w", err)
		}
	}

	return nil, 0, fmt.Errorf("LLM API retries exhausted after %d attempts: %w", llmMaxRetries, lastErr)
}

// llmShouldRetry returns true for status codes that warrant a retry.
func llmShouldRetry(statusCode int) bool {
	return statusCode == http.StatusTooManyRequests || statusCode >= 500
}

// llmBackoff computes the wait duration for a retry attempt. Honours the
// retry-after header when present; otherwise uses exponential backoff.
func llmBackoff(attempt int, header http.Header) time.Duration {
	if ra := header.Get("retry-after"); ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil && secs > 0 {
			return time.Duration(secs) * time.Second
		}
	}
	return llmBaseBackoff * (1 << attempt) // 2s → 4s → 8s
}

// waitForLLMBackoff sleeps for d, respecting context cancellation.
func waitForLLMBackoff(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// buildUserMessage constructs the user prompt with package info, description,
// and optional diff context.
func buildUserMessage(pkg, description, diff string) string {
	var sb strings.Builder

	sb.WriteString("Analyze this security advisory and identify the vulnerable symbols.\n\n")
	sb.WriteString("Package: ")
	sb.WriteString(pkg)
	sb.WriteString("\n\n")
	sb.WriteString("Advisory description:\n")
	sb.WriteString(description)
	sb.WriteString("\n")

	if diff != "" {
		sb.WriteString("\nFix commit diff:\n```\n")
		// Truncate very long diffs to stay within context limits.
		const maxDiffLen = 12000
		if len(diff) > maxDiffLen {
			sb.WriteString(diff[:maxDiffLen])
			sb.WriteString("\n... (truncated)")
		} else {
			sb.WriteString(diff)
		}
		sb.WriteString("\n```\n")
	}

	sb.WriteString("\nRespond with ONLY the JSON object containing the vulnerable symbols.")
	return sb.String()
}

// parseLLMResponse extracts symbols from the Anthropic Messages API response.
// Falls back to ["*"] if the response can't be parsed.
func parseLLMResponse(body []byte) ([]string, int64, error) {
	var resp llmResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, 0, fmt.Errorf("parsing LLM response envelope: %w", err)
	}

	totalTokens := resp.Usage.InputTokens + resp.Usage.OutputTokens

	if len(resp.Content) == 0 {
		slog.Warn("LLM returned empty content, falling back to wildcard")
		return []string{"*"}, totalTokens, nil
	}

	text := resp.Content[0].Text

	// Try to extract JSON from the response text. The LLM might wrap it in
	// markdown code fences or include preamble text.
	jsonStr := extractJSON(text)

	var result llmSymbolResult
	if err := json.Unmarshal([]byte(jsonStr), &result); err != nil {
		slog.Warn("failed to parse LLM symbols JSON, falling back to wildcard",
			"error", err, "text", text)
		return []string{"*"}, totalTokens, nil
	}

	if len(result.Symbols) == 0 {
		return []string{"*"}, totalTokens, nil
	}

	seen := make(map[string]bool)
	var symbols []string
	for _, s := range result.Symbols {
		if s.Symbol != "" && !seen[s.Symbol] {
			seen[s.Symbol] = true
			symbols = append(symbols, s.Symbol)
		}
	}

	if len(symbols) == 0 {
		return []string{"*"}, totalTokens, nil
	}

	return symbols, totalTokens, nil
}

// extractJSON tries to find a JSON object in the text, handling common LLM
// output patterns like markdown code fences.
func extractJSON(text string) string {
	text = strings.TrimSpace(text)

	// Strip markdown code fences if present.
	if strings.HasPrefix(text, "```") {
		lines := strings.Split(text, "\n")
		// Remove first line (```json or ```) and last line (```)
		if len(lines) >= 3 {
			end := len(lines) - 1
			if strings.TrimSpace(lines[end]) == "```" {
				text = strings.Join(lines[1:end], "\n")
			}
		}
	}

	text = strings.TrimSpace(text)

	// If it starts with {, use it directly.
	if strings.HasPrefix(text, "{") {
		return text
	}

	// Try to find the first { and last }.
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start >= 0 && end > start {
		return text[start : end+1]
	}

	return text
}
