package output

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/FilippoBau/depcut/internal/github"
	"github.com/FilippoBau/depcut/internal/matcher"
)

func makeTestResult(state matcher.ReachabilityState) matcher.MatchResult {
	r := matcher.MatchResult{
		AlertNumber: 1,
		Repository:  "org/repo",
		GHSAID:      "GHSA-xxxx-yyyy-zzzz",
		Package:     "tough-cookie",
		Severity:    github.SeverityHigh,
		State:       state,
		MatchLevel:  matcher.L1NamedImport,
		Confidence:  matcher.ConfidenceHigh,
		AlertURL:    "https://github.com/org/repo/security/depcut/1",
	}
	if state == matcher.Reachable {
		r.Evidence = []matcher.Evidence{{
			VulnerableSymbol: "Cookie.parse",
			FoundInFile:      "src/auth.js",
			Line:             9,
			Column:           0,
			MatchLevel:       matcher.L1NamedImport,
			SymbolChain:      "tough-cookie -> Cookie.parse",
		}}
	}
	return r
}

func TestWriteJSON_StreamingOutput(t *testing.T) {
	ch := make(chan matcher.MatchResult, 3)
	ch <- makeTestResult(matcher.Reachable)
	ch <- makeTestResult(matcher.Unreachable)
	ch <- makeTestResult(matcher.Indeterminate)
	close(ch)

	var buf bytes.Buffer
	meta := RunMeta{ToolName: "depcut", Version: "0.1.0", RunID: "abc123", Timestamp: "2026-01-01T00:00:00Z"}
	summary := RunSummary{UniqueAdvisories: 5, ReposAnalyzed: 10}

	err := WriteJSON(context.Background(), &buf, meta, summary, ch)
	if err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}

	var envelope struct {
		Tool      string            `json:"tool"`
		Version   string            `json:"version"`
		RunID     string            `json:"run_id"`
		Timestamp string            `json:"timestamp"`
		Results   []json.RawMessage `json:"results"`
		Summary   RunSummary        `json:"summary"`
	}
	if err := json.Unmarshal(buf.Bytes(), &envelope); err != nil {
		t.Fatalf("invalid JSON output: %v\nraw: %s", err, buf.String())
	}
	if envelope.Tool != "depcut" {
		t.Errorf("tool = %q, want depcut", envelope.Tool)
	}
	if envelope.Version != "0.1.0" {
		t.Errorf("version = %q, want 0.1.0", envelope.Version)
	}
	if len(envelope.Results) != 3 {
		t.Errorf("results count = %d, want 3", len(envelope.Results))
	}
}

func TestWriteJSON_EmptyResults(t *testing.T) {
	ch := make(chan matcher.MatchResult)
	close(ch)

	var buf bytes.Buffer
	meta := RunMeta{ToolName: "depcut", Version: "0.1.0", RunID: "empty", Timestamp: "2026-01-01T00:00:00Z"}

	err := WriteJSON(context.Background(), &buf, meta, RunSummary{}, ch)
	if err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}

	var envelope struct {
		Results []json.RawMessage `json:"results"`
		Summary RunSummary        `json:"summary"`
	}
	if err := json.Unmarshal(buf.Bytes(), &envelope); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(envelope.Results) != 0 {
		t.Errorf("results count = %d, want 0", len(envelope.Results))
	}
	if envelope.Summary.TotalAlerts != 0 {
		t.Errorf("total_alerts = %d, want 0", envelope.Summary.TotalAlerts)
	}
}

func TestWriteJSON_SummaryCountsAccurate(t *testing.T) {
	ch := make(chan matcher.MatchResult, 5)
	ch <- makeTestResult(matcher.Reachable)
	ch <- makeTestResult(matcher.Reachable)
	ch <- makeTestResult(matcher.Unreachable)
	ch <- makeTestResult(matcher.Unreachable)
	ch <- makeTestResult(matcher.Indeterminate)
	close(ch)

	var buf bytes.Buffer
	meta := RunMeta{ToolName: "t", Version: "1", RunID: "r", Timestamp: "2026-01-01T00:00:00Z"}

	if err := WriteJSON(context.Background(), &buf, meta, RunSummary{}, ch); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}

	var envelope struct {
		Summary RunSummary `json:"summary"`
	}
	if err := json.Unmarshal(buf.Bytes(), &envelope); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	s := envelope.Summary
	if s.TotalAlerts != 5 {
		t.Errorf("total = %d, want 5", s.TotalAlerts)
	}
	if s.ReachableAlerts != 2 {
		t.Errorf("reachable = %d, want 2", s.ReachableAlerts)
	}
	if s.UnreachableAlerts != 2 {
		t.Errorf("unreachable = %d, want 2", s.UnreachableAlerts)
	}
	if s.IndeterminateAlerts != 1 {
		t.Errorf("indeterminate = %d, want 1", s.IndeterminateAlerts)
	}
	// 2 unreachable / 5 total = 40%
	if s.ReductionPercentage != 40.0 {
		t.Errorf("reduction = %f, want 40.0", s.ReductionPercentage)
	}
}

func TestWriteJSON_PrefilledFieldsPreserved(t *testing.T) {
	ch := make(chan matcher.MatchResult, 1)
	ch <- makeTestResult(matcher.Reachable)
	close(ch)

	var buf bytes.Buffer
	meta := RunMeta{ToolName: "t", Version: "1", RunID: "r", Timestamp: "2026-01-01T00:00:00Z"}
	summary := RunSummary{
		UniqueAdvisories:     42,
		ReposAnalyzed:        100,
		TotalDurationSeconds: 12.5,
		LLMCallsMade:         10,
		LLMCallsCached:       7,
		SymbolCacheHitRate:   0.85,
	}

	if err := WriteJSON(context.Background(), &buf, meta, summary, ch); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}

	var envelope struct {
		Summary RunSummary `json:"summary"`
	}
	if err := json.Unmarshal(buf.Bytes(), &envelope); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	s := envelope.Summary
	if s.UniqueAdvisories != 42 {
		t.Errorf("unique_advisories = %d, want 42", s.UniqueAdvisories)
	}
	if s.ReposAnalyzed != 100 {
		t.Errorf("repos_analyzed = %d, want 100", s.ReposAnalyzed)
	}
	if s.TotalDurationSeconds != 12.5 {
		t.Errorf("total_duration_seconds = %f, want 12.5", s.TotalDurationSeconds)
	}
	if s.LLMCallsMade != 10 {
		t.Errorf("llm_calls_made = %d, want 10", s.LLMCallsMade)
	}
	if s.LLMCallsCached != 7 {
		t.Errorf("llm_calls_cached = %d, want 7", s.LLMCallsCached)
	}
	if s.SymbolCacheHitRate != 0.85 {
		t.Errorf("symbol_cache_hit_rate = %f, want 0.85", s.SymbolCacheHitRate)
	}
}

func TestWriteJSON_ContextCancellation(t *testing.T) {
	ch := make(chan matcher.MatchResult) // unbuffered, will block
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	var buf bytes.Buffer
	meta := RunMeta{ToolName: "t", Version: "1", RunID: "r", Timestamp: "2026-01-01T00:00:00Z"}

	err := WriteJSON(ctx, &buf, meta, RunSummary{}, ch)
	if err == nil {
		t.Fatal("expected error from cancelled context, got nil")
	}
}

func TestWriteJSONSlice_MatchesStreaming(t *testing.T) {
	results := []matcher.MatchResult{
		makeTestResult(matcher.Reachable),
		makeTestResult(matcher.Unreachable),
	}
	meta := RunMeta{ToolName: "t", Version: "1", RunID: "r", Timestamp: "2026-01-01T00:00:00Z"}
	summary := RunSummary{UniqueAdvisories: 3}

	// Streaming path
	ch := make(chan matcher.MatchResult, 2)
	ch <- results[0]
	ch <- results[1]
	close(ch)

	var streamBuf bytes.Buffer
	if err := WriteJSON(context.Background(), &streamBuf, meta, summary, ch); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}

	// Slice path
	var sliceBuf bytes.Buffer
	if err := WriteJSONSlice(context.Background(), &sliceBuf, meta, summary, results); err != nil {
		t.Fatalf("WriteJSONSlice: %v", err)
	}

	// Parse both and compare summaries — exact byte comparison is fragile
	// due to json.Encoder adding a trailing newline per encode call.
	var streamEnv, sliceEnv struct {
		Summary RunSummary `json:"summary"`
	}
	if err := json.Unmarshal(streamBuf.Bytes(), &streamEnv); err != nil {
		t.Fatalf("stream parse: %v", err)
	}
	if err := json.Unmarshal(sliceBuf.Bytes(), &sliceEnv); err != nil {
		t.Fatalf("slice parse: %v", err)
	}
	if streamEnv.Summary != sliceEnv.Summary {
		t.Errorf("summaries differ:\nstream: %+v\nslice:  %+v", streamEnv.Summary, sliceEnv.Summary)
	}
}

func TestWriteJSON_ZeroDivisionReduction(t *testing.T) {
	ch := make(chan matcher.MatchResult)
	close(ch)

	var buf bytes.Buffer
	meta := RunMeta{ToolName: "t", Version: "1", RunID: "r", Timestamp: "2026-01-01T00:00:00Z"}

	if err := WriteJSON(context.Background(), &buf, meta, RunSummary{}, ch); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}

	var envelope struct {
		Summary RunSummary `json:"summary"`
	}
	if err := json.Unmarshal(buf.Bytes(), &envelope); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if envelope.Summary.ReductionPercentage != 0 {
		t.Errorf("reduction = %f, want 0 (no NaN)", envelope.Summary.ReductionPercentage)
	}
}
