package output

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/FilippoBau/depcut/internal/github"
	"github.com/FilippoBau/depcut/internal/matcher"
)

func parseSARIF(t *testing.T, data []byte) sarifLog {
	t.Helper()
	var log sarifLog
	if err := json.Unmarshal(data, &log); err != nil {
		t.Fatalf("invalid SARIF JSON: %v\nraw: %s", err, string(data))
	}
	return log
}

func makeSARIFResult(state matcher.ReachabilityState, severity github.Severity, ghsa string) matcher.MatchResult {
	r := matcher.MatchResult{
		AlertNumber: 1,
		Repository:  "org/repo",
		GHSAID:      ghsa,
		Package:     "tough-cookie",
		Severity:    severity,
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

func TestWriteSARIF_ValidStructure(t *testing.T) {
	results := []matcher.MatchResult{
		makeSARIFResult(matcher.Reachable, github.SeverityHigh, "GHSA-1111-2222-3333"),
	}

	var buf bytes.Buffer
	meta := RunMeta{ToolName: "depcut", Version: "0.1.0", RunID: "test", Timestamp: "2026-01-01T00:00:00Z"}

	if err := WriteSARIF(&buf, meta, results); err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}

	log := parseSARIF(t, buf.Bytes())

	if log.Version != "2.1.0" {
		t.Errorf("version = %q, want 2.1.0", log.Version)
	}
	if log.Schema != sarifSchema {
		t.Errorf("schema = %q, want %q", log.Schema, sarifSchema)
	}
	if len(log.Runs) != 1 {
		t.Fatalf("runs count = %d, want 1", len(log.Runs))
	}
	if log.Runs[0].Tool.Driver.Name != "depcut" {
		t.Errorf("driver name = %q, want depcut", log.Runs[0].Tool.Driver.Name)
	}
	if log.Runs[0].Tool.Driver.Version != "0.1.0" {
		t.Errorf("driver version = %q, want 0.1.0", log.Runs[0].Tool.Driver.Version)
	}
}

func TestWriteSARIF_ExcludesUnreachable(t *testing.T) {
	results := []matcher.MatchResult{
		makeSARIFResult(matcher.Reachable, github.SeverityHigh, "GHSA-1111-2222-3333"),
		makeSARIFResult(matcher.Unreachable, github.SeverityHigh, "GHSA-4444-5555-6666"),
		makeSARIFResult(matcher.Indeterminate, github.SeverityMedium, "GHSA-7777-8888-9999"),
	}

	var buf bytes.Buffer
	meta := RunMeta{ToolName: "t", Version: "1", RunID: "r", Timestamp: "2026-01-01T00:00:00Z"}

	if err := WriteSARIF(&buf, meta, results); err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}

	log := parseSARIF(t, buf.Bytes())
	run := log.Runs[0]

	if len(run.Results) != 2 {
		t.Fatalf("results count = %d, want 2 (UNREACHABLE excluded)", len(run.Results))
	}
	for _, r := range run.Results {
		state := r.Properties["state"].(string)
		if state == "UNREACHABLE" {
			t.Error("UNREACHABLE result found in SARIF output")
		}
	}
}

func TestWriteSARIF_RuleDeduplication(t *testing.T) {
	results := []matcher.MatchResult{
		makeSARIFResult(matcher.Reachable, github.SeverityHigh, "GHSA-1111-2222-3333"),
		makeSARIFResult(matcher.Reachable, github.SeverityHigh, "GHSA-1111-2222-3333"),
		makeSARIFResult(matcher.Reachable, github.SeverityMedium, "GHSA-4444-5555-6666"),
	}

	var buf bytes.Buffer
	meta := RunMeta{ToolName: "t", Version: "1", RunID: "r", Timestamp: "2026-01-01T00:00:00Z"}

	if err := WriteSARIF(&buf, meta, results); err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}

	log := parseSARIF(t, buf.Bytes())
	rules := log.Runs[0].Tool.Driver.Rules

	if len(rules) != 2 {
		t.Errorf("rules count = %d, want 2 (deduped by GHSA)", len(rules))
	}

	// Both results for GHSA-1111 should reference the same ruleIndex.
	for _, r := range log.Runs[0].Results {
		if r.RuleID == "GHSA-1111-2222-3333" && r.RuleIndex != 0 {
			t.Errorf("ruleIndex for GHSA-1111 = %d, want 0", r.RuleIndex)
		}
		if r.RuleID == "GHSA-4444-5555-6666" && r.RuleIndex != 1 {
			t.Errorf("ruleIndex for GHSA-4444 = %d, want 1", r.RuleIndex)
		}
	}
}

func TestWriteSARIF_LocationsFromEvidence(t *testing.T) {
	r := makeSARIFResult(matcher.Reachable, github.SeverityHigh, "GHSA-1111-2222-3333")
	r.Evidence = append(r.Evidence, matcher.Evidence{
		VulnerableSymbol: "Cookie",
		FoundInFile:      "src/utils.js",
		Line:             19,
		Column:           4,
		MatchLevel:       matcher.L1NamedImport,
		SymbolChain:      "tough-cookie -> Cookie",
	})

	var buf bytes.Buffer
	meta := RunMeta{ToolName: "t", Version: "1", RunID: "r", Timestamp: "2026-01-01T00:00:00Z"}

	if err := WriteSARIF(&buf, meta, []matcher.MatchResult{r}); err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}

	log := parseSARIF(t, buf.Bytes())
	locs := log.Runs[0].Results[0].Locations

	if len(locs) != 2 {
		t.Fatalf("locations count = %d, want 2", len(locs))
	}

	// tree-sitter line 9 → SARIF line 10
	if locs[0].PhysicalLocation.Region.StartLine != 10 {
		t.Errorf("loc[0] startLine = %d, want 10 (0-indexed 9 + 1)", locs[0].PhysicalLocation.Region.StartLine)
	}
	if locs[0].PhysicalLocation.ArtifactLocation.URI != "src/auth.js" {
		t.Errorf("loc[0] uri = %q, want src/auth.js", locs[0].PhysicalLocation.ArtifactLocation.URI)
	}

	// tree-sitter line 19 → SARIF line 20
	if locs[1].PhysicalLocation.Region.StartLine != 20 {
		t.Errorf("loc[1] startLine = %d, want 20 (0-indexed 19 + 1)", locs[1].PhysicalLocation.Region.StartLine)
	}
}

func TestWriteSARIF_NoEvidenceSyntheticLocation(t *testing.T) {
	r := makeSARIFResult(matcher.Indeterminate, github.SeverityMedium, "GHSA-1111-2222-3333")
	r.Evidence = nil

	var buf bytes.Buffer
	meta := RunMeta{ToolName: "t", Version: "1", RunID: "r", Timestamp: "2026-01-01T00:00:00Z"}

	if err := WriteSARIF(&buf, meta, []matcher.MatchResult{r}); err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}

	log := parseSARIF(t, buf.Bytes())
	locs := log.Runs[0].Results[0].Locations

	if len(locs) != 1 {
		t.Fatalf("locations count = %d, want 1 (synthetic)", len(locs))
	}
	if locs[0].PhysicalLocation.ArtifactLocation.URI != "org/repo" {
		t.Errorf("synthetic uri = %q, want org/repo", locs[0].PhysicalLocation.ArtifactLocation.URI)
	}
	if locs[0].PhysicalLocation.Region.StartLine != 1 {
		t.Errorf("synthetic startLine = %d, want 1", locs[0].PhysicalLocation.Region.StartLine)
	}
}

func TestWriteSARIF_SeverityMapping(t *testing.T) {
	tests := []struct {
		state    matcher.ReachabilityState
		severity github.Severity
		want     string
	}{
		{matcher.Reachable, github.SeverityCritical, "error"},
		{matcher.Reachable, github.SeverityHigh, "error"},
		{matcher.Reachable, github.SeverityMedium, "warning"},
		{matcher.Reachable, github.SeverityLow, "warning"},
		{matcher.Indeterminate, github.SeverityCritical, "note"},
		{matcher.Indeterminate, github.SeverityLow, "note"},
	}

	for _, tt := range tests {
		r := makeSARIFResult(tt.state, tt.severity, "GHSA-aaaa-bbbb-cccc")

		var buf bytes.Buffer
		meta := RunMeta{ToolName: "t", Version: "1", RunID: "r", Timestamp: "2026-01-01T00:00:00Z"}

		if err := WriteSARIF(&buf, meta, []matcher.MatchResult{r}); err != nil {
			t.Fatalf("WriteSARIF: %v", err)
		}

		log := parseSARIF(t, buf.Bytes())
		got := log.Runs[0].Results[0].Level
		if got != tt.want {
			t.Errorf("state=%s severity=%s: level = %q, want %q", tt.state, tt.severity, got, tt.want)
		}
	}
}

func TestWriteSARIF_ResultMessage(t *testing.T) {
	r := makeSARIFResult(matcher.Reachable, github.SeverityHigh, "GHSA-1111-2222-3333")

	var buf bytes.Buffer
	meta := RunMeta{ToolName: "t", Version: "1", RunID: "r", Timestamp: "2026-01-01T00:00:00Z"}

	if err := WriteSARIF(&buf, meta, []matcher.MatchResult{r}); err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}

	log := parseSARIF(t, buf.Bytes())
	msg := log.Runs[0].Results[0].Message.Text

	for _, want := range []string{"REACHABLE", "high", "tough-cookie", "GHSA-1111-2222-3333"} {
		if !contains(msg, want) {
			t.Errorf("message %q missing %q", msg, want)
		}
	}
}

func TestWriteSARIF_EmptyResults(t *testing.T) {
	var buf bytes.Buffer
	meta := RunMeta{ToolName: "depcut", Version: "0.1.0", RunID: "empty", Timestamp: "2026-01-01T00:00:00Z"}

	if err := WriteSARIF(&buf, meta, nil); err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}

	log := parseSARIF(t, buf.Bytes())
	if len(log.Runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(log.Runs))
	}
	if len(log.Runs[0].Results) != 0 {
		t.Errorf("results = %d, want 0", len(log.Runs[0].Results))
	}
	if len(log.Runs[0].Tool.Driver.Rules) != 0 {
		t.Errorf("rules = %d, want 0", len(log.Runs[0].Tool.Driver.Rules))
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && searchSubstr(s, substr)
}

func searchSubstr(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
