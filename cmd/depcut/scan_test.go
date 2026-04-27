package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/FilippoBau/depcut/internal/github"
	"github.com/FilippoBau/depcut/internal/matcher"
	"github.com/FilippoBau/depcut/internal/output"
)

func TestNewScanCmd_HidesUnsupportedFlags(t *testing.T) {
	cmd := newScanCmd()

	if got := cmd.Flags().Lookup("org"); got != nil {
		t.Fatalf("unexpected org flag: %+v", got)
	}
	if got := cmd.Flags().Lookup("workers"); got != nil {
		t.Fatalf("unexpected workers flag: %+v", got)
	}
	if got := cmd.Flags().Lookup("repo"); got == nil {
		t.Fatal("expected repo flag to be present")
	}
}

func TestValidateScanFlags_RequiresRepo(t *testing.T) {
	_, _, err := validateScanFlags(&scanFlags{token: "ghp_test"})
	if err == nil {
		t.Fatal("expected missing repo error, got nil")
	}
	if !strings.Contains(err.Error(), "--repo is required") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateScanFlags_RequiresOwnerNameFormat(t *testing.T) {
	_, _, err := validateScanFlags(&scanFlags{repo: "owner-only", token: "ghp_test"})
	if err == nil {
		t.Fatal("expected invalid repo format error, got nil")
	}
	if !strings.Contains(err.Error(), "owner/name") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestEmitJSON_DryRunSuppressesStdout(t *testing.T) {
	var stdout bytes.Buffer
	flags := &scanFlags{dryRun: true}

	err := emitJSON(context.Background(), flags, &stdout, output.RunMeta{}, output.RunSummary{}, []matcher.MatchResult{
		{GHSAID: "GHSA-1234", Package: "pkg"},
	})
	if err != nil {
		t.Fatalf("emitJSON: %v", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected no stdout output in dry-run, got %q", stdout.String())
	}
}

func TestEmitJSON_DefaultWritesStdout(t *testing.T) {
	var stdout bytes.Buffer
	flags := &scanFlags{}
	results := []matcher.MatchResult{{
		AlertNumber: 1,
		Repository:  "org/repo",
		GHSAID:      "GHSA-1111-2222-3333",
		Package:     "tough-cookie",
		Severity:    github.SeverityHigh,
		State:       matcher.Reachable,
		MatchLevel:  matcher.L1NamedImport,
		Confidence:  matcher.ConfidenceHigh,
	}}

	err := emitJSON(context.Background(), flags, &stdout, output.RunMeta{
		ToolName:  "depcut",
		Version:   "0.1.0",
		RunID:     "run-1",
		Timestamp: "2026-04-18T00:00:00Z",
	}, output.RunSummary{}, results)
	if err != nil {
		t.Fatalf("emitJSON: %v", err)
	}

	var envelope struct {
		Results []matcher.MatchResult `json:"results"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if len(envelope.Results) != 1 {
		t.Fatalf("results count = %d, want 1", len(envelope.Results))
	}
}

func TestPrintSummaryReport_UsesCompactRowsForAllStates(t *testing.T) {
	var buf bytes.Buffer
	summary := matcher.RepoMatchSummary{
		Results: []matcher.MatchResult{
			{
				GHSAID:       "GHSA-1111-2222-3333",
				Package:      "axios",
				Severity:     github.SeverityHigh,
				State:        matcher.Reachable,
				MatchLevel:   matcher.L2NamespaceMember,
				Confidence:   matcher.ConfidenceMedium,
				ManifestPath: "apps/api/package-lock.json",
				Evidence: []matcher.Evidence{
					{
						FoundInFile: "src/http.js",
						Line:        1,
						MatchLevel:  matcher.L5PackageImported,
						SymbolChain: "axios imported via require_namespace",
					},
					{
						FoundInFile: "src/http.js",
						Line:        9,
						MatchLevel:  matcher.L2NamespaceMember,
						SymbolChain: "axios -> * as axios -> axios.get (confirmed in src/http.js)",
					},
				},
			},
			{
				GHSAID:          "GHSA-4444-5555-6666",
				Package:         "qs",
				Severity:        github.SeverityMedium,
				State:           matcher.Indeterminate,
				MatchLevel:      matcher.L5PackageImported,
				Confidence:      matcher.ConfidenceLow,
				TransitiveChain: []string{"express", "qs"},
			},
			{
				GHSAID:       "GHSA-7777-8888-9999",
				Package:      "lodash",
				Severity:     github.SeverityLow,
				State:        matcher.Unreachable,
				MatchLevel:   matcher.LevelNone,
				Confidence:   matcher.ConfidenceLow,
				ManifestPath: "apps/web/package-lock.json",
			},
		},
		ReachableCount:     1,
		IndeterminateCount: 1,
		UnreachableCount:   1,
	}

	printSummaryReport(&buf, summary)
	out := buf.String()

	for _, want := range []string{
		"REACHABLE (1):",
		"GHSA-1111-2222-3333",
		"axios",
		"INDETERMINATE (1):",
		"GHSA-4444-5555-6666",
		"qs",
		"UNREACHABLE (1):",
		"GHSA-7777-8888-9999",
		"lodash",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("summary missing %q:\n%s", want, out)
		}
	}

	for _, unwanted := range []string{
		"L2_namespace_member",
		"src/http.js:10 - axios -> * as axios -> axios.get (confirmed in src/http.js) (+1 more)",
		"manifest: apps/api/package-lock.json",
		"manifest: apps/web/package-lock.json",
		"via express -> qs",
		"L5_package_imported    low",
	} {
		if strings.Contains(out, unwanted) {
			t.Fatalf("summary unexpectedly contains %q:\n%s", unwanted, out)
		}
	}
}
