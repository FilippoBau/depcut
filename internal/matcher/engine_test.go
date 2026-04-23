package matcher

import (
	"testing"

	"github.com/FilippoBau/depcut/internal/cache"
	"github.com/FilippoBau/depcut/internal/extractor"
	"github.com/FilippoBau/depcut/internal/github"
	"github.com/FilippoBau/depcut/internal/indexer"
)

// noDepGraphs is a nil DepGraphIndex for tests that don't need a dep graph.
var noDepGraphs indexer.DepGraphIndex

// singleDepGraph wraps a *DepGraph into a DepGraphIndex keyed at root.
func singleDepGraph(dg *indexer.DepGraph) indexer.DepGraphIndex {
	return indexer.DepGraphIndex{".": dg}
}

// test helpers

func makeImport(pkg string, importType indexer.ImportType, symbols []string, alias string, memberAccesses map[string][]string) indexer.ImportRecord {
	return indexer.ImportRecord{
		Package:        pkg,
		File:           "src/app.ts",
		Line:           10,
		Column:         0,
		ImportType:     importType,
		Symbols:        symbols,
		Alias:          alias,
		MemberAccesses: memberAccesses,
		RawStatement:   "import ...",
	}
}

func makeAlert(ghsaID, pkg string) github.Alert {
	return github.Alert{
		Number:           1,
		State:            github.AlertStateOpen,
		Repository:       "org/repo",
		GHSAID:           ghsaID,
		Package:          pkg,
		InstalledVersion: "1.0.0",
		Severity:         github.SeverityHigh,
		Scope:            github.DependencyScopeRuntime,
		HTMLURL:          "https://github.com/org/repo/security/depcut/1",
	}
}

func makeExtraction(ghsaID, pkg string, symbols []string, source cache.ExtractionSource) *extractor.ExtractionResult {
	return &extractor.ExtractionResult{
		GHSAID:  ghsaID,
		Package: pkg,
		Symbols: symbols,
		Source:  source,
	}
}

// computeMatchLevel unit tests

func TestComputeMatchLevel_L1_NamedImportExact(t *testing.T) {
	imp := makeImport("tough-cookie", indexer.ImportTypeNamed, []string{"Cookie"}, "", nil)
	got := computeMatchLevel(imp, "Cookie")
	if got != L1NamedImport {
		t.Errorf("expected L1, got %s", got)
	}
}

func TestComputeMatchLevel_L1_NamedImportDottedWithMember(t *testing.T) {
	imp := makeImport("tough-cookie", indexer.ImportTypeNamed, []string{"Cookie"}, "", map[string][]string{
		"Cookie": {"parse"},
	})
	got := computeMatchLevel(imp, "Cookie.parse")
	if got != L1NamedImport {
		t.Errorf("expected L1, got %s", got)
	}
}

func TestComputeMatchLevel_L1_Reexport(t *testing.T) {
	imp := makeImport("tough-cookie", indexer.ImportTypeReexport, []string{"Cookie"}, "", nil)
	got := computeMatchLevel(imp, "Cookie")
	if got != L1NamedImport {
		t.Errorf("expected L1, got %s", got)
	}
}

func TestComputeMatchLevel_L2_NamespacePlusMember(t *testing.T) {
	imp := makeImport("lodash", indexer.ImportTypeNamespace, []string{"*"}, "_", map[string][]string{
		"_": {"merge"},
	})
	got := computeMatchLevel(imp, "merge")
	if got != L2NamespaceMember {
		t.Errorf("expected L2, got %s", got)
	}
}

func TestComputeMatchLevel_L2_RequireNamespacePlusMember(t *testing.T) {
	imp := makeImport("lodash", indexer.ImportTypeRequireNamespace, []string{"*"}, "_", map[string][]string{
		"_": {"get"},
	})
	got := computeMatchLevel(imp, "get")
	if got != L2NamespaceMember {
		t.Errorf("expected L2, got %s", got)
	}
}

func TestComputeMatchLevel_L2_DefaultPlusMember(t *testing.T) {
	imp := makeImport("tough-cookie", indexer.ImportTypeDefault, []string{"default"}, "tough", map[string][]string{
		"tough": {"Cookie"},
	})
	got := computeMatchLevel(imp, "Cookie")
	if got != L2NamespaceMember {
		t.Errorf("expected L2, got %s", got)
	}
}

func TestComputeMatchLevel_L3_NamedImportDottedNoMember(t *testing.T) {
	imp := makeImport("tough-cookie", indexer.ImportTypeNamed, []string{"Cookie"}, "", nil)
	got := computeMatchLevel(imp, "Cookie.parse")
	if got != L3ImportNoMember {
		t.Errorf("expected L3, got %s", got)
	}
}

func TestComputeMatchLevel_L4_RequireDestructuredExact(t *testing.T) {
	imp := makeImport("tough-cookie", indexer.ImportTypeRequireDestructured, []string{"Cookie"}, "", nil)
	got := computeMatchLevel(imp, "Cookie")
	if got != L4RequireDestructured {
		t.Errorf("expected L4, got %s", got)
	}
}

func TestComputeMatchLevel_L4_RequireDestructuredDottedWithMember(t *testing.T) {
	imp := makeImport("tough-cookie", indexer.ImportTypeRequireDestructured, []string{"Cookie"}, "", map[string][]string{
		"Cookie": {"parse"},
	})
	got := computeMatchLevel(imp, "Cookie.parse")
	if got != L4RequireDestructured {
		t.Errorf("expected L4, got %s", got)
	}
}

func TestComputeMatchLevel_L5_WildcardSymbol(t *testing.T) {
	imp := makeImport("lodash", indexer.ImportTypeNamed, []string{"merge"}, "", nil)
	got := computeMatchLevel(imp, "*")
	if got != L5PackageImported {
		t.Errorf("expected L5, got %s", got)
	}
}

func TestComputeMatchLevel_L5_NamespaceNoMember(t *testing.T) {
	imp := makeImport("lodash", indexer.ImportTypeNamespace, []string{"*"}, "_", nil)
	got := computeMatchLevel(imp, "merge")
	if got != L5PackageImported {
		t.Errorf("expected L5, got %s", got)
	}
}

func TestComputeMatchLevel_L5_DynamicImport(t *testing.T) {
	imp := makeImport("lodash", indexer.ImportTypeDynamic, nil, "", nil)
	got := computeMatchLevel(imp, "merge")
	if got != L5PackageImported {
		t.Errorf("expected L5, got %s", got)
	}
}

func TestComputeMatchLevel_L5_DefaultNoMember(t *testing.T) {
	imp := makeImport("tough-cookie", indexer.ImportTypeDefault, []string{"default"}, "tough", nil)
	got := computeMatchLevel(imp, "Cookie")
	if got != L5PackageImported {
		t.Errorf("expected L5, got %s", got)
	}
}

func TestComputeMatchLevel_None_NamedWrongSymbol(t *testing.T) {
	imp := makeImport("tough-cookie", indexer.ImportTypeNamed, []string{"Jar"}, "", nil)
	got := computeMatchLevel(imp, "Cookie")
	if got != LevelNone {
		t.Errorf("expected NONE, got %s", got)
	}
}

func TestComputeMatchLevel_None_RequireDestructuredWrongSymbol(t *testing.T) {
	imp := makeImport("tough-cookie", indexer.ImportTypeRequireDestructured, []string{"Jar"}, "", nil)
	got := computeMatchLevel(imp, "Cookie")
	if got != LevelNone {
		t.Errorf("expected NONE, got %s", got)
	}
}

func TestComputeMatchLevel_L3_RequireDestructuredDottedNoMember(t *testing.T) {
	imp := makeImport("tough-cookie", indexer.ImportTypeRequireDestructured, []string{"Cookie"}, "", nil)
	got := computeMatchLevel(imp, "Cookie.parse")
	if got != L3ImportNoMember {
		t.Errorf("expected L3, got %s", got)
	}
}

// Bug #10: compound symbols in namespace-style imports

func TestComputeMatchLevel_L2_NamespaceCompoundSymbol(t *testing.T) {
	// import * as jwt from "jsonwebtoken"; jwt.verify()
	// LLM returns "jwt.verify" → splitSymbol gives base="jwt", member="verify"
	// Should find "verify" in MemberAccesses["jwt"] → L2
	imp := makeImport("jsonwebtoken", indexer.ImportTypeNamespace, []string{"*"}, "jwt", map[string][]string{
		"jwt": {"verify", "sign"},
	})
	got := computeMatchLevel(imp, "jwt.verify")
	if got != L2NamespaceMember {
		t.Errorf("expected L2, got %s", got)
	}
}

func TestComputeMatchLevel_L2_DefaultCompoundSymbol(t *testing.T) {
	// import tough from "tough-cookie"; tough.Cookie()
	// LLM returns "tough.Cookie" → splitSymbol gives base="tough", member="Cookie"
	imp := makeImport("tough-cookie", indexer.ImportTypeDefault, []string{"default"}, "tough", map[string][]string{
		"tough": {"Cookie"},
	})
	got := computeMatchLevel(imp, "tough.Cookie")
	if got != L2NamespaceMember {
		t.Errorf("expected L2, got %s", got)
	}
}

func TestComputeMatchLevel_L2_RequireNamespaceCompoundSymbol(t *testing.T) {
	// const _ = require("lodash"); _.merge()
	// LLM returns "_.merge" → splitSymbol gives base="_", member="merge"
	imp := makeImport("lodash", indexer.ImportTypeRequireNamespace, []string{"*"}, "_", map[string][]string{
		"_": {"merge", "get"},
	})
	got := computeMatchLevel(imp, "_.merge")
	if got != L2NamespaceMember {
		t.Errorf("expected L2, got %s", got)
	}
}

func TestComputeMatchLevel_L3_CompoundMemberNotConfirmed(t *testing.T) {
	// Compound symbol where the member isn't in MemberAccesses.
	imp := makeImport("jsonwebtoken", indexer.ImportTypeNamespace, []string{"*"}, "jwt", map[string][]string{
		"jwt": {"sign"},
	})
	got := computeMatchLevel(imp, "jwt.verify")
	if got != L3ImportNoMember {
		t.Errorf("expected L3, got %s", got)
	}
}

// Bug #12: "default" symbol handling

func TestComputeMatchLevel_L2_DefaultSymbolDefaultImport(t *testing.T) {
	// import minimist from "minimist"; minimist(args)
	// LLM returns "default" → vulnerability is in the default export
	imp := makeImport("minimist", indexer.ImportTypeDefault, []string{"default"}, "minimist", nil)
	got := computeMatchLevel(imp, "default")
	if got != L2NamespaceMember {
		t.Errorf("expected L2, got %s", got)
	}
}

func TestComputeMatchLevel_L2_DefaultSymbolRequireNamespace(t *testing.T) {
	// const minimist = require("minimist"); minimist(args)
	imp := makeImport("minimist", indexer.ImportTypeRequireNamespace, []string{"*"}, "minimist", nil)
	got := computeMatchLevel(imp, "default")
	if got != L2NamespaceMember {
		t.Errorf("expected L2, got %s", got)
	}
}

func TestComputeMatchLevel_L2_DefaultSymbolNamespaceImport(t *testing.T) {
	// import * as minimist from "minimist"
	imp := makeImport("minimist", indexer.ImportTypeNamespace, []string{"*"}, "minimist", nil)
	got := computeMatchLevel(imp, "default")
	if got != L2NamespaceMember {
		t.Errorf("expected L2, got %s", got)
	}
}

func TestComputeMatchLevel_None_DefaultSymbolNamedImport(t *testing.T) {
	// import { parse } from "minimist" — named import doesn't use default export
	imp := makeImport("minimist", indexer.ImportTypeNamed, []string{"parse"}, "", nil)
	got := computeMatchLevel(imp, "default")
	if got != LevelNone {
		t.Errorf("expected NONE, got %s", got)
	}
}

func TestComputeMatchLevel_L5_DefaultSymbolDynamic(t *testing.T) {
	imp := makeImport("minimist", indexer.ImportTypeDynamic, nil, "", nil)
	got := computeMatchLevel(imp, "default")
	if got != L5PackageImported {
		t.Errorf("expected L5, got %s", got)
	}
}

// MatchRepo integration tests

func TestMatchRepo_ReachableDirectL1(t *testing.T) {
	alerts := []github.Alert{makeAlert("GHSA-1", "tough-cookie")}
	repoIndex := indexer.IndexResult{
		Imports: []indexer.ImportRecord{
			makeImport("tough-cookie", indexer.ImportTypeNamed, []string{"Cookie"}, "", nil),
		},
	}
	symbols := map[string]*extractor.ExtractionResult{
		"GHSA-1": makeExtraction("GHSA-1", "tough-cookie", []string{"Cookie"}, cache.SourceGHSAAPI),
	}

	summary := MatchRepo(alerts, repoIndex, noDepGraphs, symbols)

	if summary.ReachableCount != 1 {
		t.Fatalf("expected 1 reachable, got %d", summary.ReachableCount)
	}
	r := summary.Results[0]
	if r.State != Reachable {
		t.Errorf("expected REACHABLE, got %s", r.State)
	}
	if r.MatchLevel != L1NamedImport {
		t.Errorf("expected L1, got %s", r.MatchLevel)
	}
	if r.Confidence != ConfidenceHigh {
		t.Errorf("expected HIGH confidence, got %s", r.Confidence)
	}
}

func TestMatchRepo_ReachableDirectL2(t *testing.T) {
	alerts := []github.Alert{makeAlert("GHSA-1", "lodash")}
	repoIndex := indexer.IndexResult{
		Imports: []indexer.ImportRecord{
			makeImport("lodash", indexer.ImportTypeNamespace, []string{"*"}, "_", map[string][]string{
				"_": {"merge"},
			}),
		},
	}
	symbols := map[string]*extractor.ExtractionResult{
		"GHSA-1": makeExtraction("GHSA-1", "lodash", []string{"merge"}, cache.SourceLLM),
	}

	summary := MatchRepo(alerts, repoIndex, noDepGraphs, symbols)

	r := summary.Results[0]
	if r.State != Reachable {
		t.Errorf("expected REACHABLE, got %s", r.State)
	}
	if r.MatchLevel != L2NamespaceMember {
		t.Errorf("expected L2, got %s", r.MatchLevel)
	}
}

func TestMatchRepo_UnreachableNoImportNoDepGraph(t *testing.T) {
	alerts := []github.Alert{makeAlert("GHSA-1", "tough-cookie")}
	repoIndex := indexer.IndexResult{} // no imports
	depGraph := &indexer.DepGraph{
		Format:     indexer.LockfileNPM,
		DirectDeps: []string{"express"},
		Edges:      map[string][]string{"express": {"body-parser"}},
	}
	symbols := map[string]*extractor.ExtractionResult{
		"GHSA-1": makeExtraction("GHSA-1", "tough-cookie", []string{"Cookie"}, cache.SourceGHSAAPI),
	}

	summary := MatchRepo(alerts, repoIndex, singleDepGraph(depGraph), symbols)

	r := summary.Results[0]
	if r.State != Unreachable {
		t.Errorf("expected UNREACHABLE, got %s", r.State)
	}
	if summary.UnreachableCount != 1 {
		t.Errorf("expected 1 unreachable, got %d", summary.UnreachableCount)
	}
}

func TestMatchRepo_IndeterminatePackageImportedNoSymbolMatch(t *testing.T) {
	alerts := []github.Alert{makeAlert("GHSA-1", "tough-cookie")}
	repoIndex := indexer.IndexResult{
		Imports: []indexer.ImportRecord{
			// Package is imported but with a different symbol.
			makeImport("tough-cookie", indexer.ImportTypeNamed, []string{"Jar"}, "", nil),
		},
	}
	symbols := map[string]*extractor.ExtractionResult{
		"GHSA-1": makeExtraction("GHSA-1", "tough-cookie", []string{"Cookie"}, cache.SourceGHSAAPI),
	}

	summary := MatchRepo(alerts, repoIndex, noDepGraphs, symbols)

	r := summary.Results[0]
	if r.State != Indeterminate {
		t.Errorf("expected INDETERMINATE, got %s", r.State)
	}
}

func TestMatchRepo_IndeterminateDynamicImport(t *testing.T) {
	alerts := []github.Alert{makeAlert("GHSA-1", "lodash")}
	repoIndex := indexer.IndexResult{
		Imports: []indexer.ImportRecord{
			makeImport("lodash", indexer.ImportTypeDynamic, nil, "", nil),
		},
	}
	symbols := map[string]*extractor.ExtractionResult{
		"GHSA-1": makeExtraction("GHSA-1", "lodash", []string{"merge"}, cache.SourceGHSAAPI),
	}

	summary := MatchRepo(alerts, repoIndex, noDepGraphs, symbols)

	r := summary.Results[0]
	// Dynamic import matches at L5 → INDETERMINATE (can't confirm symbol).
	if r.State != Indeterminate {
		t.Errorf("expected INDETERMINATE, got %s", r.State)
	}
	if r.MatchLevel != L5PackageImported {
		t.Errorf("expected L5, got %s", r.MatchLevel)
	}
	if r.Confidence != ConfidenceLow {
		t.Errorf("expected LOW confidence, got %s", r.Confidence)
	}
}

func TestMatchRepo_IndeterminateMissingExtraction(t *testing.T) {
	alerts := []github.Alert{makeAlert("GHSA-1", "tough-cookie")}
	repoIndex := indexer.IndexResult{
		Imports: []indexer.ImportRecord{
			makeImport("tough-cookie", indexer.ImportTypeNamed, []string{"Cookie"}, "", nil),
		},
	}
	// No extraction result for this advisory.
	symbols := map[string]*extractor.ExtractionResult{}

	summary := MatchRepo(alerts, repoIndex, noDepGraphs, symbols)

	r := summary.Results[0]
	if r.State != Indeterminate {
		t.Errorf("expected INDETERMINATE, got %s", r.State)
	}
}

func TestMatchRepo_TransitiveReachable(t *testing.T) {
	alerts := []github.Alert{makeAlert("GHSA-1", "tough-cookie")}
	repoIndex := indexer.IndexResult{
		Imports: []indexer.ImportRecord{
			makeImport("request", indexer.ImportTypeNamed, []string{"request"}, "", nil),
		},
	}
	depGraph := &indexer.DepGraph{
		Format:     indexer.LockfileNPM,
		DirectDeps: []string{"request"},
		Edges:      map[string][]string{"request": {"tough-cookie"}},
	}
	symbols := map[string]*extractor.ExtractionResult{
		"GHSA-1": makeExtraction("GHSA-1", "tough-cookie", []string{"Cookie"}, cache.SourceGHSAAPI),
	}

	summary := MatchRepo(alerts, repoIndex, singleDepGraph(depGraph), symbols)

	r := summary.Results[0]
	// Transitive L5 → INDETERMINATE (can't confirm specific vulnerable symbol).
	if r.State != Indeterminate {
		t.Errorf("expected INDETERMINATE, got %s", r.State)
	}
	if !r.IsTransitive {
		t.Error("expected IsTransitive=true")
	}
	if len(r.TransitiveChain) != 2 || r.TransitiveChain[0] != "request" || r.TransitiveChain[1] != "tough-cookie" {
		t.Errorf("unexpected transitive chain: %v", r.TransitiveChain)
	}
	if r.MatchLevel != L5PackageImported {
		t.Errorf("expected L5 for transitive, got %s", r.MatchLevel)
	}
}

func TestMatchRepo_TransitiveUnreachable(t *testing.T) {
	alerts := []github.Alert{makeAlert("GHSA-1", "tough-cookie")}
	repoIndex := indexer.IndexResult{} // no imports at all
	depGraph := &indexer.DepGraph{
		Format:     indexer.LockfileNPM,
		DirectDeps: []string{"request"},
		Edges:      map[string][]string{"request": {"tough-cookie"}},
	}
	symbols := map[string]*extractor.ExtractionResult{
		"GHSA-1": makeExtraction("GHSA-1", "tough-cookie", []string{"Cookie"}, cache.SourceGHSAAPI),
	}

	summary := MatchRepo(alerts, repoIndex, singleDepGraph(depGraph), symbols)

	r := summary.Results[0]
	if r.State != Unreachable {
		t.Errorf("expected UNREACHABLE, got %s", r.State)
	}
	if !r.IsTransitive {
		t.Error("expected IsTransitive=true")
	}
}

func TestMatchRepo_TransitiveSingleElementChainNotTransitive(t *testing.T) {
	// When ResolveTransitiveChain returns [target] (length 1), the package is
	// a direct dep — IsTransitive should be false.
	alerts := []github.Alert{makeAlert("GHSA-1", "tough-cookie")}
	repoIndex := indexer.IndexResult{
		Imports: []indexer.ImportRecord{
			makeImport("tough-cookie", indexer.ImportTypeNamed, []string{"Cookie"}, "", nil),
		},
	}
	depGraph := &indexer.DepGraph{
		Format:     indexer.LockfileNPM,
		DirectDeps: []string{"tough-cookie"},
		Edges:      map[string][]string{},
	}
	symbols := map[string]*extractor.ExtractionResult{
		"GHSA-1": makeExtraction("GHSA-1", "tough-cookie", []string{"Cookie"}, cache.SourceGHSAAPI),
	}

	summary := MatchRepo(alerts, repoIndex, singleDepGraph(depGraph), symbols)

	r := summary.Results[0]
	// Direct import matches at L1, so this goes through matchDirectImports, not
	// resolveNoDirectImport. IsTransitive should be false.
	if r.IsTransitive {
		t.Error("expected IsTransitive=false for direct dep")
	}
	if r.State != Reachable {
		t.Errorf("expected REACHABLE, got %s", r.State)
	}
}

func TestMatchRepo_SingleElementChainNoDirectImport(t *testing.T) {
	// Package is in dep graph as direct dep (chain=[target]) but not imported
	// in code. resolveNoDirectImport gets a chain of length 1 → IsTransitive=false.
	alerts := []github.Alert{makeAlert("GHSA-1", "tough-cookie")}
	repoIndex := indexer.IndexResult{} // no imports
	depGraph := &indexer.DepGraph{
		Format:     indexer.LockfileNPM,
		DirectDeps: []string{"tough-cookie"},
		Edges:      map[string][]string{},
	}
	symbols := map[string]*extractor.ExtractionResult{
		"GHSA-1": makeExtraction("GHSA-1", "tough-cookie", []string{"Cookie"}, cache.SourceGHSAAPI),
	}

	summary := MatchRepo(alerts, repoIndex, singleDepGraph(depGraph), symbols)

	r := summary.Results[0]
	if r.IsTransitive {
		t.Error("expected IsTransitive=false for single-element chain")
	}
	if len(r.TransitiveChain) != 1 {
		t.Errorf("expected chain length 1, got %d", len(r.TransitiveChain))
	}
}

// Bug #17: BFS returns only one path — check ALL direct deps that reach target.

func TestMatchRepo_TransitiveMultiPathIndeterminate(t *testing.T) {
	// Two direct deps reach tough-cookie transitively.
	// "request" is NOT imported, "superagent" IS imported.
	// BFS might find the path through "request" first, but the result
	// must be INDETERMINATE because "superagent" is imported and reaches it.
	alerts := []github.Alert{makeAlert("GHSA-1", "tough-cookie")}
	repoIndex := indexer.IndexResult{
		Imports: []indexer.ImportRecord{
			makeImport("superagent", indexer.ImportTypeNamed, []string{"superagent"}, "", nil),
		},
	}
	depGraph := &indexer.DepGraph{
		Format:     indexer.LockfileNPM,
		DirectDeps: []string{"request", "superagent"},
		Edges: map[string][]string{
			"request":    {"tough-cookie"},
			"superagent": {"tough-cookie"},
		},
	}
	symbols := map[string]*extractor.ExtractionResult{
		"GHSA-1": makeExtraction("GHSA-1", "tough-cookie", []string{"Cookie"}, cache.SourceGHSAAPI),
	}

	summary := MatchRepo(alerts, repoIndex, singleDepGraph(depGraph), symbols)

	r := summary.Results[0]
	if r.State != Indeterminate {
		t.Errorf("expected INDETERMINATE (bug #17 fix), got %s", r.State)
	}
	if !r.IsTransitive {
		t.Error("expected IsTransitive=true")
	}
	if r.MatchLevel != L5PackageImported {
		t.Errorf("expected L5, got %s", r.MatchLevel)
	}
}

func TestMatchRepo_TransitiveSinglePathStillUnreachable(t *testing.T) {
	// Only "request" reaches tough-cookie, and "request" is NOT imported.
	// superagent IS imported but does NOT reach tough-cookie.
	// Result must stay UNREACHABLE.
	alerts := []github.Alert{makeAlert("GHSA-1", "tough-cookie")}
	repoIndex := indexer.IndexResult{
		Imports: []indexer.ImportRecord{
			makeImport("superagent", indexer.ImportTypeNamed, []string{"superagent"}, "", nil),
		},
	}
	depGraph := &indexer.DepGraph{
		Format:     indexer.LockfileNPM,
		DirectDeps: []string{"request", "superagent"},
		Edges: map[string][]string{
			"request": {"tough-cookie"},
			// superagent does NOT depend on tough-cookie
		},
	}
	symbols := map[string]*extractor.ExtractionResult{
		"GHSA-1": makeExtraction("GHSA-1", "tough-cookie", []string{"Cookie"}, cache.SourceGHSAAPI),
	}

	summary := MatchRepo(alerts, repoIndex, singleDepGraph(depGraph), symbols)

	r := summary.Results[0]
	if r.State != Unreachable {
		t.Errorf("expected UNREACHABLE, got %s", r.State)
	}
}

func TestMatchRepo_TransitiveNoDepGraph(t *testing.T) {
	alerts := []github.Alert{makeAlert("GHSA-1", "tough-cookie")}
	repoIndex := indexer.IndexResult{} // no imports
	// No dep graph available.
	symbols := map[string]*extractor.ExtractionResult{
		"GHSA-1": makeExtraction("GHSA-1", "tough-cookie", []string{"Cookie"}, cache.SourceGHSAAPI),
	}

	summary := MatchRepo(alerts, repoIndex, noDepGraphs, symbols)

	r := summary.Results[0]
	if r.State != Indeterminate {
		t.Errorf("expected INDETERMINATE, got %s", r.State)
	}
}

func TestMatchRepo_MultipleAlertsMixedResults(t *testing.T) {
	alerts := []github.Alert{
		makeAlert("GHSA-1", "tough-cookie"),
		makeAlert("GHSA-2", "lodash"),
	}
	repoIndex := indexer.IndexResult{
		Imports: []indexer.ImportRecord{
			makeImport("tough-cookie", indexer.ImportTypeNamed, []string{"Cookie"}, "", nil),
			// lodash not imported
		},
	}
	depGraph := &indexer.DepGraph{
		Format:     indexer.LockfileNPM,
		DirectDeps: []string{"tough-cookie"},
		Edges:      map[string][]string{},
	}
	symbols := map[string]*extractor.ExtractionResult{
		"GHSA-1": makeExtraction("GHSA-1", "tough-cookie", []string{"Cookie"}, cache.SourceGHSAAPI),
		"GHSA-2": makeExtraction("GHSA-2", "lodash", []string{"merge"}, cache.SourceGHSAAPI),
	}

	summary := MatchRepo(alerts, repoIndex, singleDepGraph(depGraph), symbols)

	if summary.ReachableCount != 1 {
		t.Errorf("expected 1 reachable, got %d", summary.ReachableCount)
	}
	if summary.UnreachableCount != 1 {
		t.Errorf("expected 1 unreachable, got %d", summary.UnreachableCount)
	}
}

func TestMatchRepo_MultipleImportsHighestConfidenceWins(t *testing.T) {
	alerts := []github.Alert{makeAlert("GHSA-1", "lodash")}
	repoIndex := indexer.IndexResult{
		Imports: []indexer.ImportRecord{
			// L5 match (dynamic import)
			makeImport("lodash", indexer.ImportTypeDynamic, nil, "", nil),
			// L2 match (namespace + member)
			makeImport("lodash", indexer.ImportTypeNamespace, []string{"*"}, "_", map[string][]string{
				"_": {"merge"},
			}),
		},
	}
	symbols := map[string]*extractor.ExtractionResult{
		"GHSA-1": makeExtraction("GHSA-1", "lodash", []string{"merge"}, cache.SourceGHSAAPI),
	}

	summary := MatchRepo(alerts, repoIndex, noDepGraphs, symbols)

	r := summary.Results[0]
	if r.State != Reachable {
		t.Errorf("expected REACHABLE, got %s", r.State)
	}
	if r.Confidence != ConfidenceHigh {
		t.Errorf("expected HIGH confidence (best match wins), got %s", r.Confidence)
	}
}

func TestMatchRepo_WildcardVulnSymbol(t *testing.T) {
	alerts := []github.Alert{makeAlert("GHSA-1", "lodash")}
	repoIndex := indexer.IndexResult{
		Imports: []indexer.ImportRecord{
			makeImport("lodash", indexer.ImportTypeNamed, []string{"get"}, "", nil),
		},
	}
	symbols := map[string]*extractor.ExtractionResult{
		"GHSA-1": makeExtraction("GHSA-1", "lodash", []string{"*"}, cache.SourceLLM),
	}

	summary := MatchRepo(alerts, repoIndex, noDepGraphs, symbols)

	r := summary.Results[0]
	// Wildcard symbol matches at L5 → INDETERMINATE (can't confirm symbol).
	if r.State != Indeterminate {
		t.Errorf("expected INDETERMINATE, got %s", r.State)
	}
	if r.MatchLevel != L5PackageImported {
		t.Errorf("expected L5 for wildcard, got %s", r.MatchLevel)
	}
}

func TestMatchRepo_EmptyRepo(t *testing.T) {
	alerts := []github.Alert{makeAlert("GHSA-1", "tough-cookie")}
	repoIndex := indexer.IndexResult{}
	depGraph := &indexer.DepGraph{
		Format:     indexer.LockfileNPM,
		DirectDeps: []string{},
		Edges:      map[string][]string{},
	}
	symbols := map[string]*extractor.ExtractionResult{
		"GHSA-1": makeExtraction("GHSA-1", "tough-cookie", []string{"Cookie"}, cache.SourceGHSAAPI),
	}

	summary := MatchRepo(alerts, repoIndex, singleDepGraph(depGraph), symbols)

	r := summary.Results[0]
	if r.State != Unreachable {
		t.Errorf("expected UNREACHABLE for empty repo, got %s", r.State)
	}
}

func TestMatchRepo_SideEffectImport(t *testing.T) {
	// Side-effect import: no symbols imported, just `import 'tough-cookie'`.
	alerts := []github.Alert{makeAlert("GHSA-1", "tough-cookie")}
	repoIndex := indexer.IndexResult{
		Imports: []indexer.ImportRecord{
			makeImport("tough-cookie", indexer.ImportTypeNamed, []string{}, "", nil),
		},
	}
	symbols := map[string]*extractor.ExtractionResult{
		"GHSA-1": makeExtraction("GHSA-1", "tough-cookie", []string{"Cookie"}, cache.SourceGHSAAPI),
	}

	summary := MatchRepo(alerts, repoIndex, noDepGraphs, symbols)

	r := summary.Results[0]
	// Named import with empty symbols won't match "Cookie", so INDETERMINATE.
	if r.State != Indeterminate {
		t.Errorf("expected INDETERMINATE for side-effect import, got %s", r.State)
	}
}

func TestMatchRepo_LLMSourceReducesConfidence(t *testing.T) {
	alerts := []github.Alert{makeAlert("GHSA-1", "tough-cookie")}
	repoIndex := indexer.IndexResult{
		Imports: []indexer.ImportRecord{
			makeImport("tough-cookie", indexer.ImportTypeNamed, []string{"Cookie"}, "", nil),
		},
	}
	symbols := map[string]*extractor.ExtractionResult{
		"GHSA-1": makeExtraction("GHSA-1", "tough-cookie", []string{"Cookie"}, cache.SourceLLM),
	}

	summary := MatchRepo(alerts, repoIndex, noDepGraphs, symbols)

	r := summary.Results[0]
	if r.State != Reachable {
		t.Errorf("expected REACHABLE, got %s", r.State)
	}
	// L1 = HIGH confidence, but LLM source = MEDIUM → minConfidence = MEDIUM.
	if r.Confidence != ConfidenceMedium {
		t.Errorf("expected MEDIUM confidence (LLM caps it), got %s", r.Confidence)
	}
}

// Evidence builder tests

func TestBuildEvidence_L1_Chain(t *testing.T) {
	imp := makeImport("tough-cookie", indexer.ImportTypeNamed, []string{"Cookie"}, "", nil)
	ev := buildEvidence(imp, "Cookie", L1NamedImport)

	expected := "tough-cookie -> Cookie"
	if ev.SymbolChain != expected {
		t.Errorf("expected chain %q, got %q", expected, ev.SymbolChain)
	}
	if ev.VulnerableSymbol != "Cookie" {
		t.Errorf("expected VulnerableSymbol=Cookie, got %s", ev.VulnerableSymbol)
	}
	if ev.FoundInFile != "src/app.ts" {
		t.Errorf("expected FoundInFile=src/app.ts, got %s", ev.FoundInFile)
	}
	if ev.ImportType != indexer.ImportTypeNamed {
		t.Errorf("expected ImportType=named_import, got %s", ev.ImportType)
	}
}

func TestBuildEvidence_L1_DottedChain(t *testing.T) {
	imp := makeImport("tough-cookie", indexer.ImportTypeNamed, []string{"Cookie"}, "", map[string][]string{
		"Cookie": {"parse"},
	})
	ev := buildEvidence(imp, "Cookie.parse", L1NamedImport)

	expected := "tough-cookie -> Cookie.parse (confirmed in src/app.ts)"
	if ev.SymbolChain != expected {
		t.Errorf("expected chain %q, got %q", expected, ev.SymbolChain)
	}
}

func TestBuildEvidence_L2_Chain(t *testing.T) {
	imp := makeImport("lodash", indexer.ImportTypeNamespace, []string{"*"}, "_", map[string][]string{
		"_": {"merge"},
	})
	ev := buildEvidence(imp, "merge", L2NamespaceMember)

	expected := "lodash -> * as _ -> _.merge (confirmed in src/app.ts)"
	if ev.SymbolChain != expected {
		t.Errorf("expected chain %q, got %q", expected, ev.SymbolChain)
	}
}

func TestBuildEvidence_L3_Chain(t *testing.T) {
	imp := makeImport("tough-cookie", indexer.ImportTypeNamed, []string{"Cookie"}, "", nil)
	ev := buildEvidence(imp, "Cookie.parse", L3ImportNoMember)

	expected := "tough-cookie -> Cookie (member .parse not confirmed)"
	if ev.SymbolChain != expected {
		t.Errorf("expected chain %q, got %q", expected, ev.SymbolChain)
	}
}

func TestBuildEvidence_L4_Chain(t *testing.T) {
	imp := makeImport("tough-cookie", indexer.ImportTypeRequireDestructured, []string{"Cookie"}, "", nil)
	ev := buildEvidence(imp, "Cookie", L4RequireDestructured)

	expected := "tough-cookie -> Cookie"
	if ev.SymbolChain != expected {
		t.Errorf("expected chain %q, got %q", expected, ev.SymbolChain)
	}
}

func TestBuildEvidence_L5_Chain(t *testing.T) {
	imp := makeImport("lodash", indexer.ImportTypeDynamic, nil, "", nil)
	ev := buildEvidence(imp, "merge", L5PackageImported)

	expected := "lodash imported via dynamic_import"
	if ev.SymbolChain != expected {
		t.Errorf("expected chain %q, got %q", expected, ev.SymbolChain)
	}
}

// Helper function tests

func TestSplitSymbol(t *testing.T) {
	tests := []struct {
		input  string
		base   string
		member string
	}{
		{"Cookie", "Cookie", ""},
		{"Cookie.parse", "Cookie", "parse"},
		{"a.b.c", "a", "b.c"},
	}
	for _, tc := range tests {
		b, m := splitSymbol(tc.input)
		if b != tc.base || m != tc.member {
			t.Errorf("splitSymbol(%q) = (%q, %q), want (%q, %q)", tc.input, b, m, tc.base, tc.member)
		}
	}
}

func TestLevelConfidence(t *testing.T) {
	tests := []struct {
		level MatchLevel
		want  Confidence
	}{
		{L1NamedImport, ConfidenceHigh},
		{L2NamespaceMember, ConfidenceHigh},
		{L3ImportNoMember, ConfidenceMedium},
		{L4RequireDestructured, ConfidenceHigh},
		{L5PackageImported, ConfidenceLow},
		{LevelNone, ConfidenceLow},
	}
	for _, tc := range tests {
		got := levelConfidence(tc.level)
		if got != tc.want {
			t.Errorf("levelConfidence(%s) = %s, want %s", tc.level, got, tc.want)
		}
	}
}

func TestMinConfidence(t *testing.T) {
	if minConfidence(ConfidenceHigh, ConfidenceMedium) != ConfidenceMedium {
		t.Error("expected MEDIUM")
	}
	if minConfidence(ConfidenceLow, ConfidenceHigh) != ConfidenceLow {
		t.Error("expected LOW")
	}
	if minConfidence(ConfidenceHigh, ConfidenceHigh) != ConfidenceHigh {
		t.Error("expected HIGH")
	}
}

func TestBestMatch(t *testing.T) {
	matches := []MatchResult{
		{Confidence: ConfidenceLow, MatchLevel: L5PackageImported},
		{Confidence: ConfidenceHigh, MatchLevel: L1NamedImport},
		{Confidence: ConfidenceMedium, MatchLevel: L3ImportNoMember},
	}
	best := bestMatch(matches)
	if best.Confidence != ConfidenceHigh {
		t.Errorf("expected HIGH, got %s", best.Confidence)
	}
}

func TestBestMatch_Empty(t *testing.T) {
	best := bestMatch(nil)
	if best.Confidence != "" {
		t.Errorf("expected empty MatchResult, got confidence=%s", best.Confidence)
	}
}

// Monorepo tests

func TestMatchRepo_MonorepoMultipleDepGraphs(t *testing.T) {
	// Two alerts from different sub-packages with different lockfiles.
	alert1 := makeAlert("GHSA-1", "tough-cookie")
	alert1.ManifestPath = "serviceA/package-lock.json"

	alert2 := makeAlert("GHSA-2", "lodash")
	alert2.ManifestPath = "serviceB/package-lock.json"

	alerts := []github.Alert{alert1, alert2}

	repoIndex := indexer.IndexResult{} // no imports — testing dep graph resolution

	depGraphs := indexer.DepGraphIndex{
		"serviceA": {
			Format:     indexer.LockfileNPM,
			DirectDeps: []string{"express"},
			Edges:      map[string][]string{"express": {"tough-cookie"}},
		},
		// serviceB has no graph for lodash → INDETERMINATE
	}

	symbols := map[string]*extractor.ExtractionResult{
		"GHSA-1": makeExtraction("GHSA-1", "tough-cookie", []string{"Cookie"}, cache.SourceGHSAAPI),
		"GHSA-2": makeExtraction("GHSA-2", "lodash", []string{"merge"}, cache.SourceGHSAAPI),
	}

	summary := MatchRepo(alerts, repoIndex, depGraphs, symbols)

	// Alert 1: tough-cookie is transitive via express in serviceA → UNREACHABLE
	// (express is not imported).
	r1 := summary.Results[0]
	if r1.State != Unreachable {
		t.Errorf("alert 1: expected UNREACHABLE, got %s", r1.State)
	}

	// Alert 2: no dep graph for serviceB → INDETERMINATE.
	r2 := summary.Results[1]
	if r2.State != Indeterminate {
		t.Errorf("alert 2: expected INDETERMINATE, got %s", r2.State)
	}
}

func TestDepGraphIndex_ForAlert(t *testing.T) {
	idx := indexer.DepGraphIndex{
		".":        {Format: indexer.LockfileNPM, DirectDeps: []string{"root-dep"}},
		"serviceA": {Format: indexer.LockfileNPM, DirectDeps: []string{"svc-dep"}},
	}

	// Root manifest path.
	dg := idx.ForAlert("package-lock.json")
	if dg == nil || dg.DirectDeps[0] != "root-dep" {
		t.Errorf("root lookup failed: %v", dg)
	}

	// Sub-package manifest path.
	dg = idx.ForAlert("serviceA/package-lock.json")
	if dg == nil || dg.DirectDeps[0] != "svc-dep" {
		t.Errorf("serviceA lookup failed: %v", dg)
	}

	// Missing sub-package.
	dg = idx.ForAlert("unknown/package-lock.json")
	if dg != nil {
		t.Errorf("expected nil for unknown, got %v", dg)
	}

	// Empty manifest path falls back to root.
	dg = idx.ForAlert("")
	if dg == nil || dg.DirectDeps[0] != "root-dep" {
		t.Errorf("empty manifest lookup failed: %v", dg)
	}

	// Nil index.
	var nilIdx indexer.DepGraphIndex
	dg = nilIdx.ForAlert("package-lock.json")
	if dg != nil {
		t.Errorf("expected nil for nil index, got %v", dg)
	}
}

// Bug #13: multi-package advisory must use alert.Package, not extraction.Package.
func TestMatchRepo_MultiPackageAdvisory(t *testing.T) {
	ghsa := "GHSA-xxxx-yyyy-zzzz"

	// Extraction was keyed under "lodash" (first package seen during dedup).
	symbols := map[string]*extractor.ExtractionResult{
		ghsa: makeExtraction(ghsa, "lodash", []string{"merge"}, cache.SourceLLM),
	}

	// Import exists for lodash-es only, not lodash.
	imports := []indexer.ImportRecord{
		makeImport("lodash-es", indexer.ImportTypeNamed, []string{"merge"}, "", nil),
	}

	alerts := []github.Alert{
		{Number: 1, Repository: "org/repo", GHSAID: ghsa, Package: "lodash", Severity: github.SeverityHigh, ManifestPath: "package-lock.json"},
		{Number: 2, Repository: "org/repo", GHSAID: ghsa, Package: "lodash-es", Severity: github.SeverityHigh, ManifestPath: "package-lock.json"},
	}

	dg := &indexer.DepGraph{DirectDeps: []string{"lodash-es"}}
	depGraphs := singleDepGraph(dg)

	summary := MatchRepo(alerts, indexer.IndexResult{Imports: imports}, depGraphs, symbols)

	if len(summary.Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(summary.Results))
	}

	// lodash alert: not imported → UNREACHABLE (package not in dep tree).
	r0 := summary.Results[0]
	if r0.Package != "lodash" {
		t.Errorf("result 0: expected package lodash, got %s", r0.Package)
	}
	if r0.State != Unreachable {
		t.Errorf("result 0 (lodash): expected UNREACHABLE, got %s", r0.State)
	}

	// lodash-es alert: named import of "merge" → REACHABLE.
	r1 := summary.Results[1]
	if r1.Package != "lodash-es" {
		t.Errorf("result 1: expected package lodash-es, got %s", r1.Package)
	}
	if r1.State != Reachable {
		t.Errorf("result 1 (lodash-es): expected REACHABLE, got %s", r1.State)
	}
}

// Bug #16: imports scoped to manifest directory in monorepos.
func TestMatchRepo_MonorepoScopedImports(t *testing.T) {
	ghsa := "GHSA-scop-test-0001"

	symbols := map[string]*extractor.ExtractionResult{
		ghsa: makeExtraction(ghsa, "axios", []string{"request"}, cache.SourceGHSAAPI),
	}

	// axios imported in serviceA only.
	imports := []indexer.ImportRecord{
		{
			Package:    "axios",
			File:       "serviceA/src/http.ts",
			Line:       1,
			ImportType: indexer.ImportTypeNamed,
			Symbols:    []string{"request"},
		},
	}

	depGraphs := indexer.DepGraphIndex{
		"serviceA": {Format: indexer.LockfileNPM, DirectDeps: []string{"axios"}, Edges: map[string][]string{}},
		"serviceB": {Format: indexer.LockfileNPM, DirectDeps: []string{"axios"}, Edges: map[string][]string{}},
	}

	alerts := []github.Alert{
		{Number: 1, Repository: "org/mono", GHSAID: ghsa, Package: "axios", ManifestPath: "serviceA/package-lock.json", Severity: github.SeverityHigh},
		{Number: 2, Repository: "org/mono", GHSAID: ghsa, Package: "axios", ManifestPath: "serviceB/package-lock.json", Severity: github.SeverityHigh},
	}

	summary := MatchRepo(alerts, indexer.IndexResult{Imports: imports}, depGraphs, symbols)

	if len(summary.Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(summary.Results))
	}

	// serviceA: import is in scope → REACHABLE.
	r0 := summary.Results[0]
	if r0.State != Reachable {
		t.Errorf("serviceA: expected REACHABLE, got %s", r0.State)
	}

	// serviceB: import is out of scope → should NOT be REACHABLE.
	r1 := summary.Results[1]
	if r1.State == Reachable {
		t.Errorf("serviceB: expected non-REACHABLE (import in serviceA/ not serviceB/), got %s", r1.State)
	}
}

func TestMatchRepo_MonorepoSharedWorkspaceCode(t *testing.T) {
	ghsa := "GHSA-shared-test-0001"

	symbols := map[string]*extractor.ExtractionResult{
		ghsa: makeExtraction(ghsa, "axios", []string{"request"}, cache.SourceGHSAAPI),
	}

	repoIndex := indexer.IndexResult{
		Imports: []indexer.ImportRecord{
			{
				Package:    "axios",
				File:       "packages/shared/http.ts",
				Line:       1,
				ImportType: indexer.ImportTypeNamed,
				Symbols:    []string{"request"},
			},
		},
		LocalFileDeps: map[string][]string{
			"serviceA/src/app.ts":      {"packages/shared/entry.ts"},
			"packages/shared/entry.ts": {"packages/shared/http.ts"},
		},
	}

	depGraphs := indexer.DepGraphIndex{
		"serviceA": {Format: indexer.LockfileNPM, DirectDeps: []string{"axios"}, Edges: map[string][]string{}},
		"serviceB": {Format: indexer.LockfileNPM, DirectDeps: []string{"axios"}, Edges: map[string][]string{}},
	}

	alerts := []github.Alert{
		{Number: 1, Repository: "org/mono", GHSAID: ghsa, Package: "axios", ManifestPath: "serviceA/package-lock.json", Severity: github.SeverityHigh},
		{Number: 2, Repository: "org/mono", GHSAID: ghsa, Package: "axios", ManifestPath: "serviceB/package-lock.json", Severity: github.SeverityHigh},
	}

	summary := MatchRepo(alerts, repoIndex, depGraphs, symbols)

	if len(summary.Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(summary.Results))
	}
	if summary.Results[0].State != Reachable {
		t.Errorf("serviceA: expected REACHABLE via shared workspace code, got %s", summary.Results[0].State)
	}
	if summary.Results[1].State == Reachable {
		t.Errorf("serviceB: expected non-REACHABLE without a path to shared code, got %s", summary.Results[1].State)
	}
}

func TestBuildScopedIndexes(t *testing.T) {
	repoIndex := indexer.IndexResult{
		Imports: []indexer.ImportRecord{
			{Package: "axios", File: "serviceA/src/http.ts"},
			{Package: "lodash", File: "serviceB/src/utils.ts"},
			{Package: "express", File: "src/app.ts"},
		},
	}

	dirs := []string{".", "serviceA", "serviceB"}
	indexes := buildScopedIndexes(repoIndex, dirs)

	// Root includes all.
	if got := len(indexes["."]); got != 3 {
		t.Errorf("root index: expected 3 packages, got %d", got)
	}

	// serviceA includes only axios.
	if got := len(indexes["serviceA"]); got != 1 {
		t.Errorf("serviceA index: expected 1 package, got %d", got)
	}
	if _, ok := indexes["serviceA"]["axios"]; !ok {
		t.Error("serviceA index: missing axios")
	}

	// serviceB includes only lodash.
	if got := len(indexes["serviceB"]); got != 1 {
		t.Errorf("serviceB index: expected 1 package, got %d", got)
	}
	if _, ok := indexes["serviceB"]["lodash"]; !ok {
		t.Error("serviceB index: missing lodash")
	}
}

func TestBuildScopedIndexes_ReachableSharedFiles(t *testing.T) {
	repoIndex := indexer.IndexResult{
		Imports: []indexer.ImportRecord{
			{Package: "axios", File: "packages/shared/http.ts"},
		},
		LocalFileDeps: map[string][]string{
			"serviceA/src/app.ts":      {"packages/shared/entry.ts"},
			"packages/shared/entry.ts": {"packages/shared/http.ts"},
		},
	}

	indexes := buildScopedIndexes(repoIndex, []string{"serviceA", "serviceB"})

	if _, ok := indexes["serviceA"]["axios"]; !ok {
		t.Fatal("serviceA index: expected axios from reachable shared file")
	}
	if _, ok := indexes["serviceB"]["axios"]; ok {
		t.Fatal("serviceB index: did not expect axios without a path to shared file")
	}
}

func TestMatchRepo_RootManifestIncludesAllImports(t *testing.T) {
	ghsa := "GHSA-root-test-0001"

	symbols := map[string]*extractor.ExtractionResult{
		ghsa: makeExtraction(ghsa, "express", []string{"Router"}, cache.SourceGHSAAPI),
	}

	// Import in a subdirectory, but alert has root manifest.
	imports := []indexer.ImportRecord{
		{
			Package:    "express",
			File:       "deep/nested/src/app.ts",
			Line:       1,
			ImportType: indexer.ImportTypeNamed,
			Symbols:    []string{"Router"},
		},
	}

	alerts := []github.Alert{
		{Number: 1, Repository: "org/repo", GHSAID: ghsa, Package: "express", ManifestPath: "package-lock.json", Severity: github.SeverityHigh},
	}

	dg := &indexer.DepGraph{DirectDeps: []string{"express"}, Edges: map[string][]string{}}
	depGraphs := singleDepGraph(dg)

	summary := MatchRepo(alerts, indexer.IndexResult{Imports: imports}, depGraphs, symbols)

	if len(summary.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(summary.Results))
	}
	if summary.Results[0].State != Reachable {
		t.Errorf("root manifest: expected REACHABLE, got %s", summary.Results[0].State)
	}
}
