package matcher

import (
	"log/slog"
	"path/filepath"
	"strings"

	"github.com/FilippoBau/depcut/internal/cache"
	"github.com/FilippoBau/depcut/internal/extractor"
	"github.com/FilippoBau/depcut/internal/github"
	"github.com/FilippoBau/depcut/internal/indexer"
)

// packageIndex groups ImportRecords by package name for O(1) lookup.
type packageIndex = map[string][]indexer.ImportRecord

// buildPackageIndex creates a lookup from package name to import records.
// Subpath imports (e.g. "x-common/libs/utils") are indexed under the base
// package name ("x-common") so they match dep graph entries.
func buildPackageIndex(imports []indexer.ImportRecord) packageIndex {
	idx := make(packageIndex, len(imports))
	for _, imp := range imports {
		key := indexer.NormalizePackageName(imp.Package)
		idx[key] = append(idx[key], imp)
	}
	return idx
}

// sourceConfidence maps an extraction source to a confidence level.
// Deterministic sources get HIGH; LLM gets MEDIUM because the symbols
// are inferred, not parsed from code.
func sourceConfidence(source cache.ExtractionSource) Confidence {
	switch source {
	case cache.SourceGHSAAPI:
		return ConfidenceHigh
	default:
		return ConfidenceMedium
	}
}

// splitSymbol splits "Cookie.parse" into ("Cookie", "parse").
// If there's no dot, member is empty.
func splitSymbol(symbol string) (baseName, member string) {
	idx := strings.IndexByte(symbol, '.')
	if idx < 0 {
		return symbol, ""
	}
	return symbol[:idx], symbol[idx+1:]
}

// computeMatchLevel determines how well an import matches a vulnerable symbol.
// Returns LevelNone if the import doesn't match the symbol at all.
func computeMatchLevel(imp indexer.ImportRecord, vulnSymbol string) MatchLevel {
	// Wildcard symbol: any import of the package counts.
	if vulnSymbol == "*" {
		return L5PackageImported
	}

	// Default export symbol: the vulnerability is in the package's default
	// export (e.g. minimist(args)). Any import that binds the default export
	// is calling the vulnerable code.
	if vulnSymbol == "default" {
		switch imp.ImportType {
		case indexer.ImportTypeDefault, indexer.ImportTypeRequireNamespace, indexer.ImportTypeNamespace:
			return L2NamespaceMember
		case indexer.ImportTypeDynamic:
			return L5PackageImported
		case indexer.ImportTypeNamed, indexer.ImportTypeRequireDestructured, indexer.ImportTypeReexport:
			return LevelNone
		default:
			return L5PackageImported
		}
	}

	baseName, member := splitSymbol(vulnSymbol)

	switch imp.ImportType {
	case indexer.ImportTypeNamed, indexer.ImportTypeReexport:
		return matchNamedImport(imp, baseName, member)

	case indexer.ImportTypeRequireDestructured:
		return matchRequireDestructured(imp, baseName, member)

	case indexer.ImportTypeDefault:
		return matchNamespaceStyle(imp, baseName, member)

	case indexer.ImportTypeNamespace, indexer.ImportTypeRequireNamespace:
		return matchNamespaceStyle(imp, baseName, member)

	case indexer.ImportTypeDynamic:
		return L5PackageImported

	default:
		return LevelNone
	}
}

// matchNamedImport handles ESM named imports and re-exports.
func matchNamedImport(imp indexer.ImportRecord, baseName, member string) MatchLevel {
	if !containsSymbol(imp.Symbols, baseName) {
		return LevelNone
	}
	// No member needed or member confirmed via member accesses.
	if member == "" || hasMemberAccess(imp, baseName, member) {
		return L1NamedImport
	}
	// Dotted symbol but member not confirmed in file.
	return L3ImportNoMember
}

// matchRequireDestructured handles CJS destructured requires.
func matchRequireDestructured(imp indexer.ImportRecord, baseName, member string) MatchLevel {
	if !containsSymbol(imp.Symbols, baseName) {
		return LevelNone
	}
	if member == "" || hasMemberAccess(imp, baseName, member) {
		return L4RequireDestructured
	}
	return L3ImportNoMember
}

// matchNamespaceStyle handles namespace, require_namespace, and default imports
// where the package is accessed via alias.member.
//
// For compound symbols like "jwt.verify" (baseName="jwt", member="verify"):
// the baseName typically matches the alias, so we look up member in MemberAccesses.
// For simple symbols like "merge" (baseName="merge", member=""):
// we look up baseName in MemberAccesses[alias].
func matchNamespaceStyle(imp indexer.ImportRecord, baseName, member string) MatchLevel {
	alias := imp.Alias
	if alias == "" {
		return L5PackageImported
	}
	members := imp.MemberAccesses[alias]

	if member != "" {
		// Compound symbol (e.g. "jwt.verify"): check if member is accessed on alias.
		for _, m := range members {
			if m == member {
				return L2NamespaceMember
			}
		}
		// Symbol is dotted but member not confirmed in file.
		return L3ImportNoMember
	}

	// Simple symbol (e.g. "merge"): check if baseName is accessed on alias.
	for _, m := range members {
		if m == baseName {
			return L2NamespaceMember
		}
	}
	return L5PackageImported
}

// matchAlert produces a MatchResult for a single alert against the repo's imports.
func matchAlert(
	alert github.Alert,
	pkgIdx packageIndex,
	depGraph *indexer.DepGraph,
	extraction *extractor.ExtractionResult,
) MatchResult {
	installedVersion := alert.InstalledVersion
	if installedVersion == "" && depGraph != nil {
		installedVersion = depGraph.Versions[alert.Package]
	}

	result := MatchResult{
		AlertNumber:      alert.Number,
		Repository:       alert.Repository,
		GHSAID:           alert.GHSAID,
		Package:          alert.Package,
		InstalledVersion: installedVersion,
		Severity:         alert.Severity,
		Scope:            alert.Scope,
		AlertURL:         alert.HTMLURL,
		ManifestPath:     alert.ManifestPath,
		MatchLevel:       LevelNone,
	}

	// No extraction result means symbols weren't extractable.
	if extraction == nil {
		result.State = Indeterminate
		result.Confidence = ConfidenceLow
		return result
	}

	directImports := pkgIdx[alert.Package]

	// No direct imports of the vulnerable package.
	if len(directImports) == 0 {
		return resolveNoDirectImport(result, alert.Package, pkgIdx, depGraph)
	}

	return matchDirectImports(result, directImports, extraction)
}

// resolveNoDirectImport handles the case where the package is not directly imported.
// Checks transitive dependency chain if a dep graph is available.
func resolveNoDirectImport(
	result MatchResult,
	pkg string,
	pkgIdx packageIndex,
	depGraph *indexer.DepGraph,
) MatchResult {
	if depGraph == nil {
		// depcut confirmed the dep exists, but we can't parse the lockfile.
		result.State = Indeterminate
		result.Confidence = ConfidenceLow
		return result
	}

	chain := depGraph.ResolveTransitiveChain(pkg)
	if chain == nil {
		// Package not in the dependency tree at all.
		result.State = Unreachable
		result.Confidence = ConfidenceHigh
		return result
	}

	result.IsTransitive = len(chain) > 1
	result.TransitiveChain = chain

	// Check ALL direct deps that can reach the target, not just the one
	// from the first BFS path. A single-path BFS may find a route through
	// an un-imported direct dep even when an imported one also reaches it.
	reachableDirectDeps := depGraph.FindReachableDirectDeps(pkg)
	for _, directDep := range reachableDirectDeps {
		if imports, ok := pkgIdx[directDep]; ok && len(imports) > 0 {
			// L5: package is reachable transitively but we can't confirm the
			// specific vulnerable symbol — same as direct L5 → INDETERMINATE.
			result.State = Indeterminate
			result.MatchLevel = L5PackageImported
			result.Confidence = ConfidenceLow
			return result
		}
	}

	result.State = Unreachable
	result.Confidence = ConfidenceHigh
	return result
}

// matchDirectImports tries to match each import against each vulnerable symbol,
// keeping the best (highest confidence) match.
func matchDirectImports(
	result MatchResult,
	imports []indexer.ImportRecord,
	extraction *extractor.ExtractionResult,
) MatchResult {
	srcConf := sourceConfidence(extraction.Source)
	bestLevel := LevelNone
	var bestConf Confidence
	var evidence []Evidence

	for _, imp := range imports {
		for _, sym := range extraction.Symbols {
			level := computeMatchLevel(imp, sym)
			if level == LevelNone {
				continue
			}
			ev := buildEvidence(imp, sym, level)
			evidence = append(evidence, ev)

			conf := minConfidence(levelConfidence(level), srcConf)
			if isBetterMatch(conf, bestConf, bestLevel == LevelNone) {
				bestLevel = level
				bestConf = conf
			}
		}
	}

	if bestLevel != LevelNone {
		result.MatchLevel = bestLevel
		result.Confidence = bestConf
		result.Evidence = evidence

		// L5 means the package is imported but we can't confirm the specific
		// vulnerable symbol — that's INDETERMINATE, not REACHABLE.
		if bestLevel == L5PackageImported {
			result.State = Indeterminate
		} else {
			result.State = Reachable
		}
		return result
	}

	// Package is imported but no vulnerable symbol matched — INDETERMINATE.
	result.State = Indeterminate
	result.Confidence = ConfidenceLow
	return result
}

// isBetterMatch returns true if the new confidence is higher than the current best.
func isBetterMatch(newConf, bestConf Confidence, firstMatch bool) bool {
	if firstMatch {
		return true
	}
	order := map[Confidence]int{
		ConfidenceHigh:   3,
		ConfidenceMedium: 2,
		ConfidenceLow:    1,
	}
	return order[newConf] > order[bestConf]
}

// containsSymbol checks if needle is in the symbol list.
func containsSymbol(symbols []string, needle string) bool {
	for _, s := range symbols {
		if s == needle {
			return true
		}
	}
	return false
}

// hasMemberAccess checks if baseName.member is accessed in the import's file.
func hasMemberAccess(imp indexer.ImportRecord, baseName, member string) bool {
	members := imp.MemberAccesses[baseName]
	for _, m := range members {
		if m == member {
			return true
		}
	}
	return false
}

// manifestDir returns the directory portion of a ManifestPath, normalized
// the same way as DepGraphIndex.ForAlert (root = ".").
func manifestDir(manifestPath string) string {
	dir := filepath.Dir(manifestPath)
	if dir == "" || dir == "." {
		return "."
	}
	return dir
}

// buildScopedIndexes creates per-directory package indexes. Each manifest
// directory gets an index containing imports from files under that directory
// plus any repo-local files those entries reach through relative imports.
func buildScopedIndexes(repoIndex indexer.IndexResult, dirs []string) map[string]packageIndex {
	importsByFile := groupImportsByFile(repoIndex.Imports)
	knownFiles := collectKnownFiles(repoIndex)
	indexes := make(map[string]packageIndex, len(dirs))

	for _, dir := range dirs {
		if dir == "." {
			indexes[dir] = buildPackageIndex(repoIndex.Imports)
			continue
		}

		files := reachableFilesForDir(dir, knownFiles, repoIndex.LocalFileDeps)
		indexes[dir] = buildPackageIndex(importsForFiles(importsByFile, files))
	}

	return indexes
}

func groupImportsByFile(imports []indexer.ImportRecord) map[string][]indexer.ImportRecord {
	grouped := make(map[string][]indexer.ImportRecord)
	for _, imp := range imports {
		grouped[imp.File] = append(grouped[imp.File], imp)
	}
	return grouped
}

func collectKnownFiles(repoIndex indexer.IndexResult) map[string]struct{} {
	files := make(map[string]struct{})

	for _, imp := range repoIndex.Imports {
		files[imp.File] = struct{}{}
	}
	for file, deps := range repoIndex.LocalFileDeps {
		files[file] = struct{}{}
		for _, dep := range deps {
			files[dep] = struct{}{}
		}
	}

	return files
}

func reachableFilesForDir(dir string, knownFiles map[string]struct{}, localDeps map[string][]string) map[string]struct{} {
	reachable := make(map[string]struct{})
	stack := seedFilesForDir(dir, knownFiles)

	for len(stack) > 0 {
		last := len(stack) - 1
		file := stack[last]
		stack = stack[:last]

		if _, seen := reachable[file]; seen {
			continue
		}
		reachable[file] = struct{}{}
		stack = append(stack, localDeps[file]...)
	}

	return reachable
}

func seedFilesForDir(dir string, knownFiles map[string]struct{}) []string {
	seeds := make([]string, 0, len(knownFiles))
	prefix := dir + "/"

	for file := range knownFiles {
		if strings.HasPrefix(file, prefix) {
			seeds = append(seeds, file)
		}
	}

	return seeds
}

func importsForFiles(importsByFile map[string][]indexer.ImportRecord, files map[string]struct{}) []indexer.ImportRecord {
	var imports []indexer.ImportRecord
	for file := range files {
		imports = append(imports, importsByFile[file]...)
	}
	return imports
}

// MatchRepo runs the match engine for all alerts against a single repository's
// import index and dependency graphs. Each alert is matched against the dep
// graph and import index scoped to its own ManifestPath directory (monorepo
// support). Pure computation — no I/O.
func MatchRepo(
	alerts []github.Alert,
	repoIndex indexer.IndexResult,
	depGraphs indexer.DepGraphIndex,
	advisorySymbols map[github.AdvisoryKey]*extractor.ExtractionResult,
) RepoMatchSummary {
	// Collect unique manifest directories for scoped import indexes.
	dirSet := make(map[string]bool)
	for _, alert := range alerts {
		dirSet[manifestDir(alert.ManifestPath)] = true
	}
	dirs := make([]string, 0, len(dirSet))
	for d := range dirSet {
		dirs = append(dirs, d)
	}

	scopedIdxs := buildScopedIndexes(repoIndex, dirs)

	summary := RepoMatchSummary{
		Results: make([]MatchResult, 0, len(alerts)),
	}
	if len(alerts) > 0 {
		summary.Repository = alerts[0].Repository
	}

	for _, alert := range alerts {
		dir := manifestDir(alert.ManifestPath)
		pkgIdx := scopedIdxs[dir]

		extraction := advisorySymbols[alert.AdvisoryKey()]
		depGraph := depGraphs.ForAlert(alert.ManifestPath)
		if depGraph != nil {
			slog.Debug("resolved dep graph for alert",
				"alert", alert.Number, "manifest", alert.ManifestPath,
				"direct_deps", len(depGraph.DirectDeps))
		}
		result := matchAlert(alert, pkgIdx, depGraph, extraction)

		switch result.State {
		case Reachable:
			summary.ReachableCount++
		case Unreachable:
			summary.UnreachableCount++
		case Indeterminate:
			summary.IndeterminateCount++
		}

		summary.Results = append(summary.Results, result)
	}

	return summary
}

// bestMatch returns the match with highest confidence from a slice.
func bestMatch(matches []MatchResult) MatchResult {
	if len(matches) == 0 {
		return MatchResult{}
	}
	best := matches[0]
	for _, m := range matches[1:] {
		if isBetterMatch(m.Confidence, best.Confidence, false) {
			best = m
		}
	}
	return best
}
