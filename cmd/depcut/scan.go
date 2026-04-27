package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/FilippoBau/depcut/internal/cache"
	"github.com/FilippoBau/depcut/internal/extractor"
	"github.com/FilippoBau/depcut/internal/github"
	"github.com/FilippoBau/depcut/internal/indexer"
	"github.com/FilippoBau/depcut/internal/matcher"
	"github.com/FilippoBau/depcut/internal/output"
)

const (
	defaultCachePath = "symbol_cache.db"

	exitSuccess   = 0
	exitError     = 1
	exitReachable = 2

	colGHSA     = 24
	colPackage  = 30
	colSeverity = 10
)

type scanFlags struct {
	repo         string
	token        string
	anthropicKey string
	outputPath   string
	sarifPath    string
	includeTests bool
	dryRun       bool
	cachePath    string
	verbose      bool
}

type commandIO struct {
	stdout io.Writer
	stderr io.Writer
}

func newScanCmd() *cobra.Command {
	f := &scanFlags{}

	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Scan a repository for reachable depcut vulnerabilities",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd.Context(), f)
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&f.repo, "repo", "", "repository to scan (owner/name)")
	flags.StringVar(&f.token, "token", os.Getenv("GITHUB_TOKEN"), "GitHub personal access token (default: $GITHUB_TOKEN)")
	flags.StringVar(&f.anthropicKey, "anthropic-api-key", os.Getenv("ANTHROPIC_API_KEY"), "Anthropic API key for LLM extraction (default: $ANTHROPIC_API_KEY)")
	flags.StringVarP(&f.outputPath, "output", "o", "", "write JSON results to file (default: stdout)")
	flags.StringVar(&f.sarifPath, "sarif", "", "write SARIF output to file")
	flags.BoolVar(&f.includeTests, "include-tests", false, "include test files in analysis")
	flags.BoolVar(&f.dryRun, "dry-run", false, "run pipeline without writing JSON or SARIF output")
	flags.StringVar(&f.cachePath, "cache-path", defaultCachePath, "path to SQLite symbol cache")
	flags.BoolVarP(&f.verbose, "verbose", "v", false, "enable debug logging")

	return cmd
}

func runScan(ctx context.Context, f *scanFlags) error {
	streams := commandIO{
		stdout: os.Stdout,
		stderr: os.Stderr,
	}
	return runScanWithIO(ctx, f, streams)
}

func runScanWithIO(ctx context.Context, f *scanFlags, streams commandIO) error {
	owner, repo, err := validateScanFlags(f)
	if err != nil {
		return err
	}

	initLogging(f.verbose, streams.stderr)

	ctx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer cancel()

	start := time.Now()

	cacheStore, err := openCache(ctx, f)
	if err != nil {
		return err
	}
	defer cacheStore.Close()

	client := github.NewClient(f.token)

	pipeline, err := initPipeline(cacheStore, client, f)
	if err != nil {
		return err
	}

	ingest, err := fetchAlerts(ctx, client, owner, repo)
	if err != nil {
		return err
	}
	if ingest.TotalAlerts == 0 {
		slog.Info("no open alerts found, nothing to do")
		return nil
	}

	enrichAdvisories(ctx, client, ingest)

	symbolsMap := extractSymbols(ctx, pipeline, ingest)

	alerts := ingest.AlertsByRepo[owner+"/"+repo]

	repoIndex, depGraphs, cleanup, err := indexRepository(ctx, client, owner, repo, f, alerts)
	if err != nil {
		return err
	}
	defer cleanup()

	summary := matcher.MatchRepo(alerts, repoIndex, depGraphs, symbolsMap)

	logMatchSummary(owner+"/"+repo, summary)
	printSummaryReport(streams.stderr, summary)

	cacheStats := gatherCacheStats(ctx, cacheStore)
	runMeta := buildRunMeta()
	runSummary := buildRunSummary(ingest, cacheStats, start)

	if err := emitOutput(ctx, f, streams.stdout, runMeta, runSummary, summary.Results); err != nil {
		return err
	}

	if hasReachableCriticals(summary.Results) {
		slog.Warn("reachable critical/high vulnerabilities found")
		return &exitCodeError{code: exitReachable}
	}

	return nil
}

func validateScanFlags(f *scanFlags) (owner, repo string, err error) {
	if f.repo == "" {
		return "", "", fmt.Errorf("--repo is required")
	}
	if f.token == "" {
		return "", "", fmt.Errorf("GitHub token is required: set --token or GITHUB_TOKEN env var")
	}

	parts := strings.SplitN(f.repo, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("--repo must be in owner/name format, got %q", f.repo)
	}

	return parts[0], parts[1], nil
}

func initLogging(verbose bool, w io.Writer) {
	level := slog.LevelInfo
	if verbose {
		level = slog.LevelDebug
	}
	handler := slog.NewTextHandler(w, &slog.HandlerOptions{Level: level})
	slog.SetDefault(slog.New(handler))
}

func openCache(ctx context.Context, f *scanFlags) (*cache.Store, error) {
	dbPath := f.cachePath
	if f.dryRun {
		dbPath = ":memory:"
		slog.Debug("dry-run mode: using in-memory cache")
	}

	store, err := cache.Open(ctx, dbPath)
	if err != nil {
		return nil, fmt.Errorf("opening symbol cache: %w", err)
	}
	return store, nil
}

func initPipeline(cacheStore *cache.Store, client *github.Client, f *scanFlags) (*extractor.Pipeline, error) {
	cfg := extractor.Config{
		AnthropicKey: f.anthropicKey,
	}

	pipeline, err := extractor.NewPipeline(cacheStore, client, cfg)
	if err != nil {
		return nil, fmt.Errorf("creating extractor pipeline: %w", err)
	}
	return pipeline, nil
}

func fetchAlerts(ctx context.Context, client *github.Client, owner, repo string) (*github.IngestResult, error) {
	slog.Info("fetching alerts", "repo", owner+"/"+repo)
	result, err := github.FetchRepoAlerts(ctx, client, owner, repo)
	if err != nil {
		return nil, fmt.Errorf("fetching repo alerts: %w", err)
	}
	slog.Info("alerts fetched",
		"total", result.TotalAlerts,
		"unique_advisories", len(result.Advisories))
	return result, nil
}

// enrichAdvisories fetches the full advisory detail for each unique advisory.
// The alert endpoint does NOT include vulnerable_functions, which Layer 1
// of the extractor needs. Failures are logged as warnings and skipped.
func enrichAdvisories(ctx context.Context, client *github.Client, ingest *github.IngestResult) {
	for key, advisory := range ingest.Advisories {
		detail, err := github.FetchAdvisory(ctx, client, key.GHSAID, key.Package, advisory.Ecosystem)
		if err != nil {
			slog.Warn("failed to fetch advisory detail", "ghsa_id", key.GHSAID, "package", key.Package, "error", err)
			continue
		}
		advisory.VulnerableFunctions = detail.VulnerableFunctions
		if advisory.AdvisoryURL == "" {
			advisory.AdvisoryURL = detail.AdvisoryURL
		}
	}
}

// extractSymbols runs the extraction pipeline for each unique advisory.
// Failures are logged as warnings — the entry is left nil in the map so
// the matcher produces INDETERMINATE for those alerts.
func extractSymbols(ctx context.Context, pipeline *extractor.Pipeline, ingest *github.IngestResult) map[github.AdvisoryKey]*extractor.ExtractionResult {
	symbolsMap := make(map[github.AdvisoryKey]*extractor.ExtractionResult, len(ingest.Advisories))

	for key, advisory := range ingest.Advisories {
		result, err := pipeline.Extract(ctx, advisory)
		if err != nil {
			slog.Warn("symbol extraction failed",
				"ghsa_id", key.GHSAID, "package", key.Package, "error", err)
			continue
		}
		symbolsMap[key] = result
	}

	slog.Info("symbol extraction complete",
		"extracted", len(symbolsMap),
		"total_advisories", len(ingest.Advisories))

	return symbolsMap
}

func indexRepository(ctx context.Context, client *github.Client, owner, repo string, f *scanFlags, alerts []github.Alert) (indexer.IndexResult, indexer.DepGraphIndex, func(), error) {
	noop := func() {}

	slog.Info("downloading tarball", "repo", owner+"/"+repo)
	dl, err := github.DownloadTarball(ctx, client, owner, repo, "HEAD")
	if err != nil {
		return indexer.IndexResult{}, nil, noop, fmt.Errorf("downloading tarball: %w", err)
	}
	cleanup := dl.Cleanup

	cfg := indexer.DefaultFilterConfig()
	cfg.IncludeTests = f.includeTests

	slog.Info("indexing repository", "dir", dl.Dir)
	repoIndex, err := indexer.IndexRepo(ctx, dl.Dir, cfg)
	if err != nil {
		cleanup()
		return indexer.IndexResult{}, nil, noop, fmt.Errorf("indexing repository: %w", err)
	}
	slog.Info("indexing complete",
		"imports", len(repoIndex.Imports),
		"files_parsed", repoIndex.FilesParsed,
		"parse_errors", repoIndex.ParseErrors)

	manifestPaths := uniqueManifestPaths(alerts)
	depGraphs := indexer.DetectAndParseLockfiles(dl.Dir, manifestPaths)
	slog.Info("lockfile resolution complete",
		"lockfiles_parsed", len(depGraphs),
		"manifest_paths_checked", len(manifestPaths))

	return repoIndex, depGraphs, cleanup, nil
}

// uniqueManifestPaths returns the deduplicated set of ManifestPath values from alerts.
func uniqueManifestPaths(alerts []github.Alert) []string {
	seen := make(map[string]bool)
	var paths []string
	for _, a := range alerts {
		if a.ManifestPath == "" || seen[a.ManifestPath] {
			continue
		}
		seen[a.ManifestPath] = true
		paths = append(paths, a.ManifestPath)
	}
	return paths
}

func logMatchSummary(repo string, summary matcher.RepoMatchSummary) {
	slog.Info("match complete",
		"repo", repo,
		"reachable", summary.ReachableCount,
		"unreachable", summary.UnreachableCount,
		"indeterminate", summary.IndeterminateCount)
}

func gatherCacheStats(ctx context.Context, store *cache.Store) cache.CacheStats {
	stats, err := store.Stats(ctx)
	if err != nil {
		slog.Warn("failed to get cache stats", "error", err)
	}
	return stats
}

func buildRunMeta() output.RunMeta {
	return output.RunMeta{
		ToolName:  toolName,
		Version:   toolVersion,
		RunID:     uuid.New().String(),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
}

func buildRunSummary(ingest *github.IngestResult, stats cache.CacheStats, start time.Time) output.RunSummary {
	hitRate := float64(0)
	total := stats.HitCount + stats.MissCount
	if total > 0 {
		hitRate = float64(stats.HitCount) / float64(total) * 100
	}

	return output.RunSummary{
		UniqueAdvisories:     len(ingest.Advisories),
		ReposAnalyzed:        len(ingest.AlertsByRepo),
		TotalDurationSeconds: time.Since(start).Seconds(),
		LLMCallsMade:         int(stats.Extractions),
		SymbolCacheHitRate:   hitRate,
	}
}

func emitOutput(ctx context.Context, f *scanFlags, stdout io.Writer, meta output.RunMeta, summary output.RunSummary, results []matcher.MatchResult) error {
	if err := emitJSON(ctx, f, stdout, meta, summary, results); err != nil {
		return err
	}
	if f.sarifPath != "" {
		if err := emitSARIF(f, meta, results); err != nil {
			return err
		}
	}
	return nil
}

func emitJSON(ctx context.Context, f *scanFlags, stdout io.Writer, meta output.RunMeta, summary output.RunSummary, results []matcher.MatchResult) error {
	if f.dryRun {
		if f.outputPath != "" {
			slog.Info("dry-run: would write JSON output", "path", f.outputPath)
		} else {
			slog.Info("dry-run: suppressing JSON output to stdout")
		}
		return nil
	}

	w := stdout

	if f.outputPath != "" {
		file, err := os.Create(f.outputPath)
		if err != nil {
			return fmt.Errorf("creating output file: %w", err)
		}
		defer file.Close()
		w = file
	}

	if err := output.WriteJSONSlice(ctx, w, meta, summary, results); err != nil {
		return fmt.Errorf("writing JSON output: %w", err)
	}
	return nil
}

func emitSARIF(f *scanFlags, meta output.RunMeta, results []matcher.MatchResult) error {
	if f.dryRun {
		slog.Info("dry-run: would write SARIF output", "path", f.sarifPath)
		return nil
	}
	file, err := os.Create(f.sarifPath)
	if err != nil {
		return fmt.Errorf("creating SARIF file: %w", err)
	}
	defer file.Close()

	if err := output.WriteSARIF(file, meta, results); err != nil {
		return fmt.Errorf("writing SARIF output: %w", err)
	}
	slog.Info("SARIF output written", "path", f.sarifPath)
	return nil
}

func severityRank(s github.Severity) int {
	switch s {
	case github.SeverityCritical:
		return 4
	case github.SeverityHigh:
		return 3
	case github.SeverityMedium:
		return 2
	case github.SeverityLow:
		return 1
	default:
		return 0
	}
}

func groupResultsByState(results []matcher.MatchResult) (reachable, indeterminate, unreachable []matcher.MatchResult) {
	for _, r := range results {
		switch r.State {
		case matcher.Reachable:
			reachable = append(reachable, r)
		case matcher.Indeterminate:
			indeterminate = append(indeterminate, r)
		case matcher.Unreachable:
			unreachable = append(unreachable, r)
		}
	}
	bySeverity := func(a, b matcher.MatchResult) int {
		return severityRank(b.Severity) - severityRank(a.Severity)
	}
	slices.SortFunc(reachable, bySeverity)
	slices.SortFunc(indeterminate, bySeverity)
	slices.SortFunc(unreachable, bySeverity)
	return
}

func printResultGroup(w io.Writer, state matcher.ReachabilityState, results []matcher.MatchResult) {
	if len(results) == 0 {
		return
	}
	fmt.Fprintf(w, "\n%s (%d):\n", state, len(results))
	for _, r := range results {
		fmt.Fprintf(w, "  %-*s %-*s %s\n",
			colGHSA, r.GHSAID,
			colPackage, r.Package,
			r.Severity,
		)
	}
}

// printSummaryReport writes a human-readable summary of scan results to stderr,
// grouped by reachability state and sorted by severity within each group.
func printSummaryReport(w io.Writer, summary matcher.RepoMatchSummary) {
	total := len(summary.Results)
	if total == 0 {
		fmt.Fprintf(w, "\n--- depcut: no alerts to analyze ---\n")
		return
	}

	reachable, indeterminate, unreachable := groupResultsByState(summary.Results)

	fmt.Fprintf(w, "\n--- depcut scan summary ---\n")
	printResultGroup(w, matcher.Reachable, reachable)
	printResultGroup(w, matcher.Indeterminate, indeterminate)
	printResultGroup(w, matcher.Unreachable, unreachable)

	noiseReduction := float64(summary.UnreachableCount) / float64(total) * 100

	fmt.Fprintf(w, "\nTotals: %d alerts | %d reachable | %d indeterminate | %d unreachable\n",
		total, summary.ReachableCount, summary.IndeterminateCount, summary.UnreachableCount)
	fmt.Fprintf(w, "Noise reduction: %.1f%% of alerts are unreachable\n\n", noiseReduction)
}

func hasReachableCriticals(results []matcher.MatchResult) bool {
	for _, r := range results {
		if r.State != matcher.Reachable {
			continue
		}
		if r.Severity == github.SeverityCritical || r.Severity == github.SeverityHigh {
			return true
		}
	}
	return false
}
