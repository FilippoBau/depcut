package extractor

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"time"

	"github.com/FilippoBau/depcut/internal/cache"
	"github.com/FilippoBau/depcut/internal/github"
)

const defaultMaxLLMConcurrency = 5

// commitURLPattern matches GitHub commit URLs in advisory references.
// Captures: owner, repo, full SHA.
var commitURLPattern = regexp.MustCompile(
	`github\.com/([^/]+)/([^/]+)/commit/([0-9a-f]{7,40})`,
)

// commitRef holds the parsed components of a GitHub commit URL.

type commitRef struct {
	Owner string
	Repo  string
	SHA   string
}

// extractCommitRefs scans advisory reference URLs for GitHub commit links.
func extractCommitRefs(references []string) []commitRef {
	var refs []commitRef
	seen := make(map[string]bool)

	for _, url := range references {
		matches := commitURLPattern.FindStringSubmatch(url)
		if matches == nil {
			continue
		}

		key := matches[1] + "/" + matches[2] + "/" + matches[3]
		if seen[key] {
			continue
		}
		seen[key] = true

		refs = append(refs, commitRef{
			Owner: matches[1],
			Repo:  matches[2],
			SHA:   matches[3],
		})
	}

	return refs
}

// Pipeline orchestrates the 2-layer extraction cascade with cache integration.
// Layers: GHSA API → LLM (with best-effort commit diff as context).
// It is safe for concurrent use: the LLM semaphore bounds parallel LLM calls,
// and the SQLite cache handles its own concurrency via WAL mode.
type Pipeline struct {
	cache  *cache.Store
	client *github.Client
	cfg    Config
	llmSem chan struct{} // semaphore for concurrent LLM calls
}

// NewPipeline creates an extraction pipeline.
func NewPipeline(cacheStore *cache.Store, client *github.Client, cfg Config) (*Pipeline, error) {
	p := &Pipeline{
		cache:  cacheStore,
		client: client,
		cfg:    cfg,
	}

	// Initialize LLM semaphore.
	maxConc := cfg.MaxLLMConcurrency
	if maxConc <= 0 {
		maxConc = defaultMaxLLMConcurrency
	}
	p.llmSem = make(chan struct{}, maxConc)

	return p, nil
}

// Extract runs the 2-layer cascade for a single advisory. It checks the cache
// first, then tries GHSA API → LLM, short-circuiting on the first hit. Results
// are cached immediately after extraction.
func (p *Pipeline) Extract(ctx context.Context, advisory *github.Advisory) (*ExtractionResult, error) {
	ghsaID := advisory.GHSAID
	pkg := advisory.Package
	start := time.Now()

	// Check cache first.
	cached, err := p.cache.Get(ctx, ghsaID, pkg)
	if err != nil {
		slog.Warn("cache lookup failed", "ghsa_id", ghsaID, "package", pkg, "error", err)
		// Non-fatal: proceed with extraction.
	}
	if cached != nil {
		slog.Debug("cache hit", "ghsa_id", ghsaID, "package", pkg, "source", cached.Source)
		return &ExtractionResult{
			GHSAID:  ghsaID,
			Package: cached.Package,
			Symbols: cached.Symbols,
			Source:  cached.Source,
		}, nil
	}

	// Layer 1: GHSA API vulnerable_functions.
	if symbols, ok := ExtractFromGHSAAPI(advisory); ok {
		return p.cacheAndReturn(ctx, advisory, symbols, cache.SourceGHSAAPI, "", start, 0)
	}

	// Layer 2: LLM extraction (only if API key is configured).
	if p.cfg.AnthropicKey == "" {
		slog.Debug("skipping LLM extraction (no API key)", "ghsa_id", ghsaID)
		return nil, fmt.Errorf("no symbols found for %s: GHSA API had no data and LLM is not configured", ghsaID)
	}

	// Acquire LLM semaphore.
	select {
	case p.llmSem <- struct{}{}:
		defer func() { <-p.llmSem }()
	case <-ctx.Done():
		return nil, fmt.Errorf("context cancelled waiting for LLM semaphore: %w", ctx.Err())
	}

	// Fetch a diff for LLM context (best-effort, empty string is acceptable).
	var diffForLLM string
	refs := extractCommitRefs(advisory.References)
	if len(refs) > 0 && p.client != nil {
		d, fetchErr := github.FetchCommitDiff(ctx, p.client, refs[0].Owner, refs[0].Repo, refs[0].SHA)
		if fetchErr == nil {
			diffForLLM = d
		}
	}

	description := advisory.Summary
	if advisory.Description != "" {
		description = advisory.Description
	}

	llmSymbols, tokensUsed, llmErr := extractViaLLMRaw(ctx, &p.cfg, advisory.Package, description, diffForLLM)
	if llmErr != nil {
		p.logExtraction(ctx, ghsaID, cache.SourceLLM, false, llmErr.Error(), start, 0)
		return nil, fmt.Errorf("LLM extraction failed for %s: %w", ghsaID, llmErr)
	}

	model := p.cfg.LLMModel
	if model == "" {
		model = defaultLLMModel
	}

	return p.cacheAndReturn(ctx, advisory, llmSymbols, cache.SourceLLM, model, start, tokensUsed)
}

// cacheAndReturn stores the extraction result in the cache and returns it.
func (p *Pipeline) cacheAndReturn(ctx context.Context, advisory *github.Advisory, symbols []string, source cache.ExtractionSource, modelVersion string, start time.Time, tokensUsed int64) (*ExtractionResult, error) {
	ghsaID := advisory.GHSAID
	pkg := advisory.Package

	if err := p.cache.Put(ctx, ghsaID, pkg, symbols, source, modelVersion); err != nil {
		slog.Warn("failed to cache extraction result", "ghsa_id", ghsaID, "error", err)
		// Non-fatal: return the result anyway.
	}

	p.logExtraction(ctx, ghsaID, source, true, "", start, tokensUsed)

	slog.Info("extracted symbols",
		"ghsa_id", ghsaID,
		"package", pkg,
		"source", source,
		"symbols", len(symbols),
		"duration", time.Since(start).Round(time.Millisecond))

	return &ExtractionResult{
		GHSAID:  ghsaID,
		Package: pkg,
		Symbols: symbols,
		Source:  source,
	}, nil
}

// logExtraction records the extraction attempt in the audit log.
func (p *Pipeline) logExtraction(ctx context.Context, ghsaID string, source cache.ExtractionSource, success bool, errMsg string, start time.Time, tokensUsed int64) {
	durationMs := time.Since(start).Milliseconds()
	if err := p.cache.LogExtraction(ctx, ghsaID, source, success, errMsg, durationMs, tokensUsed); err != nil {
		slog.Warn("failed to log extraction", "ghsa_id", ghsaID, "error", err)
	}
}
