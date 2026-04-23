package extractor

import (
	"github.com/FilippoBau/depcut/internal/cache"
)

// ExtractionResult holds the output of the extraction pipeline for one advisory.
type ExtractionResult struct {
	GHSAID  string
	Package string
	Symbols []string
	Source  cache.ExtractionSource
}

// Config holds configuration for the extraction pipeline.
type Config struct {
	AnthropicKey      string // empty = skip LLM layer
	LLMModel          string // default "claude-sonnet-4-5-20250929"
	MaxLLMConcurrency int    // default 5
}
