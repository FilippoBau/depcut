package matcher

import (
	"github.com/FilippoBau/depcut/internal/github"
	"github.com/FilippoBau/depcut/internal/indexer"
)

// MatchLevel classifies how a vulnerable symbol was matched against an import.
type MatchLevel string

const (
	L1NamedImport         MatchLevel = "L1_named_import"
	L2NamespaceMember     MatchLevel = "L2_namespace_member"
	L3ImportNoMember      MatchLevel = "L3_import_no_member"
	L4RequireDestructured MatchLevel = "L4_require_destructured"
	L5PackageImported     MatchLevel = "L5_package_imported"
	LevelNone             MatchLevel = "none"
)

// Confidence indicates how certain we are about a match.
type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

// ReachabilityState is the three-state output of the matcher.
type ReachabilityState string

const (
	Reachable     ReachabilityState = "REACHABLE"
	Unreachable   ReachabilityState = "UNREACHABLE"
	Indeterminate ReachabilityState = "INDETERMINATE"
)

// MatchResult holds the per-alert output of the match engine.
type MatchResult struct {
	AlertNumber      int                    `json:"alert_number"`
	Repository       string                 `json:"repository"`
	GHSAID           string                 `json:"ghsa_id"`
	Package          string                 `json:"package"`
	InstalledVersion string                 `json:"installed_version"`
	Severity         github.Severity        `json:"severity"`
	Scope            github.DependencyScope `json:"scope"`
	State            ReachabilityState      `json:"state"`
	MatchLevel       MatchLevel             `json:"match_level"`
	Confidence       Confidence             `json:"confidence"`
	Evidence         []Evidence             `json:"evidence"`
	IsTransitive     bool                   `json:"is_transitive"`
	TransitiveChain  []string               `json:"transitive_chain,omitempty"`
	ManifestPath     string                 `json:"manifest_path,omitempty"`
	AlertURL         string                 `json:"alert_url"`
}

// Evidence records proof that a vulnerable symbol was found in the codebase.
type Evidence struct {
	VulnerableSymbol string             `json:"vulnerable_symbol"`
	FoundInFile      string             `json:"found_in_file"`
	Line             uint32             `json:"line"`
	Column           uint32             `json:"column"`
	ImportType       indexer.ImportType `json:"import_type"`
	MatchLevel       MatchLevel         `json:"match_level"`
	SymbolChain      string             `json:"symbol_chain"`
	RawStatement     string             `json:"raw_statement"`
}

// RepoMatchSummary aggregates match results for a single repository.
type RepoMatchSummary struct {
	Repository         string        `json:"repository"`
	Results            []MatchResult `json:"results"`
	ReachableCount     int           `json:"reachable_count"`
	UnreachableCount   int           `json:"unreachable_count"`
	IndeterminateCount int           `json:"indeterminate_count"`
}

func levelConfidence(level MatchLevel) Confidence {
	switch level {
	case L1NamedImport, L2NamespaceMember, L4RequireDestructured:
		return ConfidenceHigh
	case L3ImportNoMember:
		return ConfidenceMedium
	case L5PackageImported:
		return ConfidenceLow
	default:
		return ConfidenceLow
	}
}

func minConfidence(a, b Confidence) Confidence {
	order := map[Confidence]int{
		ConfidenceHigh:   3,
		ConfidenceMedium: 2,
		ConfidenceLow:    1,
	}
	if order[a] < order[b] {
		return a
	}
	return b
}
