package github

import "time"

// Severity represents the CVSS severity level of an advisory.
type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// AlertState represents the current state of a depcut alert.
type AlertState string

const (
	AlertStateOpen          AlertState = "open"
	AlertStateDismissed     AlertState = "dismissed"
	AlertStateFixed         AlertState = "fixed"
	AlertStateAutoDismissed AlertState = "auto_dismissed"
)

// DependencyScope indicates whether a dependency is runtime or development-only.
type DependencyScope string

const (
	DependencyScopeRuntime     DependencyScope = "runtime"
	DependencyScopeDevelopment DependencyScope = "development"
)

// Alert represents a single depcut alert from the GitHub REST API.
type Alert struct {
	Number                 int
	State                  AlertState
	Repository             string
	GHSAID                 string
	CVEID                  string
	Package                string
	Ecosystem              string
	InstalledVersion       string
	VulnerableVersionRange string
	Severity               Severity
	ManifestPath           string
	Scope                  DependencyScope
	CreatedAt              time.Time
	HTMLURL                string
}

// AdvisoryKey identifies the symbol-extraction unit for an advisory package.
// A single GHSA can cover multiple packages with different vulnerable symbols.
type AdvisoryKey struct {
	GHSAID  string
	Package string
}

// NewAdvisoryKey returns the package-scoped advisory key used internally.
func NewAdvisoryKey(ghsaID, pkg string) AdvisoryKey {
	return AdvisoryKey{GHSAID: ghsaID, Package: pkg}
}

// AdvisoryKey returns the package-scoped advisory key for this alert.
func (a Alert) AdvisoryKey() AdvisoryKey {
	return NewAdvisoryKey(a.GHSAID, a.Package)
}

// Advisory represents a deduplicated advisory, aggregated across all alerts
// that reference the same GHSA ID and package. This is the unit of work for
// symbol extraction.
type Advisory struct {
	GHSAID                 string
	CVEID                  string
	Package                string
	Ecosystem              string
	VulnerableVersionRange string
	Severity               Severity
	Summary                string
	Description            string
	VulnerableFunctions    []string
	References             []string
	PublishedAt            time.Time
	AdvisoryURL            string
	AlertCount             int
}

// IngestResult holds the output of alert ingestion: deduplicated advisories
// and per-repo alert lists for downstream processing.
type IngestResult struct {
	// Advisories maps package-scoped advisory key → deduplicated advisory.
	Advisories map[AdvisoryKey]*Advisory

	// AlertsByRepo maps "owner/repo" → list of alerts for that repo.
	AlertsByRepo map[string][]Alert

	// TotalAlerts is the total number of alerts ingested (npm only).
	TotalAlerts int

	// SkippedAlerts is the count of non-npm alerts skipped during ingestion.
	SkippedAlerts int
}
