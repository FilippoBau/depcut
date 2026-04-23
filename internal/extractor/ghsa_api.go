package extractor

import (
	"github.com/FilippoBau/depcut/internal/github"
)

// ExtractFromGHSAAPI extracts vulnerable symbols from the advisory's
// VulnerableFunctions field. This is Layer 2 of the extraction pipeline —
// ~15% of advisories have this populated by GitHub. Free and deterministic.
func ExtractFromGHSAAPI(advisory *github.Advisory) ([]string, bool) {
	if len(advisory.VulnerableFunctions) == 0 {
		return nil, false
	}
	return advisory.VulnerableFunctions, true
}
