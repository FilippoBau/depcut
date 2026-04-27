package github

import (
	"context"
	"fmt"
	"time"
)

// rawAdvisoryDetail maps to the JSON response from GET /advisories/{ghsa_id}.
// Only fields we consume are included.
type rawAdvisoryDetail struct {
	GHSAID      string   `json:"ghsa_id"`
	CVEID       string   `json:"cve_id"`
	Summary     string   `json:"summary"`
	Severity    Severity `json:"severity"`
	Description string   `json:"description"`

	Vulnerabilities []rawVulnerability `json:"vulnerabilities"`

	// The global advisories endpoint returns references as plain URL strings,
	// unlike the alerts endpoint which uses objects with a "url" field.
	References []string `json:"references"`

	PublishedAt time.Time `json:"published_at"`
	HTMLURL     string    `json:"html_url"`
}

type rawVulnerability struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	VulnerableVersionRange string   `json:"vulnerable_version_range"`
	VulnerableFunctions    []string `json:"vulnerable_functions"`
}

// FetchAdvisory fetches the full detail for a single advisory by GHSA ID.
// This is the only way to get the vulnerable_functions field, which is not
// present in the alert response.
func FetchAdvisory(ctx context.Context, c *Client, ghsaID, pkg, ecosystem string) (*Advisory, error) {
	path := fmt.Sprintf("/advisories/%s", ghsaID)

	var raw rawAdvisoryDetail
	if err := c.doJSON(ctx, path, &raw); err != nil {
		return nil, fmt.Errorf("fetching advisory %s: %w", ghsaID, err)
	}

	return convertRawAdvisory(&raw, pkg, ecosystem), nil
}

// convertRawAdvisory maps the raw JSON response to a typed Advisory,
// collecting vulnerable_functions only for the requested package/ecosystem.
func convertRawAdvisory(raw *rawAdvisoryDetail, pkg, ecosystem string) *Advisory {
	vulns := filterVulnerabilities(raw.Vulnerabilities, pkg, ecosystem)
	funcs := collectVulnerableFunctions(vulns)
	refs := collectReferences(raw.References)

	versionRange := ""
	if len(vulns) > 0 {
		v := vulns[0]
		if pkg == "" {
			pkg = v.Package.Name
		}
		if ecosystem == "" {
			ecosystem = v.Package.Ecosystem
		}
		versionRange = v.VulnerableVersionRange
	}

	return &Advisory{
		GHSAID:                 raw.GHSAID,
		CVEID:                  raw.CVEID,
		Package:                pkg,
		Ecosystem:              ecosystem,
		VulnerableVersionRange: versionRange,
		Severity:               raw.Severity,
		Summary:                raw.Summary,
		Description:            raw.Description,
		VulnerableFunctions:    funcs,
		References:             refs,
		PublishedAt:            raw.PublishedAt,
		AdvisoryURL:            raw.HTMLURL,
	}
}

func filterVulnerabilities(vulns []rawVulnerability, pkg, ecosystem string) []rawVulnerability {
	if pkg == "" && ecosystem == "" {
		return vulns
	}

	filtered := make([]rawVulnerability, 0, len(vulns))
	for _, v := range vulns {
		if pkg != "" && v.Package.Name != pkg {
			continue
		}
		if ecosystem != "" && v.Package.Ecosystem != ecosystem {
			continue
		}
		filtered = append(filtered, v)
	}
	return filtered
}

// collectVulnerableFunctions extracts and deduplicates vulnerable_functions
// from vulnerability entries that have already been scoped to one package.
func collectVulnerableFunctions(vulns []rawVulnerability) []string {
	seen := make(map[string]bool)
	var funcs []string

	for _, v := range vulns {
		for _, fn := range v.VulnerableFunctions {
			if !seen[fn] {
				seen[fn] = true
				funcs = append(funcs, fn)
			}
		}
	}
	return funcs
}

// collectReferences returns a copy of the reference URL strings.
func collectReferences(refs []string) []string {
	result := make([]string, len(refs))
	copy(result, refs)
	return result
}
