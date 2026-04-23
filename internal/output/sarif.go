package output

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/FilippoBau/depcut/internal/github"
	"github.com/FilippoBau/depcut/internal/matcher"
)

const sarifVersion = "2.1.0"
const sarifSchema = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"

// WriteSARIF writes SARIF 2.1.0 output for GitHub Code Scanning upload.
// Only REACHABLE and INDETERMINATE results are included; UNREACHABLE
// results are excluded because they're triaged as not actionable.
func WriteSARIF(w io.Writer, meta RunMeta, results []matcher.MatchResult) error {
	filtered := filterActionable(results)
	rules, ruleIndex := buildRules(filtered)
	sarifResults := buildSARIFResults(filtered, ruleIndex)

	log := sarifLog{
		Version: sarifVersion,
		Schema:  sarifSchema,
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           meta.ToolName,
					Version:        meta.Version,
					InformationURI: "https://github.com/FilippoBau/depcut",
					Rules:          rules,
				},
			},
			Results: sarifResults,
		}},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

func filterActionable(results []matcher.MatchResult) []matcher.MatchResult {
	out := make([]matcher.MatchResult, 0, len(results))
	for _, r := range results {
		if r.State == matcher.Reachable || r.State == matcher.Indeterminate {
			out = append(out, r)
		}
	}
	return out
}

func buildRules(results []matcher.MatchResult) ([]sarifReportingDesc, map[string]int) {
	ruleIndex := make(map[string]int)
	var rules []sarifReportingDesc

	for _, r := range results {
		if _, exists := ruleIndex[r.GHSAID]; exists {
			continue
		}
		ruleIndex[r.GHSAID] = len(rules)
		rules = append(rules, sarifReportingDesc{
			ID: r.GHSAID,
			ShortDescription: sarifMessage{
				Text: fmt.Sprintf("Reachable vulnerability in %s", r.Package),
			},
			DefaultConfiguration: sarifConfig{
				Level: mapSeverityToLevel(r.Severity),
			},
			HelpURI: r.AlertURL,
			Properties: map[string]interface{}{
				"severity": string(r.Severity),
				"package":  r.Package,
				"tags":     []string{"security"},
			},
		})
	}
	return rules, ruleIndex
}

func buildSARIFResults(results []matcher.MatchResult, ruleIndex map[string]int) []sarifResult {
	out := make([]sarifResult, 0, len(results))
	for _, r := range results {
		out = append(out, buildSARIFResult(r, ruleIndex))
	}
	return out
}

func buildSARIFResult(r matcher.MatchResult, ruleIndex map[string]int) sarifResult {
	return sarifResult{
		RuleID:    r.GHSAID,
		RuleIndex: ruleIndex[r.GHSAID],
		Level:     resultLevel(r),
		Message: sarifMessage{
			Text: formatResultMessage(r),
		},
		Locations: buildLocations(r),
		Properties: map[string]interface{}{
			"state":      string(r.State),
			"confidence": string(r.Confidence),
			"matchLevel": string(r.MatchLevel),
		},
	}
}

func buildLocations(r matcher.MatchResult) []sarifLocation {
	if len(r.Evidence) == 0 {
		return []sarifLocation{{
			PhysicalLocation: sarifPhysicalLocation{
				ArtifactLocation: sarifArtifact{URI: r.Repository},
				Region:           sarifRegion{StartLine: 1},
			},
		}}
	}

	locs := make([]sarifLocation, 0, len(r.Evidence))
	for _, ev := range r.Evidence {
		locs = append(locs, sarifLocation{
			PhysicalLocation: sarifPhysicalLocation{
				ArtifactLocation: sarifArtifact{URI: ev.FoundInFile},
				Region:           sarifRegion{StartLine: int(ev.Line) + 1},
			},
		})
	}
	return locs
}

func resultLevel(r matcher.MatchResult) string {
	if r.State == matcher.Indeterminate {
		return "note"
	}
	return mapSeverityToLevel(r.Severity)
}

func mapSeverityToLevel(severity github.Severity) string {
	switch severity {
	case github.SeverityCritical, github.SeverityHigh:
		return "error"
	default:
		return "warning"
	}
}

func formatResultMessage(r matcher.MatchResult) string {
	msg := fmt.Sprintf("[%s] %s in %s (confidence: %s, match: %s)",
		r.State, r.GHSAID, r.Package, r.Confidence, r.MatchLevel)
	if len(r.Evidence) > 0 {
		msg += fmt.Sprintf(" — %s", r.Evidence[0].SymbolChain)
	}
	return msg
}

// SARIF 2.1.0 struct types (unexported)

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string                `json:"name"`
	Version        string                `json:"version"`
	InformationURI string                `json:"informationUri"`
	Rules          []sarifReportingDesc  `json:"rules"`
}

type sarifReportingDesc struct {
	ID                   string                 `json:"id"`
	ShortDescription     sarifMessage           `json:"shortDescription"`
	DefaultConfiguration sarifConfig            `json:"defaultConfiguration"`
	HelpURI              string                 `json:"helpUri"`
	Properties           map[string]interface{} `json:"properties"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID     string                 `json:"ruleId"`
	RuleIndex  int                    `json:"ruleIndex"`
	Level      string                 `json:"level"`
	Message    sarifMessage           `json:"message"`
	Locations  []sarifLocation        `json:"locations"`
	Properties map[string]interface{} `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}
