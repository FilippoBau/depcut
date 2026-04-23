package matcher

import (
	"fmt"

	"github.com/FilippoBau/depcut/internal/indexer"
)

// buildEvidence constructs an Evidence record from an import match.
// The SymbolChain format varies by match level to give human-readable context.
func buildEvidence(imp indexer.ImportRecord, vulnSymbol string, level MatchLevel) Evidence {
	return Evidence{
		VulnerableSymbol: vulnSymbol,
		FoundInFile:      imp.File,
		Line:             imp.Line,
		Column:           imp.Column,
		ImportType:       imp.ImportType,
		MatchLevel:       level,
		SymbolChain:      formatSymbolChain(imp, vulnSymbol, level),
		RawStatement:     imp.RawStatement,
	}
}

func formatSymbolChain(imp indexer.ImportRecord, vulnSymbol string, level MatchLevel) string {
	baseName, member := splitSymbol(vulnSymbol)

	switch level {
	case L1NamedImport, L4RequireDestructured:
		if member != "" {
			return fmt.Sprintf("%s -> %s.%s (confirmed in %s)", imp.Package, baseName, member, imp.File)
		}
		return fmt.Sprintf("%s -> %s", imp.Package, baseName)

	case L2NamespaceMember:
		return fmt.Sprintf("%s -> * as %s -> %s.%s (confirmed in %s)", imp.Package, imp.Alias, imp.Alias, baseName, imp.File)

	case L3ImportNoMember:
		return fmt.Sprintf("%s -> %s (member .%s not confirmed)", imp.Package, baseName, member)

	case L5PackageImported:
		return fmt.Sprintf("%s imported via %s", imp.Package, imp.ImportType)

	default:
		return fmt.Sprintf("%s -> %s", imp.Package, vulnSymbol)
	}
}
