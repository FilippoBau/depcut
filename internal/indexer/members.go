package indexer

import (
	sitter "github.com/smacker/go-tree-sitter"
)

// ResolveMemberAccesses scans the AST for member_expression nodes and populates
// the MemberAccesses map on matching ImportRecords. Handles two cases:
//
//  1. Namespace/default imports: object matches the Alias (e.g. `_.merge`)
//  2. Named/destructured imports: object matches a Symbol (e.g. `Cookie.parse`
//     from `const { Cookie } = require('tough-cookie')`)
//
// This is a single-file, shallow resolution. It does NOT follow aliases across
// files or through intermediate variables — that's dataflow analysis territory.
func ResolveMemberAccesses(root *sitter.Node, src []byte, records []ImportRecord) {
	identifierSet := buildIdentifierSet(records)
	if len(identifierSet) == 0 {
		return
	}

	walkDFS(root, func(node *sitter.Node) {
		if node.Type() != "member_expression" {
			return
		}

		objectNode := node.ChildByFieldName("object")
		propertyNode := node.ChildByFieldName("property")
		if objectNode == nil || propertyNode == nil {
			return
		}

		// Only handle simple identifier objects (not chained member expressions).
		if objectNode.Type() != "identifier" {
			return
		}

		objectName := objectNode.Content(src)
		if _, ok := identifierSet[objectName]; !ok {
			return
		}

		memberName := propertyNode.Content(src)

		for i := range records {
			if matchesRecordIdentifier(&records[i], objectName) {
				if records[i].MemberAccesses == nil {
					records[i].MemberAccesses = make(map[string][]string)
				}
				existing := records[i].MemberAccesses[objectName]
				if !containsString(existing, memberName) {
					records[i].MemberAccesses[objectName] = append(existing, memberName)
				}
			}
		}
	})
}

// buildIdentifierSet collects all identifier names from import records that
// could appear as the object in a member expression:
//   - Alias names for namespace/default/require-namespace imports (e.g. `_` in `_.merge`)
//   - Symbol names for named/destructured imports (e.g. `Cookie` in `Cookie.parse`)
func buildIdentifierSet(records []ImportRecord) map[string]struct{} {
	set := make(map[string]struct{})
	for _, rec := range records {
		switch rec.ImportType {
		case ImportTypeNamespace, ImportTypeDefault, ImportTypeRequireNamespace:
			if rec.Alias != "" {
				set[rec.Alias] = struct{}{}
			}
		case ImportTypeNamed, ImportTypeRequireDestructured, ImportTypeReexport:
			for _, sym := range rec.Symbols {
				set[sym] = struct{}{}
			}
		}
	}
	return set
}

// matchesRecordIdentifier returns true if objectName corresponds to an
// identifier introduced by this import record (alias or destructured symbol).
func matchesRecordIdentifier(rec *ImportRecord, objectName string) bool {
	switch rec.ImportType {
	case ImportTypeNamespace, ImportTypeDefault, ImportTypeRequireNamespace:
		return rec.Alias == objectName
	case ImportTypeNamed, ImportTypeRequireDestructured, ImportTypeReexport:
		return containsString(rec.Symbols, objectName)
	default:
		return false
	}
}

func containsString(slice []string, val string) bool {
	for _, s := range slice {
		if s == val {
			return true
		}
	}
	return false
}
