package indexer

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
)

// ExtractImports walks the AST and extracts all import/require/re-export records
// for external packages. Relative imports (./foo, ../bar) are skipped.
func ExtractImports(root *sitter.Node, src []byte, filePath string) []ImportRecord {
	var records []ImportRecord
	// Track processed require call_expression nodes by start byte to avoid
	// double-counting between declaration-level and bare-require handlers.
	processed := make(map[uint32]bool)

	walkDFS(root, func(node *sitter.Node) {
		switch node.Type() {
		case "import_statement":
			records = append(records, extractESImports(node, src, filePath)...)

		case "lexical_declaration", "variable_declaration":
			recs := extractRequireFromDecl(node, src, filePath, processed)
			records = append(records, recs...)

		case "call_expression":
			if rec := extractCallExpr(node, src, filePath, processed); rec != nil {
				records = append(records, *rec)
			}

		case "export_statement":
			if rec := extractReexport(node, src, filePath); rec != nil {
				records = append(records, *rec)
			}
		}
	})

	return records
}

// ExtractLocalDependencies walks the AST and returns relative file dependencies
// referenced by imports, requires, dynamic imports, and re-exports.
func ExtractLocalDependencies(root *sitter.Node, src []byte) []string {
	var specs []string
	processed := make(map[uint32]bool)

	walkDFS(root, func(node *sitter.Node) {
		switch node.Type() {
		case "import_statement":
			if spec := extractLocalImportSpecifier(node, src); spec != "" {
				specs = append(specs, spec)
			}

		case "lexical_declaration", "variable_declaration":
			specs = append(specs, extractLocalRequireSpecifiers(node, src, processed)...)

		case "call_expression":
			if spec := extractLocalCallSpecifier(node, src, processed); spec != "" {
				specs = append(specs, spec)
			}

		case "export_statement":
			if spec := extractLocalReexportSpecifier(node, src); spec != "" {
				specs = append(specs, spec)
			}
		}
	})

	return uniqueStrings(specs)
}

// extractESImports handles import_statement nodes (Patterns 1-3 + side-effect imports).
func extractESImports(node *sitter.Node, src []byte, filePath string) []ImportRecord {
	sourceNode := node.ChildByFieldName("source")
	if sourceNode == nil {
		return nil
	}
	pkg := stripQuotes(sourceNode.Content(src))
	if !isExternalPackage(pkg) {
		return nil
	}

	pos := node.StartPoint()
	base := ImportRecord{
		Package:      pkg,
		File:         filePath,
		Line:         pos.Row,
		Column:       pos.Column,
		RawStatement: node.Content(src),
	}

	// Side-effect import: `import 'pkg'` — no import clause.
	importClause := findChildByType(node, "import_clause")
	if importClause == nil {
		base.ImportType = ImportTypeNamed
		base.Symbols = []string{}
		return []ImportRecord{base}
	}

	var records []ImportRecord

	if ident := findChildByType(importClause, "identifier"); ident != nil {
		rec := base
		rec.ImportType = ImportTypeDefault
		rec.Symbols = []string{"default"}
		rec.Alias = ident.Content(src)
		records = append(records, rec)
	}

	if named := findChildByType(importClause, "named_imports"); named != nil {
		rec := base
		rec.ImportType = ImportTypeNamed
		rec.Symbols = extractNamedImportSymbols(named, src)
		records = append(records, rec)
	}

	if ns := findChildByType(importClause, "namespace_import"); ns != nil {
		rec := base
		rec.ImportType = ImportTypeNamespace
		rec.Symbols = []string{"*"}
		if alias := findChildByType(ns, "identifier"); alias != nil {
			rec.Alias = alias.Content(src)
		}
		records = append(records, rec)
	}

	if len(records) == 0 {
		return []ImportRecord{base}
	}
	return records
}

// extractNamedImportSymbols collects symbol names from a named_imports node.
// Each child import_specifier has a "name" field (and optional "alias" field).
func extractNamedImportSymbols(namedImports *sitter.Node, src []byte) []string {
	var symbols []string
	for i := 0; i < int(namedImports.NamedChildCount()); i++ {
		spec := namedImports.NamedChild(i)
		if spec.Type() != "import_specifier" {
			continue
		}
		nameNode := spec.ChildByFieldName("name")
		if nameNode == nil {
			continue
		}
		symbols = append(symbols, nameNode.Content(src))
	}
	return symbols
}

// extractRequireFromDecl handles lexical_declaration/variable_declaration nodes.
// Looks for variable_declarator children whose init is a require() call (Patterns 4-5).
func extractRequireFromDecl(node *sitter.Node, src []byte, filePath string, processed map[uint32]bool) []ImportRecord {
	var records []ImportRecord

	for i := 0; i < int(node.NamedChildCount()); i++ {
		declarator := node.NamedChild(i)
		if declarator.Type() != "variable_declarator" {
			continue
		}

		nameNode := declarator.ChildByFieldName("name")
		valueNode := declarator.ChildByFieldName("value")
		if nameNode == nil || valueNode == nil {
			continue
		}

		pkg := findRequirePackage(valueNode, src)
		if pkg == "" {
			continue
		}
		if !isExternalPackage(pkg) {
			continue
		}

		// Mark the require call_expression as processed to prevent bare-require
		// handler from picking it up again.
		markRequireProcessed(valueNode, processed)

		pos := node.StartPoint()
		switch nameNode.Type() {
		case "object_pattern":
			// Pattern 4: const { Cookie } = require('tough-cookie')
			symbols := extractObjectPatternSymbols(nameNode, src)
			records = append(records, ImportRecord{
				Package:      pkg,
				File:         filePath,
				Line:         pos.Row,
				Column:       pos.Column,
				ImportType:   ImportTypeRequireDestructured,
				Symbols:      symbols,
				RawStatement: node.Content(src),
			})

		case "identifier":
			// Pattern 5: const tough = require('tough-cookie')
			records = append(records, ImportRecord{
				Package:      pkg,
				File:         filePath,
				Line:         pos.Row,
				Column:       pos.Column,
				ImportType:   ImportTypeRequireNamespace,
				Symbols:      []string{"*"},
				Alias:        nameNode.Content(src),
				RawStatement: node.Content(src),
			})
		}
	}

	return records
}

// findRequirePackage checks if a node is (or contains) a require('pkg') call
// and returns the package name. Returns "" if not a require call or if the
// argument is not a string literal.
func findRequirePackage(node *sitter.Node, src []byte) string {
	call := node
	// Unwrap: if the node is an await_expression, look at its child.
	if call.Type() == "await_expression" {
		if call.NamedChildCount() > 0 {
			call = call.NamedChild(0)
		}
	}
	if call.Type() != "call_expression" {
		return ""
	}

	fnNode := call.ChildByFieldName("function")
	if fnNode == nil || fnNode.Type() != "identifier" || fnNode.Content(src) != "require" {
		return ""
	}

	argsNode := call.ChildByFieldName("arguments")
	if argsNode == nil || argsNode.NamedChildCount() < 1 {
		return ""
	}

	firstArg := argsNode.NamedChild(0)
	if firstArg.Type() != "string" {
		return ""
	}

	return stripQuotes(firstArg.Content(src))
}

// extractObjectPatternSymbols collects symbol names from an object_pattern node
// in a destructured require. Handles two forms:
//   - shorthand: `{ Cookie }` → shorthand_property_identifier_pattern
//   - aliased:   `{ readFile: rf }` → pair_pattern with key + value
func extractObjectPatternSymbols(objPattern *sitter.Node, src []byte) []string {
	var symbols []string
	for i := 0; i < int(objPattern.NamedChildCount()); i++ {
		child := objPattern.NamedChild(i)
		switch child.Type() {
		case "shorthand_property_identifier_pattern":
			symbols = append(symbols, child.Content(src))
		case "pair_pattern":
			key := child.ChildByFieldName("key")
			if key != nil {
				symbols = append(symbols, key.Content(src))
			}
		}
	}
	return symbols
}

// extractCallExpr handles call_expression nodes for dynamic import (Pattern 6)
// and bare require calls not wrapped in a variable declaration.
func extractCallExpr(node *sitter.Node, src []byte, filePath string, processed map[uint32]bool) *ImportRecord {
	fnNode := node.ChildByFieldName("function")
	if fnNode == nil {
		return nil
	}

	// Pattern 6: dynamic import — `import('pkg')`
	// tree-sitter represents the import keyword as a node with type "import",
	// distinct from "identifier".
	if fnNode.Type() == "import" {
		return extractDynamicImport(node, src, filePath)
	}

	// Bare require: `doSomething(require('pkg'))` or `require('pkg').Cookie`
	if fnNode.Type() == "identifier" && fnNode.Content(src) == "require" {
		if processed[node.StartByte()] {
			return nil
		}
		processed[node.StartByte()] = true

		argsNode := node.ChildByFieldName("arguments")
		if argsNode == nil || argsNode.NamedChildCount() < 1 {
			return nil
		}
		firstArg := argsNode.NamedChild(0)
		if firstArg.Type() != "string" {
			return nil
		}
		pkg := stripQuotes(firstArg.Content(src))
		if !isExternalPackage(pkg) {
			return nil
		}

		pos := node.StartPoint()
		return &ImportRecord{
			Package:      pkg,
			File:         filePath,
			Line:         pos.Row,
			Column:       pos.Column,
			ImportType:   ImportTypeRequireNamespace,
			Symbols:      []string{"*"},
			RawStatement: node.Content(src),
		}
	}

	return nil
}

// extractDynamicImport handles `import('pkg')` expressions (Pattern 6).
func extractDynamicImport(callNode *sitter.Node, src []byte, filePath string) *ImportRecord {
	argsNode := callNode.ChildByFieldName("arguments")
	if argsNode == nil || argsNode.NamedChildCount() < 1 {
		return nil
	}

	firstArg := argsNode.NamedChild(0)
	if firstArg.Type() != "string" {
		return nil
	}

	pkg := stripQuotes(firstArg.Content(src))
	if !isExternalPackage(pkg) {
		return nil
	}

	pos := callNode.StartPoint()
	return &ImportRecord{
		Package:      pkg,
		File:         filePath,
		Line:         pos.Row,
		Column:       pos.Column,
		ImportType:   ImportTypeDynamic,
		Symbols:      []string{"*"},
		RawStatement: callNode.Content(src),
	}
}

// extractReexport handles export_statement nodes with a source field (Pattern 7).
// e.g. `export { Cookie } from 'tough-cookie'` or `export * from 'lodash'`.
func extractReexport(node *sitter.Node, src []byte, filePath string) *ImportRecord {
	sourceNode := node.ChildByFieldName("source")
	if sourceNode == nil {
		// Regular export (no re-export source), skip.
		return nil
	}

	pkg := stripQuotes(sourceNode.Content(src))
	if !isExternalPackage(pkg) {
		return nil
	}

	pos := node.StartPoint()
	rec := &ImportRecord{
		Package:      pkg,
		File:         filePath,
		Line:         pos.Row,
		Column:       pos.Column,
		ImportType:   ImportTypeReexport,
		IsReexport:   true,
		RawStatement: node.Content(src),
	}

	// export { A, B } from 'pkg' — named re-export
	exportClause := findChildByType(node, "export_clause")
	if exportClause != nil {
		rec.Symbols = extractExportSpecifierSymbols(exportClause, src)
		return rec
	}

	// export * from 'pkg' — the `*` is an anonymous token, not a named child.
	// If we have a source but no export_clause, it's a namespace re-export.
	if hasAnonymousChild(node, "*") {
		rec.Symbols = []string{"*"}
		return rec
	}

	return rec
}

// extractExportSpecifierSymbols collects symbol names from an export_clause node.
func extractExportSpecifierSymbols(exportClause *sitter.Node, src []byte) []string {
	var symbols []string
	for i := 0; i < int(exportClause.NamedChildCount()); i++ {
		spec := exportClause.NamedChild(i)
		if spec.Type() != "export_specifier" {
			continue
		}
		nameNode := spec.ChildByFieldName("name")
		if nameNode == nil {
			continue
		}
		symbols = append(symbols, nameNode.Content(src))
	}
	return symbols
}

func extractLocalImportSpecifier(node *sitter.Node, src []byte) string {
	return localSpecifierFromSource(node.ChildByFieldName("source"), src)
}

func extractLocalRequireSpecifiers(node *sitter.Node, src []byte, processed map[uint32]bool) []string {
	var specs []string

	for i := 0; i < int(node.NamedChildCount()); i++ {
		declarator := node.NamedChild(i)
		if declarator.Type() != "variable_declarator" {
			continue
		}

		valueNode := declarator.ChildByFieldName("value")
		if valueNode == nil {
			continue
		}

		spec := findRequirePackage(valueNode, src)
		if !isRelativeImportPath(spec) {
			continue
		}

		markRequireProcessed(valueNode, processed)
		specs = append(specs, spec)
	}

	return specs
}

func extractLocalCallSpecifier(node *sitter.Node, src []byte, processed map[uint32]bool) string {
	fnNode := node.ChildByFieldName("function")
	if fnNode == nil {
		return ""
	}

	if fnNode.Type() == "import" {
		return extractLocalDynamicImportSpecifier(node, src)
	}

	if fnNode.Type() != "identifier" || fnNode.Content(src) != "require" {
		return ""
	}
	if processed[node.StartByte()] {
		return ""
	}
	processed[node.StartByte()] = true

	spec := findRequirePackage(node, src)
	if !isRelativeImportPath(spec) {
		return ""
	}
	return spec
}

func extractLocalDynamicImportSpecifier(node *sitter.Node, src []byte) string {
	argsNode := node.ChildByFieldName("arguments")
	if argsNode == nil || argsNode.NamedChildCount() < 1 {
		return ""
	}

	firstArg := argsNode.NamedChild(0)
	if firstArg.Type() != "string" {
		return ""
	}

	spec := stripQuotes(firstArg.Content(src))
	if !isRelativeImportPath(spec) {
		return ""
	}
	return spec
}

func extractLocalReexportSpecifier(node *sitter.Node, src []byte) string {
	return localSpecifierFromSource(node.ChildByFieldName("source"), src)
}

func localSpecifierFromSource(sourceNode *sitter.Node, src []byte) string {
	if sourceNode == nil {
		return ""
	}

	spec := stripQuotes(sourceNode.Content(src))
	if !isRelativeImportPath(spec) {
		return ""
	}
	return spec
}

func isRelativeImportPath(spec string) bool {
	return strings.HasPrefix(spec, ".")
}

func uniqueStrings(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))

	for _, item := range items {
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}

	return out
}

// markRequireProcessed records the start byte of a require call_expression
// to prevent the bare-require handler from processing it again.
func markRequireProcessed(valueNode *sitter.Node, processed map[uint32]bool) {
	// The valueNode may be the call_expression itself, or it may wrap one
	// (e.g., await_expression). Find the actual call_expression.
	if valueNode.Type() == "call_expression" {
		processed[valueNode.StartByte()] = true
		return
	}
	// Check named children for the call_expression.
	for i := 0; i < int(valueNode.NamedChildCount()); i++ {
		child := valueNode.NamedChild(i)
		if child.Type() == "call_expression" {
			processed[child.StartByte()] = true
			return
		}
	}
}
