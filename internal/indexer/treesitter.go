package indexer

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/javascript"
	"github.com/smacker/go-tree-sitter/typescript/tsx"
	"github.com/smacker/go-tree-sitter/typescript/typescript"
)

// languageForFile returns the tree-sitter language and classification for a file path.
// Returns ok=false if the file extension is not supported.
func languageForFile(path string) (*sitter.Language, FileLanguage, bool) {
	switch filepath.Ext(path) {
	case ".js", ".jsx", ".mjs", ".cjs":
		return javascript.GetLanguage(), LangJavaScript, true
	case ".ts", ".mts", ".cts":
		return typescript.GetLanguage(), LangTypeScript, true
	case ".tsx":
		return tsx.GetLanguage(), LangTSX, true
	default:
		return nil, 0, false
	}
}

// parseFile parses source bytes with the given tree-sitter language and returns
// the root AST node. Honors context cancellation.
func parseFile(ctx context.Context, src []byte, lang *sitter.Language) (*sitter.Node, error) {
	parser := sitter.NewParser()
	parser.SetLanguage(lang)

	tree, err := parser.ParseCtx(ctx, nil, src)
	if err != nil {
		return nil, fmt.Errorf("tree-sitter parse: %w", err)
	}

	root := tree.RootNode()
	if root == nil {
		return nil, fmt.Errorf("tree-sitter returned nil root node")
	}

	return root, nil
}

// stripQuotes removes surrounding single quotes, double quotes, or backticks
// from a string literal value.
func stripQuotes(s string) string {
	return strings.Trim(s, "\"'`")
}

// isExternalPackage returns true if the module specifier refers to an npm package
// rather than a relative or absolute file path.
func isExternalPackage(spec string) bool {
	if spec == "" {
		return false
	}
	// Relative paths start with . or .., absolute paths start with /
	if strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") {
		return false
	}
	return true
}

// NormalizePackageName strips subpath segments from an npm import specifier,
// returning only the package name. Scoped packages keep the first two segments
// ("@scope/name"), unscoped keep the first ("name").
//
//	"x-common/libs/utils" → "x-common"
//	"@aws-sdk/client-s3/dist/cjs" → "@aws-sdk/client-s3"
//	"lodash" → "lodash"
func NormalizePackageName(spec string) string {
	if strings.HasPrefix(spec, "@") {
		// Scoped: @scope/name[/subpath]
		parts := strings.SplitN(spec, "/", 3)
		if len(parts) >= 2 {
			return parts[0] + "/" + parts[1]
		}
		return spec
	}
	// Unscoped: name[/subpath]
	if idx := strings.IndexByte(spec, '/'); idx != -1 {
		return spec[:idx]
	}
	return spec
}

// walkDFS performs a depth-first traversal of the AST using a tree cursor
// (efficient, avoids per-node allocation). Calls fn for every node visited.
func walkDFS(root *sitter.Node, fn func(*sitter.Node)) {
	cursor := sitter.NewTreeCursor(root)

	visitCurrent := true
	for {
		if visitCurrent {
			fn(cursor.CurrentNode())
		}

		// Try descending into first child.
		if visitCurrent && cursor.GoToFirstChild() {
			visitCurrent = true
			continue
		}

		// Try moving to next sibling.
		if cursor.GoToNextSibling() {
			visitCurrent = true
			continue
		}

		// Backtrack up until we find a sibling or exhaust the tree.
		found := false
		for cursor.GoToParent() {
			if cursor.GoToNextSibling() {
				visitCurrent = true
				found = true
				break
			}
		}
		if !found {
			return
		}
	}
}

// findChildByType returns the first direct named child of node with the given type,
// or nil if not found.
func findChildByType(node *sitter.Node, typeName string) *sitter.Node {
	for i := 0; i < int(node.NamedChildCount()); i++ {
		child := node.NamedChild(i)
		if child.Type() == typeName {
			return child
		}
	}
	return nil
}

// hasAnonymousChild checks if a node has a direct child (including anonymous tokens)
// with the given type string. Useful for detecting anonymous tokens like "*" in
// `export * from 'pkg'`.
func hasAnonymousChild(node *sitter.Node, typeName string) bool {
	for i := 0; i < int(node.ChildCount()); i++ {
		child := node.Child(i)
		if child.Type() == typeName {
			return true
		}
	}
	return false
}
