package indexer

// ImportType classifies how a symbol was imported.
type ImportType string

const (
	ImportTypeNamed               ImportType = "named_import"
	ImportTypeDefault             ImportType = "default_import"
	ImportTypeNamespace           ImportType = "namespace_import"
	ImportTypeRequireDestructured ImportType = "require_destructured"
	ImportTypeRequireNamespace    ImportType = "require_namespace"
	ImportTypeDynamic             ImportType = "dynamic_import"
	ImportTypeReexport            ImportType = "reexport"
)

// ImportRecord represents a single import/require statement extracted from a source file.
type ImportRecord struct {
	// Package is the npm package name, e.g. "tough-cookie" or "@scope/pkg".
	Package string

	// File is the path relative to the repo root, e.g. "src/http/client.ts".
	File string

	// Line is the 0-indexed row where the import statement starts.
	Line uint32

	// Column is the 0-indexed column where the import statement starts.
	Column uint32

	// ImportType classifies the import pattern (named, default, namespace, etc.).
	ImportType ImportType

	// Symbols lists the imported symbol names. ["*"] for namespace/dynamic,
	// ["default"] for default imports, [] for side-effect imports.
	Symbols []string

	// Alias is the local binding name for namespace or default imports.
	// e.g. "tough" for `import * as tough from 'tough-cookie'`.
	Alias string

	// IsReexport is true when this record came from an `export ... from` statement.
	IsReexport bool

	// RawStatement is the original source text of the import/require statement.
	RawStatement string

	// MemberAccesses maps an alias to the list of member names accessed on it
	// in the same file. Populated by ResolveMemberAccesses, not by ExtractImports.
	// e.g. {"_": ["merge", "get"]} for `_.merge(...)` and `_.get(...)`.
	MemberAccesses map[string][]string
}

// FileLanguage determines which tree-sitter grammar to use.
type FileLanguage int

const (
	LangJavaScript FileLanguage = iota
	LangTypeScript
	LangTSX
)

// IndexResult holds the output of indexing a repository or directory.
type IndexResult struct {
	Imports []ImportRecord

	// LocalFileDeps maps a parsed source file to repo-local files it reaches
	// through relative imports/requires/re-exports. Matcher scoping uses this
	// to include shared workspace code without leaking unrelated sibling apps.
	LocalFileDeps map[string][]string

	FilesParsed int
	ParseErrors int
}

// FilterConfig controls which files to include or exclude during indexing.
type FilterConfig struct {
	// IncludeTests includes *.test.*, *.spec.*, and __tests__/ directories.
	IncludeTests bool

	// ExcludeDirs is additional directory names to skip (merged with defaults).
	ExcludeDirs []string

	// MaxFileSizeBytes skips files larger than this. Zero means use default.
	MaxFileSizeBytes int64
}

const defaultMaxFileSize = 500 * 1024 // 500KB

// DefaultFilterConfig returns the default filter configuration.
func DefaultFilterConfig() FilterConfig {
	return FilterConfig{
		IncludeTests:     false,
		MaxFileSizeBytes: defaultMaxFileSize,
	}
}

func (c FilterConfig) maxFileSize() int64 {
	if c.MaxFileSizeBytes > 0 {
		return c.MaxFileSizeBytes
	}
	return defaultMaxFileSize
}
