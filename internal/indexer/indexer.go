package indexer

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
)

// IndexRepo walks the directory tree at repoRoot, parses all JS/TS files,
// extracts imports, resolves member accesses, and returns the consolidated result.
func IndexRepo(ctx context.Context, repoRoot string, cfg FilterConfig) (IndexResult, error) {
	var result IndexResult
	knownFiles := make(map[string]struct{})
	localSpecsByFile := make(map[string][]string)

	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // skip dirs we can't read
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}

		if d.IsDir() {
			if shouldSkipDir(d.Name(), cfg) {
				return filepath.SkipDir
			}
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return nil
		}

		if shouldSkipFile(d.Name(), info.Size(), cfg) {
			return nil
		}

		relPath, _ := filepath.Rel(repoRoot, path)
		relPath = normalizeRelPath(relPath)
		lang, _, ok := languageForFile(path)
		if !ok {
			return nil
		}

		indexed, err := indexFile(ctx, path, relPath, lang)
		if err != nil {
			slog.Warn("parse error", "file", relPath, "error", err)
			result.ParseErrors++
			return nil
		}

		knownFiles[relPath] = struct{}{}
		result.FilesParsed++
		result.Imports = append(result.Imports, indexed.imports...)
		if len(indexed.localSpecs) > 0 {
			localSpecsByFile[relPath] = indexed.localSpecs
		}
		return nil
	})

	if err != nil {
		return result, fmt.Errorf("walking repo %s: %w", repoRoot, err)
	}

	result.LocalFileDeps = resolveLocalFileDeps(localSpecsByFile, knownFiles)
	return result, nil
}

type indexedFile struct {
	imports    []ImportRecord
	localSpecs []string
}

// indexFile reads, parses, extracts imports, and resolves member accesses
// for a single source file.
func indexFile(ctx context.Context, fullPath string, relPath string, lang *sitter.Language) (indexedFile, error) {
	src, err := os.ReadFile(fullPath)
	if err != nil {
		return indexedFile{}, fmt.Errorf("reading %s: %w", relPath, err)
	}

	root, err := parseFile(ctx, src, lang)
	if err != nil {
		return indexedFile{}, fmt.Errorf("parsing %s: %w", relPath, err)
	}

	records := ExtractImports(root, src, relPath)
	ResolveMemberAccesses(root, src, records)
	localSpecs := ExtractLocalDependencies(root, src)

	return indexedFile{
		imports:    records,
		localSpecs: localSpecs,
	}, nil
}

var defaultExcludeDirs = map[string]bool{
	"node_modules": true,
	"dist":         true,
	"build":        true,
	".next":        true,
	"coverage":     true,
	".git":         true,
	"vendor":       true,
	".cache":       true,
	"out":          true,
}

// shouldSkipDir returns true if the directory name matches an exclusion pattern.
func shouldSkipDir(dirName string, cfg FilterConfig) bool {
	if defaultExcludeDirs[dirName] {
		return true
	}
	if !cfg.IncludeTests && dirName == "__tests__" {
		return true
	}
	for _, d := range cfg.ExcludeDirs {
		if dirName == d {
			return true
		}
	}
	return false
}

// shouldSkipFile returns true if the file should be excluded from parsing.
func shouldSkipFile(name string, size int64, cfg FilterConfig) bool {
	ext := filepath.Ext(name)
	if !supportedExtensions[ext] {
		return true
	}
	if size > cfg.maxFileSize() {
		return true
	}
	if strings.HasSuffix(name, ".min.js") {
		return true
	}
	if strings.HasSuffix(name, ".d.ts") {
		return true
	}
	if !cfg.IncludeTests {
		if isTestFile(name) {
			return true
		}
	}
	return false
}

var supportedExtensions = map[string]bool{
	".js": true, ".jsx": true, ".mjs": true, ".cjs": true,
	".ts": true, ".tsx": true, ".mts": true, ".cts": true,
}

// isTestFile returns true if the filename matches common test file patterns.
func isTestFile(name string) bool {
	base := strings.TrimSuffix(name, filepath.Ext(name))
	// Handle double extensions like .test.js, .spec.ts
	return strings.HasSuffix(base, ".test") ||
		strings.HasSuffix(base, ".spec") ||
		strings.HasSuffix(base, "_test") ||
		strings.HasSuffix(base, "_spec")
}

func resolveLocalFileDeps(specsByFile map[string][]string, knownFiles map[string]struct{}) map[string][]string {
	if len(specsByFile) == 0 {
		return nil
	}

	edges := make(map[string][]string, len(specsByFile))
	for file, specs := range specsByFile {
		resolved := resolveLocalSpecs(file, specs, knownFiles)
		if len(resolved) > 0 {
			edges[file] = resolved
		}
	}

	return edges
}

func resolveLocalSpecs(file string, specs []string, knownFiles map[string]struct{}) []string {
	seen := make(map[string]struct{}, len(specs))
	resolved := make([]string, 0, len(specs))

	for _, spec := range specs {
		target, ok := resolveLocalSpec(file, spec, knownFiles)
		if !ok {
			continue
		}
		if _, exists := seen[target]; exists {
			continue
		}
		seen[target] = struct{}{}
		resolved = append(resolved, target)
	}

	return resolved
}

func resolveLocalSpec(file string, spec string, knownFiles map[string]struct{}) (string, bool) {
	base := normalizeRelPath(filepath.Join(filepath.Dir(file), spec))
	if filepath.Ext(base) != "" {
		_, ok := knownFiles[base]
		return base, ok
	}

	for _, candidate := range localImportCandidates(file, base) {
		if _, ok := knownFiles[candidate]; ok {
			return candidate, true
		}
	}

	return "", false
}

func localImportCandidates(importer string, base string) []string {
	exts := preferredSourceExtensions(importer)
	candidates := make([]string, 0, len(exts)*2)

	for _, ext := range exts {
		candidates = append(candidates, normalizeRelPath(base+ext))
	}
	for _, ext := range exts {
		candidates = append(candidates, normalizeRelPath(filepath.Join(base, "index"+ext)))
	}

	return candidates
}

func preferredSourceExtensions(path string) []string {
	switch filepath.Ext(path) {
	case ".ts", ".tsx", ".mts", ".cts":
		return []string{".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}
	default:
		return []string{".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
	}
}

func normalizeRelPath(path string) string {
	return filepath.ToSlash(filepath.Clean(path))
}
