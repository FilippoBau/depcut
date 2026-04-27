package indexer

import (
	"context"
	"path/filepath"
	"testing"
)

func TestIndexRepo_Integration(t *testing.T) {
	result, err := IndexRepo(context.Background(), fixturesDir(), DefaultFilterConfig())
	if err != nil {
		t.Fatalf("IndexRepo: %v", err)
	}
	if result.FilesParsed == 0 {
		t.Error("expected FilesParsed > 0")
	}
	if result.ParseErrors != 0 {
		t.Errorf("expected 0 parse errors, got %d", result.ParseErrors)
	}
	if len(result.Imports) == 0 {
		t.Error("expected at least one import record")
	}
}

func TestIndexRepo_ContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := IndexRepo(ctx, fixturesDir(), DefaultFilterConfig())
	if err == nil {
		t.Error("expected context cancellation error")
	}
}

func TestShouldSkipDir(t *testing.T) {
	cfg := DefaultFilterConfig()
	tests := []struct {
		name string
		skip bool
	}{
		{"node_modules", true},
		{"dist", true},
		{"build", true},
		{".next", true},
		{"coverage", true},
		{".git", true},
		{"vendor", true},
		{"__tests__", true},
		{"src", false},
		{"lib", false},
		{"internal", false},
	}
	for _, tt := range tests {
		if got := shouldSkipDir(tt.name, cfg); got != tt.skip {
			t.Errorf("shouldSkipDir(%q) = %v, want %v", tt.name, got, tt.skip)
		}
	}
}

func TestShouldSkipDir_IncludeTests(t *testing.T) {
	cfg := FilterConfig{IncludeTests: true}
	if shouldSkipDir("__tests__", cfg) {
		t.Error("__tests__ should not be skipped when IncludeTests=true")
	}
}

func TestShouldSkipFile(t *testing.T) {
	cfg := DefaultFilterConfig()
	tests := []struct {
		name string
		size int64
		skip bool
	}{
		{"app.js", 1000, false},
		{"app.ts", 1000, false},
		{"app.tsx", 1000, false},
		{"app.jsx", 1000, false},
		{"app.mts", 1000, false},
		{"app.cts", 1000, false},
		{"app.mjs", 1000, false},
		{"app.cjs", 1000, false},
		{"app.min.js", 1000, true},
		{"types.d.ts", 1000, true},
		{"app.test.js", 1000, true},
		{"app.spec.jsx", 1000, true},
		{"app.test.mts", 1000, true},
		{"app_test.cts", 1000, true},
		{"app.spec.ts", 1000, true},
		{"app_test.js", 1000, true},
		{"large.js", 600 * 1024, true},
		{"readme.md", 100, true},
		{"image.png", 100, true},
		{"app.go", 100, true},
	}
	for _, tt := range tests {
		if got := shouldSkipFile(tt.name, tt.size, cfg); got != tt.skip {
			t.Errorf("shouldSkipFile(%q, %d) = %v, want %v", tt.name, tt.size, got, tt.skip)
		}
	}
}

func TestShouldSkipFile_IncludeTests(t *testing.T) {
	cfg := FilterConfig{IncludeTests: true, MaxFileSizeBytes: defaultMaxFileSize}
	if shouldSkipFile("app.test.js", 1000, cfg) {
		t.Error("app.test.js should not be skipped when IncludeTests=true")
	}
	if shouldSkipFile("app.spec.ts", 1000, cfg) {
		t.Error("app.spec.ts should not be skipped when IncludeTests=true")
	}
	if shouldSkipFile("app.test.jsx", 1000, cfg) {
		t.Error("app.test.jsx should not be skipped when IncludeTests=true")
	}
}

func TestIsTestFile(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"app.test.js", true},
		{"app.spec.ts", true},
		{"app_test.js", true},
		{"app_spec.ts", true},
		{"app.test.tsx", true},
		{"app.spec.jsx", true},
		{"app.test.mts", true},
		{"app_test.cts", true},
		{"app.js", false},
		{"test.js", false},
		{"testing.ts", false},
	}
	for _, tt := range tests {
		if got := isTestFile(tt.name); got != tt.want {
			t.Errorf("isTestFile(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestIndexRepo_TracksLocalFileDeps(t *testing.T) {
	repoRoot := filepath.Join(fixturesDir(), "..", "repos", "monorepo_shared")

	result, err := IndexRepo(context.Background(), repoRoot, DefaultFilterConfig())
	if err != nil {
		t.Fatalf("IndexRepo: %v", err)
	}

	if got := result.LocalFileDeps["serviceA/src/app.ts"]; len(got) != 1 || got[0] != "packages/shared/entry.ts" {
		t.Fatalf("serviceA/src/app.ts deps = %v, want [packages/shared/entry.ts]", got)
	}

	if got := result.LocalFileDeps["packages/shared/entry.ts"]; len(got) != 1 || got[0] != "packages/shared/http.ts" {
		t.Fatalf("packages/shared/entry.ts deps = %v, want [packages/shared/http.ts]", got)
	}
}
