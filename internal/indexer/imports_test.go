package indexer

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func fixturesDir() string {
	_, filename, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(filename), "..", "..", "testdata", "fixtures")
}

// parseFixture reads a fixture file and returns extracted import records.
func parseFixture(t *testing.T, fixtureName string) []ImportRecord {
	t.Helper()
	path := filepath.Join(fixturesDir(), fixtureName)
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading fixture %s: %v", fixtureName, err)
	}
	lang, _, ok := languageForFile(path)
	if !ok {
		t.Fatalf("unsupported file extension: %s", fixtureName)
	}
	root, err := parseFile(context.Background(), src, lang)
	if err != nil {
		t.Fatalf("parsing fixture %s: %v", fixtureName, err)
	}
	return ExtractImports(root, src, fixtureName)
}

func TestPattern1_NamedImport(t *testing.T) {
	records := parseFixture(t, "pattern1_named_import.js")

	if len(records) != 3 {
		t.Fatalf("expected 3 records, got %d", len(records))
	}

	// import { Cookie, CookieJar } from 'tough-cookie'
	r := records[0]
	assertRecord(t, r, "tough-cookie", ImportTypeNamed, []string{"Cookie", "CookieJar"})

	// import { readFile, writeFile } from 'fs/promises'
	r = records[1]
	assertRecord(t, r, "fs/promises", ImportTypeNamed, []string{"readFile", "writeFile"})

	// import { get as httpGet, post } from 'axios'
	r = records[2]
	assertRecord(t, r, "axios", ImportTypeNamed, []string{"get", "post"})
}

func TestPattern2_DefaultImport(t *testing.T) {
	records := parseFixture(t, "pattern2_default_import.js")

	if len(records) != 2 {
		t.Fatalf("expected 2 records, got %d", len(records))
	}

	r := records[0]
	assertRecord(t, r, "tough-cookie", ImportTypeDefault, []string{"default"})
	if r.Alias != "cookie" {
		t.Errorf("expected alias 'cookie', got %q", r.Alias)
	}

	r = records[1]
	assertRecord(t, r, "express", ImportTypeDefault, []string{"default"})
	if r.Alias != "express" {
		t.Errorf("expected alias 'express', got %q", r.Alias)
	}
}

func TestPattern2_DefaultAndNamedImport(t *testing.T) {
	records := parseFixture(t, "pattern2_mixed_default_named.ts")

	if len(records) != 2 {
		t.Fatalf("expected 2 records, got %d", len(records))
	}

	defaultImport := records[0]
	assertRecord(t, defaultImport, "express", ImportTypeDefault, []string{"default"})
	if defaultImport.Alias != "express" {
		t.Errorf("expected alias 'express', got %q", defaultImport.Alias)
	}

	namedImport := records[1]
	assertRecord(t, namedImport, "express", ImportTypeNamed, []string{"Router"})
}

func TestPattern3_NamespaceImport(t *testing.T) {
	records := parseFixture(t, "pattern3_namespace_import.js")

	if len(records) != 2 {
		t.Fatalf("expected 2 records, got %d", len(records))
	}

	r := records[0]
	assertRecord(t, r, "tough-cookie", ImportTypeNamespace, []string{"*"})
	if r.Alias != "tough" {
		t.Errorf("expected alias 'tough', got %q", r.Alias)
	}

	r = records[1]
	assertRecord(t, r, "path", ImportTypeNamespace, []string{"*"})
	if r.Alias != "path" {
		t.Errorf("expected alias 'path', got %q", r.Alias)
	}
}

func TestPattern4_RequireDestructured(t *testing.T) {
	records := parseFixture(t, "pattern4_require_destructured.js")

	if len(records) != 4 {
		t.Fatalf("expected 4 records, got %d", len(records))
	}

	// const { Cookie, CookieJar } = require('tough-cookie')
	r := records[0]
	assertRecord(t, r, "tough-cookie", ImportTypeRequireDestructured, []string{"Cookie", "CookieJar"})

	// const { readFile: rf } = require('fs/promises')
	r = records[1]
	assertRecord(t, r, "fs/promises", ImportTypeRequireDestructured, []string{"readFile"})

	// let { parse } = require('url')
	r = records[2]
	assertRecord(t, r, "url", ImportTypeRequireDestructured, []string{"parse"})

	// var { get, post } = require('axios')
	r = records[3]
	assertRecord(t, r, "axios", ImportTypeRequireDestructured, []string{"get", "post"})
}

func TestPattern5_RequireNamespace(t *testing.T) {
	records := parseFixture(t, "pattern5_require_namespace.js")

	if len(records) != 4 {
		t.Fatalf("expected 4 records, got %d", len(records))
	}

	r := records[0]
	assertRecord(t, r, "tough-cookie", ImportTypeRequireNamespace, []string{"*"})
	if r.Alias != "tough" {
		t.Errorf("expected alias 'tough', got %q", r.Alias)
	}

	r = records[1]
	assertRecord(t, r, "express", ImportTypeRequireNamespace, []string{"*"})
	if r.Alias != "express" {
		t.Errorf("expected alias 'express', got %q", r.Alias)
	}

	// let/var forms
	r = records[2]
	assertRecord(t, r, "lodash", ImportTypeRequireNamespace, []string{"*"})
	if r.Alias != "lodash" {
		t.Errorf("expected alias 'lodash', got %q", r.Alias)
	}

	r = records[3]
	assertRecord(t, r, "axios", ImportTypeRequireNamespace, []string{"*"})
}

func TestPattern6_DynamicImport(t *testing.T) {
	records := parseFixture(t, "pattern6_dynamic_import.mjs")

	// Expect at least 3 dynamic imports: tough-cookie, lodash, url
	if len(records) < 3 {
		t.Fatalf("expected at least 3 records, got %d", len(records))
	}

	// All should be dynamic import type
	for _, r := range records {
		if r.ImportType != ImportTypeDynamic {
			t.Errorf("expected ImportTypeDynamic for %s, got %s", r.Package, r.ImportType)
		}
		assertSymbols(t, r, []string{"*"})
	}

	// Check specific packages
	packages := make(map[string]bool)
	for _, r := range records {
		packages[r.Package] = true
	}
	for _, pkg := range []string{"tough-cookie", "lodash", "url"} {
		if !packages[pkg] {
			t.Errorf("expected dynamic import of %q", pkg)
		}
	}
}

func TestPattern7_Reexport(t *testing.T) {
	records := parseFixture(t, "pattern7_reexport.js")

	if len(records) != 4 {
		t.Fatalf("expected 4 records, got %d", len(records))
	}

	// export { Cookie, CookieJar } from 'tough-cookie'
	r := records[0]
	assertRecord(t, r, "tough-cookie", ImportTypeReexport, []string{"Cookie", "CookieJar"})
	if !r.IsReexport {
		t.Error("expected IsReexport=true")
	}

	// export { default } from 'express'
	r = records[1]
	assertRecord(t, r, "express", ImportTypeReexport, []string{"default"})

	// export { get as httpGet } from 'axios'
	r = records[2]
	assertRecord(t, r, "axios", ImportTypeReexport, []string{"get"})

	// export * from 'lodash'
	r = records[3]
	assertRecord(t, r, "lodash", ImportTypeReexport, []string{"*"})
}

func TestMixedImports(t *testing.T) {
	records := parseFixture(t, "mixed_imports.ts")

	if len(records) != 6 {
		t.Fatalf("expected 6 records, got %d", len(records))
	}

	expected := []struct {
		pkg        string
		importType ImportType
	}{
		{"tough-cookie", ImportTypeNamed},
		{"express", ImportTypeDefault},
		{"lodash", ImportTypeNamespace},
		{"fs", ImportTypeRequireDestructured},
		{"tough-cookie", ImportTypeRequireNamespace},
		{"url", ImportTypeReexport},
	}

	for i, exp := range expected {
		if records[i].Package != exp.pkg {
			t.Errorf("record[%d]: expected package %q, got %q", i, exp.pkg, records[i].Package)
		}
		if records[i].ImportType != exp.importType {
			t.Errorf("record[%d]: expected type %s, got %s", i, exp.importType, records[i].ImportType)
		}
	}
}

func TestEdgeCases(t *testing.T) {
	records := parseFixture(t, "edge_cases.tsx")

	// Collect all packages found
	packages := make(map[string][]ImportRecord)
	for _, r := range records {
		packages[r.Package] = append(packages[r.Package], r)
	}

	// Relative imports should NOT be present
	if _, ok := packages["./utils"]; ok {
		t.Error("relative import ./utils should be skipped")
	}
	if _, ok := packages["../config"]; ok {
		t.Error("relative import ../config should be skipped")
	}

	// Type-only import should be captured (let matcher decide relevance)
	if recs, ok := packages["tough-cookie"]; !ok {
		t.Error("expected tough-cookie import (type-only + multi-line)")
	} else {
		// Should have at least 2: the type-only import, the bare require, and the multi-line import
		if len(recs) < 2 {
			t.Errorf("expected at least 2 tough-cookie records, got %d", len(recs))
		}
	}

	// require(name) with variable should NOT be present as its own record
	// (the variable 'name' is not a string literal)

	// Bare require('tough-cookie') in doSomething() should be captured
	foundBareRequire := false
	for _, r := range packages["tough-cookie"] {
		if r.ImportType == ImportTypeRequireNamespace {
			foundBareRequire = true
			break
		}
	}
	if !foundBareRequire {
		t.Error("expected bare require('tough-cookie') to be captured")
	}

	// Bare require('express') in if condition should be captured
	if _, ok := packages["express"]; !ok {
		t.Error("expected bare require('express') in if condition")
	}

	// export * from 'lodash' should be captured
	if recs, ok := packages["lodash"]; !ok {
		t.Error("expected export * from 'lodash'")
	} else {
		found := false
		for _, r := range recs {
			if r.ImportType == ImportTypeReexport {
				found = true
			}
		}
		if !found {
			t.Error("expected lodash re-export record")
		}
	}

	// Side-effect import 'reflect-metadata' should be captured
	if _, ok := packages["reflect-metadata"]; !ok {
		t.Error("expected side-effect import 'reflect-metadata'")
	}
}

func TestAdditionalSupportedExtensions(t *testing.T) {
	tests := []struct {
		fixture    string
		pkg        string
		importType ImportType
		symbols    []string
	}{
		{
			fixture:    "supported.jsx",
			pkg:        "react",
			importType: ImportTypeDefault,
			symbols:    []string{"default"},
		},
		{
			fixture:    "supported.mts",
			pkg:        "fs/promises",
			importType: ImportTypeNamed,
			symbols:    []string{"readFile"},
		},
		{
			fixture:    "supported.cts",
			pkg:        "express",
			importType: ImportTypeRequireNamespace,
			symbols:    []string{"*"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			records := parseFixture(t, tt.fixture)
			if len(records) != 1 {
				t.Fatalf("expected 1 record, got %d", len(records))
			}
			assertRecord(t, records[0], tt.pkg, tt.importType, tt.symbols)
		})
	}
}

func TestStripQuotes(t *testing.T) {
	tests := []struct {
		input, want string
	}{
		{"'tough-cookie'", "tough-cookie"},
		{`"tough-cookie"`, "tough-cookie"},
		{"`tough-cookie`", "tough-cookie"},
		{"tough-cookie", "tough-cookie"},
	}
	for _, tt := range tests {
		if got := stripQuotes(tt.input); got != tt.want {
			t.Errorf("stripQuotes(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestIsExternalPackage(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{"tough-cookie", true},
		{"@scope/pkg", true},
		{"lodash", true},
		{"fs/promises", true},
		{"./utils", false},
		{"../lib/foo", false},
		{"/absolute/path", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := isExternalPackage(tt.input); got != tt.want {
			t.Errorf("isExternalPackage(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}

// Assertion helpers

func assertRecord(t *testing.T, r ImportRecord, pkg string, importType ImportType, symbols []string) {
	t.Helper()
	if r.Package != pkg {
		t.Errorf("expected package %q, got %q", pkg, r.Package)
	}
	if r.ImportType != importType {
		t.Errorf("expected import type %s, got %s", importType, r.ImportType)
	}
	assertSymbols(t, r, symbols)
}

func assertSymbols(t *testing.T, r ImportRecord, expected []string) {
	t.Helper()
	if len(r.Symbols) != len(expected) {
		t.Errorf("expected %d symbols %v, got %d symbols %v", len(expected), expected, len(r.Symbols), r.Symbols)
		return
	}
	for i, s := range expected {
		if r.Symbols[i] != s {
			t.Errorf("symbol[%d]: expected %q, got %q", i, s, r.Symbols[i])
		}
	}
}
