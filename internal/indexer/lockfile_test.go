package indexer

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"testing"
)

const fixtureDir = "../../testdata/lockfiles"

// expectedGraph encodes the canonical dependency graph shared by all fixtures:
//
//	Direct: express, lodash
//	express → body-parser, cookie, debug
//	body-parser → raw-body
//	debug → ms
//	lodash → (none)
var expectedDirectDeps = []string{"express", "lodash"}

var expectedEdges = map[string][]string{
	"express":     {"body-parser", "cookie", "debug"},
	"body-parser": {"raw-body"},
	"debug":       {"ms"},
}

// chainTests define the ResolveTransitiveChain assertions from the plan.
var chainTests = []struct {
	target string
	want   []string
}{
	{"debug", []string{"express", "debug"}},
	{"ms", []string{"express", "debug", "ms"}},
	{"raw-body", []string{"express", "body-parser", "raw-body"}},
	{"lodash", []string{"lodash"}},
	{"nonexistent", nil},
}

// assertGraph verifies that the DepGraph has the expected direct deps and edges.
func assertGraph(t *testing.T, g *DepGraph, label string) {
	t.Helper()

	// Check direct deps (order-independent).
	gotDirect := make([]string, len(g.DirectDeps))
	copy(gotDirect, g.DirectDeps)
	sort.Strings(gotDirect)

	wantDirect := make([]string, len(expectedDirectDeps))
	copy(wantDirect, expectedDirectDeps)
	sort.Strings(wantDirect)

	if !reflect.DeepEqual(gotDirect, wantDirect) {
		t.Errorf("%s: DirectDeps = %v, want %v", label, gotDirect, wantDirect)
	}

	// Check edges for packages that should have dependencies.
	for pkg, wantDeps := range expectedEdges {
		gotDeps := make([]string, len(g.Edges[pkg]))
		copy(gotDeps, g.Edges[pkg])
		sort.Strings(gotDeps)

		wd := make([]string, len(wantDeps))
		copy(wd, wantDeps)
		sort.Strings(wd)

		if !reflect.DeepEqual(gotDeps, wd) {
			t.Errorf("%s: Edges[%q] = %v, want %v", label, pkg, gotDeps, wd)
		}
	}

	// Packages with no deps should have no edges (or be absent).
	for _, leaf := range []string{"lodash", "cookie", "ms", "raw-body"} {
		if deps := g.Edges[leaf]; len(deps) > 0 {
			t.Errorf("%s: Edges[%q] = %v, want empty", label, leaf, deps)
		}
	}
}

// assertChains runs the chain resolution tests against the graph.
func assertChains(t *testing.T, g *DepGraph, label string) {
	t.Helper()
	for _, tc := range chainTests {
		got := g.ResolveTransitiveChain(tc.target)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: ResolveTransitiveChain(%q) = %v, want %v",
				label, tc.target, got, tc.want)
		}
	}
}

// NPM Tests

func TestParseNPMLockfileV3(t *testing.T) {
	path := filepath.Join(fixtureDir, "package-lock-v3.json")
	g, err := ParseLockfile(path)
	if err != nil {
		t.Fatalf("ParseLockfile() error: %v", err)
	}
	if g.Format != LockfileNPM {
		t.Errorf("Format = %q, want %q", g.Format, LockfileNPM)
	}
	assertGraph(t, g, "npm-v3")
	assertChains(t, g, "npm-v3")
}

func TestParseNPMLockfileV1(t *testing.T) {
	path := filepath.Join(fixtureDir, "package-lock-v1.json")
	g, err := ParseLockfile(path)
	if err != nil {
		t.Fatalf("ParseLockfile() error: %v", err)
	}
	if g.Format != LockfileNPM {
		t.Errorf("Format = %q, want %q", g.Format, LockfileNPM)
	}
	assertGraph(t, g, "npm-v1")
	assertChains(t, g, "npm-v1")
}

// Yarn Tests

func TestParseYarnClassic(t *testing.T) {
	path := filepath.Join(fixtureDir, "yarn-classic.lock")
	g, err := ParseLockfile(path)
	if err != nil {
		t.Fatalf("ParseLockfile() error: %v", err)
	}
	if g.Format != LockfileYarn {
		t.Errorf("Format = %q, want %q", g.Format, LockfileYarn)
	}
	assertGraph(t, g, "yarn-classic")
	assertChains(t, g, "yarn-classic")
}

func TestParseYarnBerry(t *testing.T) {
	path := filepath.Join(fixtureDir, "yarn-berry.lock")
	g, err := ParseLockfile(path)
	if err != nil {
		t.Fatalf("ParseLockfile() error: %v", err)
	}
	if g.Format != LockfileYarn {
		t.Errorf("Format = %q, want %q", g.Format, LockfileYarn)
	}
	assertGraph(t, g, "yarn-berry")
	assertChains(t, g, "yarn-berry")
}

// PNPM Tests

func TestParsePNPMLockfileV9(t *testing.T) {
	path := filepath.Join(fixtureDir, "pnpm-lock-v9.yaml")
	g, err := ParseLockfile(path)
	if err != nil {
		t.Fatalf("ParseLockfile() error: %v", err)
	}
	if g.Format != LockfilePNPM {
		t.Errorf("Format = %q, want %q", g.Format, LockfilePNPM)
	}
	assertGraph(t, g, "pnpm-v9")
	assertChains(t, g, "pnpm-v9")
}

func TestParsePNPMLockfileV6(t *testing.T) {
	path := filepath.Join(fixtureDir, "pnpm-lock-v6.yaml")
	g, err := ParseLockfile(path)
	if err != nil {
		t.Fatalf("ParseLockfile() error: %v", err)
	}
	if g.Format != LockfilePNPM {
		t.Errorf("Format = %q, want %q", g.Format, LockfilePNPM)
	}
	assertGraph(t, g, "pnpm-v6")
	assertChains(t, g, "pnpm-v6")
}

// DetectLockfile Tests

func TestDetectLockfile(t *testing.T) {
	// Setup temp dir with a package-lock.json.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}

	got := DetectLockfile(dir)
	want := filepath.Join(dir, "package-lock.json")
	if got != want {
		t.Errorf("DetectLockfile() = %q, want %q", got, want)
	}
}

func TestDetectLockfilePriority(t *testing.T) {
	// pnpm-lock.yaml should be preferred over yarn.lock.
	dir := t.TempDir()
	for _, name := range []string{"yarn.lock", "pnpm-lock.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(""), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	got := DetectLockfile(dir)
	want := filepath.Join(dir, "pnpm-lock.yaml")
	if got != want {
		t.Errorf("DetectLockfile() = %q, want %q (pnpm should win)", got, want)
	}
}

func TestDetectLockfileNone(t *testing.T) {
	dir := t.TempDir()
	if got := DetectLockfile(dir); got != "" {
		t.Errorf("DetectLockfile() = %q, want empty", got)
	}
}

// ParseLockfile dispatcher Tests

func TestParseLockfileUnsupported(t *testing.T) {
	_, err := ParseLockfile("/tmp/unknown.lock")
	if err == nil {
		t.Fatal("expected error for unsupported lockfile")
	}
}

// BFS Edge Cases

func TestResolveTransitiveChainEmptyGraph(t *testing.T) {
	g := &DepGraph{
		DirectDeps: []string{"express"},
		Edges:      map[string][]string{},
	}

	// Direct dep should still resolve.
	got := g.ResolveTransitiveChain("express")
	want := []string{"express"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}

	// Non-direct, no edges → nil.
	if got := g.ResolveTransitiveChain("other"); got != nil {
		t.Errorf("got %v, want nil", got)
	}
}

func TestResolveTransitiveChainCycle(t *testing.T) {
	// Ensure BFS doesn't infinite-loop on cycles.
	g := &DepGraph{
		DirectDeps: []string{"a"},
		Edges: map[string][]string{
			"a": {"b"},
			"b": {"c"},
			"c": {"a"}, // cycle back to a
		},
	}

	got := g.ResolveTransitiveChain("c")
	want := []string{"a", "b", "c"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// extractPackageName Tests

func TestExtractPackageName(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"express@^4.18.0", "express"},
		{"express", "express"},
		{"@scope/pkg@^1.0.0", "@scope/pkg"},
		{"@scope/pkg", "@scope/pkg"},
		{"lodash@4.17.21", "lodash"},
	}
	for _, tt := range tests {
		got := extractPackageName(tt.input)
		if got != tt.want {
			t.Errorf("extractPackageName(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

// pnpmV5PackageName Tests

func TestPnpmV5PackageName(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"/express/4.18.2", "express"},
		{"/@scope/pkg/1.0.0", "@scope/pkg"},
		{"/express@4.18.2", "express"},
		{"/", ""},
	}
	for _, tt := range tests {
		got := pnpmV5PackageName(tt.input)
		if got != tt.want {
			t.Errorf("pnpmV5PackageName(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

// npmPackageNameFromPath Tests

func TestNpmPackageNameFromPath(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"node_modules/express", "express"},
		{"node_modules/@scope/pkg", "@scope/pkg"},
		{"node_modules/express/node_modules/debug", "debug"},
		{"no-prefix", ""},
	}
	for _, tt := range tests {
		got := npmPackageNameFromPath(tt.input)
		if got != tt.want {
			t.Errorf("npmPackageNameFromPath(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

// addEdge / addDirectDep dedup Tests

func TestAddEdgeDedup(t *testing.T) {
	g := &DepGraph{Edges: map[string][]string{}}
	g.addEdge("a", "b")
	g.addEdge("a", "b") // duplicate
	g.addEdge("a", "c")

	got := g.Edges["a"]
	sort.Strings(got)
	want := []string{"b", "c"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Edges[a] = %v, want %v", got, want)
	}
}

func TestAddDirectDepDedup(t *testing.T) {
	g := &DepGraph{}
	g.addDirectDep("express")
	g.addDirectDep("express") // duplicate
	g.addDirectDep("lodash")

	got := slices.Clone(g.DirectDeps)
	sort.Strings(got)
	want := []string{"express", "lodash"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DirectDeps = %v, want %v", got, want)
	}
}

// isWorkspaceMember Tests (Bug #18)

func TestIsWorkspaceMember(t *testing.T) {
	tests := []struct {
		key  string
		want bool
	}{
		{"packages/foo", true},
		{"jwtAuthorizer", true},
		{"node_modules/express", false},
		{"node_modules/@scope/pkg", false},
		{"../x-common", false},
		{"../../shared/utils", false},
		{"node_modules/a/node_modules/b", false},
	}
	for _, tt := range tests {
		got := isWorkspaceMember(tt.key)
		if got != tt.want {
			t.Errorf("isWorkspaceMember(%q) = %v, want %v", tt.key, got, tt.want)
		}
	}
}

// FindReachableDirectDeps Tests (Bug #17)

func TestFindReachableDirectDeps_MultiplePaths(t *testing.T) {
	g := &DepGraph{
		DirectDeps: []string{"request", "superagent", "lodash"},
		Edges: map[string][]string{
			"request":    {"tough-cookie"},
			"superagent": {"tough-cookie"},
		},
	}

	got := g.FindReachableDirectDeps("tough-cookie")
	sort.Strings(got)
	want := []string{"request", "superagent"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("FindReachableDirectDeps(tough-cookie) = %v, want %v", got, want)
	}
}

func TestFindReachableDirectDeps_DirectDep(t *testing.T) {
	g := &DepGraph{
		DirectDeps: []string{"express"},
		Edges:      map[string][]string{},
	}
	got := g.FindReachableDirectDeps("express")
	want := []string{"express"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestFindReachableDirectDeps_NoPath(t *testing.T) {
	g := &DepGraph{
		DirectDeps: []string{"express"},
		Edges:      map[string][]string{"express": {"body-parser"}},
	}
	got := g.FindReachableDirectDeps("nonexistent")
	if got != nil {
		t.Errorf("got %v, want nil", got)
	}
}

func TestFindReachableDirectDeps_DeepTransitive(t *testing.T) {
	g := &DepGraph{
		DirectDeps: []string{"express", "lodash"},
		Edges: map[string][]string{
			"express":     {"body-parser"},
			"body-parser": {"raw-body"},
		},
	}
	got := g.FindReachableDirectDeps("raw-body")
	want := []string{"express"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
