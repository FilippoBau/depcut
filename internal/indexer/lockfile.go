package indexer

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// LockfileFormat identifies which package manager produced the lockfile.
type LockfileFormat string

const (
	LockfileNPM  LockfileFormat = "npm"
	LockfileYarn LockfileFormat = "yarn"
	LockfilePNPM LockfileFormat = "pnpm"
)

// DepGraph represents the dependency graph extracted from a lockfile.
// Edges use package names only (no versions) — multiple versions of the
// same package collapse into one node. This is intentional: we need to
// know IF a package is in the tree, not which exact version. Version
// matching is handled upstream via the alert's VulnerableVersionRange.
type DepGraph struct {
	Format     LockfileFormat
	DirectDeps []string            // top-level dependency names
	Edges      map[string][]string // pkg name → dependency names
	Versions   map[string]string   // pkg name → installed version (first seen wins)
}

// lockfilePriority defines the search order when multiple lockfiles exist.
// pnpm-lock.yaml is preferred because pnpm workspaces are the most
// explicit about dependency relationships.
var lockfilePriority = []string{
	"pnpm-lock.yaml",
	"yarn.lock",
	"package-lock.json",
}

// DetectLockfile searches dir for a known lockfile and returns the full
// path to the highest-priority one found, or empty string if none exist.
func DetectLockfile(dir string) string {
	for _, name := range lockfilePriority {
		path := filepath.Join(dir, name)
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return ""
}

// ParseLockfile reads the lockfile at path and returns its dependency graph.
// The parser is selected based on the filename.
func ParseLockfile(path string) (*DepGraph, error) {
	base := filepath.Base(path)

	switch {
	case strings.Contains(base, "package-lock") && strings.HasSuffix(base, ".json"):
		return parseNPMLockfile(path)
	case strings.Contains(base, "yarn") && strings.HasSuffix(base, ".lock"):
		return parseYarnLockfile(path)
	case strings.Contains(base, "pnpm-lock") && strings.HasSuffix(base, ".yaml"):
		return parsePNPMLockfile(path)
	default:
		return nil, fmt.Errorf("unsupported lockfile: %s", base)
	}
}

// ResolveTransitiveChain performs BFS from all direct dependencies to find
// the shortest path to the target package. Returns the chain as
// [directDep, ..., target] or nil if the target is unreachable.
// If target is a direct dependency, returns [target].
func (g *DepGraph) ResolveTransitiveChain(target string) []string {
	// Fast path: target is a direct dep.
	for _, d := range g.DirectDeps {
		if d == target {
			return []string{target}
		}
	}

	// BFS from all direct deps simultaneously.
	type queueItem struct {
		pkg  string
		path []string // chain from direct dep to this node
	}

	visited := make(map[string]bool)
	var queue []queueItem

	for _, d := range g.DirectDeps {
		visited[d] = true
		queue = append(queue, queueItem{
			pkg:  d,
			path: []string{d},
		})
	}

	for len(queue) > 0 {
		item := queue[0]
		queue = queue[1:]

		for _, dep := range g.Edges[item.pkg] {
			if dep == target {
				return append(item.path, target)
			}
			if visited[dep] {
				continue
			}
			visited[dep] = true
			newPath := make([]string, len(item.path)+1)
			copy(newPath, item.path)
			newPath[len(item.path)] = dep
			queue = append(queue, queueItem{pkg: dep, path: newPath})
		}
	}

	return nil
}

// FindReachableDirectDeps returns all direct dependencies that have a
// transitive path to target. Returns nil if no direct dep reaches the target.
func (g *DepGraph) FindReachableDirectDeps(target string) []string {
	// Fast path: target is itself a direct dep.
	for _, d := range g.DirectDeps {
		if d == target {
			return []string{target}
		}
	}

	var result []string
	for _, d := range g.DirectDeps {
		if g.canReach(d, target) {
			result = append(result, d)
		}
	}
	return result
}

// canReach performs BFS from src to determine if target is reachable.
func (g *DepGraph) canReach(src, target string) bool {
	visited := map[string]bool{src: true}
	queue := []string{src}

	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]

		for _, dep := range g.Edges[node] {
			if dep == target {
				return true
			}
			if !visited[dep] {
				visited[dep] = true
				queue = append(queue, dep)
			}
		}
	}
	return false
}

// addEdge appends dep to the edge list for pkg, avoiding duplicates.
func (g *DepGraph) addEdge(pkg, dep string) {
	for _, existing := range g.Edges[pkg] {
		if existing == dep {
			return
		}
	}
	g.Edges[pkg] = append(g.Edges[pkg], dep)
}

// setVersion records the installed version for a package (first seen wins).
func (g *DepGraph) setVersion(name, version string) {
	if version == "" {
		return
	}
	if _, ok := g.Versions[name]; !ok {
		g.Versions[name] = version
	}
}

// addDirectDep appends name to DirectDeps, avoiding duplicates.
func (g *DepGraph) addDirectDep(name string) {
	for _, d := range g.DirectDeps {
		if d == name {
			return
		}
	}
	g.DirectDeps = append(g.DirectDeps, name)
}

// DepGraphIndex maps manifest directory paths to their parsed dependency graphs.
// The key is the directory portion of the alert's ManifestPath (e.g.,
// "apikeyAuthorizerV2" for "apikeyAuthorizerV2/package-lock.json").
// Root-level lockfiles use key ".".
type DepGraphIndex map[string]*DepGraph

// ForAlert returns the DepGraph that governs the given manifest path.
// Returns nil if no matching graph exists.
func (idx DepGraphIndex) ForAlert(manifestPath string) *DepGraph {
	if idx == nil {
		return nil
	}
	dir := filepath.Dir(manifestPath)
	if dir == "" || dir == "." {
		dir = "."
	}
	return idx[dir]
}

// DetectAndParseLockfiles discovers lockfiles referenced by the given manifest
// paths (from Alert.ManifestPath), parses each one, and returns a DepGraphIndex.
// Manifest paths pointing to package.json are resolved by searching the same
// directory for a lockfile. Graphs with 0 direct deps are skipped.
func DetectAndParseLockfiles(repoRoot string, manifestPaths []string) DepGraphIndex {
	// Deduplicate by directory.
	seen := make(map[string]bool)
	var dirs []string
	for _, mp := range manifestPaths {
		dir := filepath.Dir(mp)
		if dir == "" || dir == "." {
			dir = "."
		}
		if seen[dir] {
			continue
		}
		seen[dir] = true
		dirs = append(dirs, dir)
	}

	idx := make(DepGraphIndex)
	for _, dir := range dirs {
		absDir := filepath.Join(repoRoot, dir)

		lockfilePath := DetectLockfile(absDir)
		if lockfilePath == "" {
			slog.Debug("no lockfile found for sub-package", "dir", dir)
			continue
		}

		dg, err := ParseLockfile(lockfilePath)
		if err != nil {
			slog.Warn("failed to parse sub-package lockfile",
				"dir", dir, "path", lockfilePath, "error", err)
			continue
		}

		if len(dg.DirectDeps) == 0 {
			slog.Debug("sub-package lockfile has 0 direct deps, skipping",
				"dir", dir, "format", dg.Format)
			continue
		}

		idx[dir] = dg
		slog.Info("parsed sub-package lockfile",
			"dir", dir, "format", dg.Format,
			"direct_deps", len(dg.DirectDeps))
	}

	return idx
}

// extractVersionFromKey extracts the version from a specifier like
// "express@4.18.2" or "@scope/pkg@1.0.0". Returns empty if no version found.
func extractVersionFromKey(specifier string) string {
	s := specifier
	if strings.HasPrefix(s, "@") {
		// Scoped: find the second '@'.
		idx := strings.Index(s[1:], "@")
		if idx >= 0 {
			return s[idx+2:]
		}
		return ""
	}
	if idx := strings.Index(s, "@"); idx > 0 {
		return s[idx+1:]
	}
	return ""
}

// extractPackageName extracts the npm package name from a specifier like
// "express@^4.0.0" or "@scope/pkg@~1.0". Handles scoped packages by
// looking for the second '@'.
func extractPackageName(specifier string) string {
	s := specifier
	if strings.HasPrefix(s, "@") {
		// Scoped package: find the '@' that separates name from version.
		idx := strings.Index(s[1:], "@")
		if idx >= 0 {
			return s[:idx+1]
		}
		return s
	}
	if idx := strings.Index(s, "@"); idx > 0 {
		return s[:idx]
	}
	return s
}
