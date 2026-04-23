package indexer

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// parsePNPMLockfile parses a pnpm-lock.yaml file. It auto-detects v5/v6
// (top-level dependencies + packages map) vs v9 (importers + snapshots).
func parsePNPMLockfile(path string) (*DepGraph, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	var raw pnpmLockfile
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}

	g := &DepGraph{
		Format:   LockfilePNPM,
		Edges:    make(map[string][]string),
		Versions: make(map[string]string),
	}

	version := raw.LockfileVersion
	if isV9(version) {
		parsePNPMv9(g, raw)
	} else {
		parsePNPMv5v6(g, raw)
	}

	return g, nil
}

// pnpmLockfile is the top-level structure of pnpm-lock.yaml.
// Fields are a superset of v5, v6, and v9 formats.
type pnpmLockfile struct {
	LockfileVersion any                          `yaml:"lockfileVersion"`
	Dependencies    map[string]pnpmDepSpec       `yaml:"dependencies"`
	DevDependencies map[string]pnpmDepSpec       `yaml:"devDependencies"`
	Packages        map[string]pnpmPackageEntry  `yaml:"packages"`
	Importers       map[string]pnpmImporter      `yaml:"importers"`
	Snapshots       map[string]pnpmSnapshotEntry `yaml:"snapshots"`
}

// pnpmDepSpec handles both string ("4.18.2") and object ({version: "4.18.2"})
// forms used in different pnpm versions.
type pnpmDepSpec struct {
	Version   string
	Specifier string
}

func (s *pnpmDepSpec) UnmarshalYAML(value *yaml.Node) error {
	// Try string first (v5 format: "4.18.2").
	if value.Kind == yaml.ScalarNode {
		s.Version = value.Value
		return nil
	}
	// Object format (v6/v9: {specifier: "^4.18.0", version: "4.18.2"}).
	var obj struct {
		Version   string `yaml:"version"`
		Specifier string `yaml:"specifier"`
	}
	if err := value.Decode(&obj); err != nil {
		return err
	}
	s.Version = obj.Version
	s.Specifier = obj.Specifier
	return nil
}

// pnpmImporter represents a workspace root or workspace package in v9.
type pnpmImporter struct {
	Dependencies    map[string]pnpmDepSpec `yaml:"dependencies"`
	DevDependencies map[string]pnpmDepSpec `yaml:"devDependencies"`
}

// pnpmPackageEntry represents a single entry in the v5/v6 "packages" map.
type pnpmPackageEntry struct {
	Dependencies    map[string]string `yaml:"dependencies"`
	DevDependencies map[string]string `yaml:"devDependencies"`
}

// pnpmSnapshotEntry represents a single entry in the v9 "snapshots" map.
type pnpmSnapshotEntry struct {
	Dependencies    map[string]string `yaml:"dependencies"`
	DevDependencies map[string]string `yaml:"devDependencies"`
}

// isV9 returns true if the lockfile version indicates v9 format.
// pnpm v9 uses string "9.0" while older versions use float (e.g., 5.4).
func isV9(version any) bool {
	switch v := version.(type) {
	case string:
		return strings.HasPrefix(v, "9")
	case float64:
		return v >= 9.0
	case int:
		return v >= 9
	default:
		return false
	}
}

// parsePNPMv9 handles pnpm v9 lockfiles with importers and snapshots.
func parsePNPMv9(g *DepGraph, raw pnpmLockfile) {
	// Direct deps from the root importer.
	if root, ok := raw.Importers["."]; ok {
		for name := range root.Dependencies {
			g.addDirectDep(name)
		}
		for name := range root.DevDependencies {
			g.addDirectDep(name)
		}
	}

	// Edges from snapshots. Keys are like "express@4.18.2" or "@scope/pkg@1.0.0".
	for key, snap := range raw.Snapshots {
		name := extractPackageName(key)
		if name == "" {
			continue
		}
		g.setVersion(name, extractVersionFromKey(key))
		for dep := range snap.Dependencies {
			g.addEdge(name, dep)
		}
	}
}

// parsePNPMv5v6 handles pnpm v5/v6 lockfiles with top-level dependencies and packages.
func parsePNPMv5v6(g *DepGraph, raw pnpmLockfile) {
	// Direct deps from top-level dependencies.
	for name := range raw.Dependencies {
		g.addDirectDep(name)
	}
	for name := range raw.DevDependencies {
		g.addDirectDep(name)
	}

	// Edges from packages. Keys are like "/express/4.18.2" or "/express@4.18.2".
	for key, entry := range raw.Packages {
		name := pnpmV5PackageName(key)
		if name == "" {
			continue
		}
		g.setVersion(name, pnpmV5PackageVersion(key))
		for dep := range entry.Dependencies {
			g.addEdge(name, dep)
		}
	}
}

// pnpmV5PackageVersion extracts the version from a v5/v6 packages key.
//
//	"/express/4.18.2" → "4.18.2"
//	"/@scope/pkg/1.0.0" → "1.0.0"
//	"/express@4.18.2" → "4.18.2"
func pnpmV5PackageVersion(key string) string {
	name := pnpmV5PackageName(key)
	if name == "" {
		return ""
	}
	rest := strings.TrimPrefix(key, "/")
	rest = strings.TrimPrefix(rest, name)
	// rest is either "/4.18.2" or "@4.18.2"
	rest = strings.TrimLeft(rest, "/@")
	return rest
}

// pnpmV5PackageName extracts the package name from a v5/v6 packages key.
// Handles both "/name/version" and "/name@version" formats, including scoped packages.
//
//	"/express/4.18.2" → "express"
//	"/@scope/pkg/1.0.0" → "@scope/pkg"
//	"/express@4.18.2" → "express"
func pnpmV5PackageName(key string) string {
	// Strip leading slash.
	s := strings.TrimPrefix(key, "/")
	if s == "" {
		return ""
	}

	// Handle scoped packages: "@scope/pkg/1.0.0" or "@scope/pkg@1.0.0"
	if strings.HasPrefix(s, "@") {
		// Find the slash after scope: "@scope/pkg/1.0.0"
		slashIdx := strings.Index(s, "/")
		if slashIdx < 0 {
			return s
		}
		rest := s[slashIdx+1:]
		// Find separator after package name (either "/" or "@").
		if sepIdx := strings.IndexAny(rest, "/@"); sepIdx >= 0 {
			return s[:slashIdx+1+sepIdx]
		}
		return s
	}

	// Unscoped: "express/4.18.2" or "express@4.18.2"
	if idx := strings.IndexAny(s, "/@"); idx > 0 {
		return s[:idx]
	}
	return s
}
