package indexer

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// parseNPMLockfile parses a package-lock.json file. It auto-detects the
// lockfileVersion (1 vs 2/3) and uses the appropriate strategy.
func parseNPMLockfile(path string) (*DepGraph, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	var raw npmLockfile
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}

	g := &DepGraph{
		Format:   LockfileNPM,
		Edges:    make(map[string][]string),
		Versions: make(map[string]string),
	}

	if raw.LockfileVersion >= 2 {
		parseNPMv2Packages(g, raw.Packages)
	} else {
		parseNPMv1Dependencies(g, raw.Dependencies)
	}

	// If the lockfile yielded 0 direct deps (common in monorepo/workspace
	// setups where the root "" entry has no dependencies), fall back to
	// reading package.json in the same directory. Without direct deps the
	// transitive resolver can't BFS and everything is marked UNREACHABLE.
	if len(g.DirectDeps) == 0 {
		directDeps, err := readDirectDepsFromPackageJSON(path)
		if err != nil {
			return nil, err
		}
		for _, d := range directDeps {
			g.addDirectDep(d)
		}
	}

	return g, nil
}

// npmLockfile is the top-level structure of package-lock.json.
type npmLockfile struct {
	LockfileVersion int                        `json:"lockfileVersion"`
	Packages        map[string]npmPackageEntry `json:"packages"`
	Dependencies    map[string]npmV1DepEntry   `json:"dependencies"`
}

// npmPackageEntry represents a single entry in the v2/v3 "packages" map.
type npmPackageEntry struct {
	Version         string            `json:"version"`
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
}

// npmV1DepEntry represents a single entry in the v1 nested "dependencies" map.
type npmV1DepEntry struct {
	Version      string                   `json:"version"`
	Requires     map[string]string        `json:"requires"`
	Dependencies map[string]npmV1DepEntry `json:"dependencies"`
}

// parseNPMv2Packages processes the v2/v3 flat "packages" map.
// The root entry (key "") contains direct dependencies. Other entries
// are keyed by node_modules paths like "node_modules/express".
//
// In monorepo/workspace setups, workspace members appear as entries
// WITHOUT the "node_modules/" prefix (e.g. "jwtAuthorizer" or
// "packages/foo"). Their dependencies are treated as direct deps
// since they represent first-party code that imports packages.
func parseNPMv2Packages(g *DepGraph, packages map[string]npmPackageEntry) {
	// Root entry holds direct dependencies.
	if root, ok := packages[""]; ok {
		for name := range root.Dependencies {
			g.addDirectDep(name)
		}
		for name := range root.DevDependencies {
			g.addDirectDep(name)
		}
	}

	for key, entry := range packages {
		if key == "" {
			continue
		}

		if isWorkspaceMember(key) {
			// Workspace member: its dependencies are direct deps of the project.
			for dep := range entry.Dependencies {
				g.addDirectDep(dep)
			}
			for dep := range entry.DevDependencies {
				g.addDirectDep(dep)
			}
			continue
		}

		// External file: deps  are linked packages whose
		// node_modules entry is a symlink with no deps. The actual dependency
		// list lives here — add edges so BFS can traverse through them.
		// Entries like "../common-x/node_modules/@aws-sdk/core" contain
		// node_modules/ and should fall through to npmPackageNameFromPath.
		if strings.HasPrefix(key, "..") && !strings.Contains(key, "node_modules/") {
			name := filepath.Base(key)
			for dep := range entry.Dependencies {
				g.addEdge(name, dep)
			}
			continue
		}

		name := npmPackageNameFromPath(key)
		if name == "" {
			continue
		}
		g.setVersion(name, entry.Version)
		for dep := range entry.Dependencies {
			g.addEdge(name, dep)
		}
	}
}

// isWorkspaceMember returns true if the packages map key represents a
// workspace member rather than an installed dependency. Workspace members
// are subdirectories of the project root (no "node_modules/" in their key).
// External file: references (e.g. "../x-common") are NOT workspace members
// — their deps should not be promoted to project-level direct deps.
func isWorkspaceMember(key string) bool {
	if strings.HasPrefix(key, "..") {
		return false
	}
	return !strings.Contains(key, "node_modules/")
}

// npmPackageNameFromPath extracts the package name from a node_modules path.
// "node_modules/express" → "express"
// "node_modules/@scope/pkg" → "@scope/pkg"
// "node_modules/express/node_modules/debug" → "debug"
func npmPackageNameFromPath(path string) string {
	const prefix = "node_modules/"
	idx := strings.LastIndex(path, prefix)
	if idx < 0 {
		return ""
	}
	return path[idx+len(prefix):]
}

// parseNPMv1Dependencies processes the v1 "dependencies" map, building edges
// from each package's "requires" field. In v1 format, npm hoists all packages
// to the top level, so top-level keys are NOT just direct deps. Direct deps
// are determined separately from package.json.
func parseNPMv1Dependencies(g *DepGraph, deps map[string]npmV1DepEntry) {
	for name, entry := range deps {
		g.setVersion(name, entry.Version)
		for req := range entry.Requires {
			g.addEdge(name, req)
		}

		// Recurse into nested dependencies (version conflicts that weren't hoisted).
		if len(entry.Dependencies) > 0 {
			parseNPMv1Dependencies(g, entry.Dependencies)
		}
	}
}
