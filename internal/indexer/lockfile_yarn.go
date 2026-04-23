package indexer

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// parseYarnLockfile parses a yarn.lock file. It detects Classic v1 (custom
// format) vs Berry v2+ (YAML with __metadata) automatically.
func parseYarnLockfile(path string) (*DepGraph, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	content := string(data)
	g := &DepGraph{
		Format:   LockfileYarn,
		Edges:    make(map[string][]string),
		Versions: make(map[string]string),
	}

	if strings.Contains(content, "__metadata:") {
		if err := parseYarnBerry(g, data); err != nil {
			return nil, err
		}
	} else {
		parseYarnClassic(g, content)
	}

	// yarn.lock doesn't distinguish direct vs transitive deps.
	// Read package.json from the same directory to find direct deps.
	directDeps, err := readDirectDepsFromPackageJSON(path)
	if err != nil {
		return nil, err
	}
	for _, d := range directDeps {
		g.addDirectDep(d)
	}

	return g, nil
}

// parseYarnClassic parses Yarn Classic v1 lockfiles using a line-by-line
// state machine. This format is NOT YAML — it's a custom format:
//
//	"pkg@^range":
//	  version "x.y.z"
//	  dependencies:
//	    dep-a "^1.0"
//	    dep-b "^2.0"
func parseYarnClassic(g *DepGraph, content string) {
	lines := strings.Split(content, "\n")

	var currentPkg string
	inDeps := false

	for _, line := range lines {
		// Skip comments and empty lines.
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			if inDeps && strings.TrimSpace(line) == "" {
				inDeps = false
			}
			continue
		}

		// Header line: starts at column 0, ends with ":"
		// Examples: "express@^4.18.0:", "express@^4.18.0, express@^4.17.0:"
		if !strings.HasPrefix(line, " ") && strings.HasSuffix(strings.TrimSpace(line), ":") {
			inDeps = false
			header := strings.TrimSuffix(strings.TrimSpace(line), ":")
			// Remove surrounding quotes if present.
			header = strings.Trim(header, "\"")
			// Take the first specifier (before any comma).
			if idx := strings.Index(header, ","); idx > 0 {
				header = strings.TrimSpace(header[:idx])
				header = strings.Trim(header, "\"")
			}
			currentPkg = extractPackageName(header)
			continue
		}

		if currentPkg == "" {
			continue
		}

		trimmed := strings.TrimSpace(line)

		// version line: '  version "x.y.z"'
		if strings.HasPrefix(trimmed, "version ") {
			ver := strings.Trim(strings.TrimPrefix(trimmed, "version "), "\"")
			g.setVersion(currentPkg, ver)
		}

		// "dependencies:" marker at 2-space indent.
		if trimmed == "dependencies:" {
			inDeps = true
			continue
		}

		// Dependency entry at 4-space indent (inside dependencies block).
		if inDeps && strings.HasPrefix(line, "    ") && !strings.HasPrefix(line, "      ") {
			depName := yarnClassicDepName(trimmed)
			if depName != "" {
				g.addEdge(currentPkg, depName)
			}
			continue
		}

		// Any non-dependency 2-space indented line ends the deps block.
		if inDeps && strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "    ") {
			inDeps = false
		}
	}
}

// yarnClassicDepName extracts the dependency name from a line like:
//
//	debug "^2.6.9"
//	"@scope/pkg" "^1.0"
func yarnClassicDepName(line string) string {
	if strings.HasPrefix(line, "\"") {
		// Quoted name: "@scope/pkg" "^1.0"
		end := strings.Index(line[1:], "\"")
		if end < 0 {
			return ""
		}
		return line[1 : end+1]
	}
	// Unquoted: name "version"
	parts := strings.Fields(line)
	if len(parts) >= 1 {
		return parts[0]
	}
	return ""
}

// parseYarnBerry parses Yarn Berry v2+ lockfiles as YAML. Keys look like:
//
//	"express@npm:^4.18.0":
//	  version: 4.18.2
//	  dependencies:
//	    body-parser: "npm:1.20.1"
func parseYarnBerry(g *DepGraph, data []byte) error {
	var raw map[string]yarnBerryEntry
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("parsing yarn berry lockfile: %w", err)
	}

	for key, entry := range raw {
		if key == "__metadata" {
			continue
		}
		name := yarnBerryPackageName(key)
		if name == "" {
			continue
		}
		g.setVersion(name, entry.Version)
		for dep := range entry.Dependencies {
			g.addEdge(name, dep)
		}
	}

	return nil
}

// yarnBerryEntry represents a single package entry in a Berry lockfile.
type yarnBerryEntry struct {
	Version      string            `yaml:"version"`
	Dependencies map[string]string `yaml:"dependencies"`
}

// yarnBerryPackageName extracts the package name from a Berry key like
// "express@npm:^4.18.0" or "@scope/pkg@npm:^1.0, @scope/pkg@npm:^1.1".
func yarnBerryPackageName(key string) string {
	// Take first specifier if multiple.
	if idx := strings.Index(key, ","); idx > 0 {
		key = strings.TrimSpace(key[:idx])
	}
	// Strip protocol from version part: "express@npm:^4.18.0" → "express"
	return extractPackageName(key)
}

// readDirectDepsFromPackageJSON reads the package.json in the same directory
// as the lockfile and returns the union of dependencies and devDependencies.
func readDirectDepsFromPackageJSON(lockfilePath string) ([]string, error) {
	dir := filepath.Dir(lockfilePath)
	pkgPath := filepath.Join(dir, "package.json")

	data, err := os.ReadFile(pkgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading package.json: %w", err)
	}

	var pkg struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil, fmt.Errorf("parsing package.json: %w", err)
	}

	var deps []string
	for name := range pkg.Dependencies {
		deps = append(deps, name)
	}
	for name := range pkg.DevDependencies {
		deps = append(deps, name)
	}
	return deps, nil
}
