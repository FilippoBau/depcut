<p align="center">
  <img src="docs/img/logo.png" alt="depcut logo" width="300">
</p>

# depcut

`depcut` cuts Dependabot noise by checking symbol-level reachability in the consuming repository.

Dependabot tells you a package version is vulnerable. `depcut` answers the next operational question: "is the vulnerable package and symbol actually imported anywhere we can statically observe?" It does not do taint tracking or runtime reachability. That narrower scope is deliberate: the goal is fast, open, low-cost triage, not full exploitability analysis.

Current scope in this branch: single-repository scans via `--repo owner/name` for npm-based JavaScript and TypeScript codebases.

## Why depcut

- Deduplicates alerts by advisory, so symbol extraction runs once per GHSA instead of once per alert.
- Uses the GitHub tarball API instead of `git clone`, which keeps setup simple and avoids `.git` overhead.
- Indexes imports with tree-sitter, which is resilient to partially broken JS/TS source.
- Stores extracted symbols in a local SQLite cache, so repeated runs stay cheap.
- Preserves uncertainty with `INDETERMINATE` instead of lying with a binary answer.

## What depcut is and is not

| depcut does | depcut does not |
|-------------|------------------|
| Match vulnerable symbols against imports visible in source | Prove runtime reachability, dead-code execution, or exploitability |
| Classify alerts into `REACHABLE`, `UNREACHABLE`, or `INDETERMINATE` | Collapse uncertainty into a misleading yes/no result |
| Work at symbol level across npm lockfiles and JS/TS imports | Track cross-file aliasing, wrappers, or dynamic runtime dispatch |
| Produce machine-readable JSON and SARIF | Replace a deeper SAST/SCA workflow when you need dataflow |

## How it works

1. Fetch open Dependabot alerts for one repository.
2. Deduplicate alerts by GHSA advisory.
3. Extract vulnerable symbols once per unique advisory, using GHSA `vulnerable_functions` first and the LLM fallback only when GHSA has no usable symbol list.
4. Download the repository tarball from GitHub and index imports with tree-sitter.
5. Parse the alert-specific lockfile graph using each alert's `ManifestPath`.
6. Match package + symbol usage and emit evidence with a three-state result.

The symbol cache lives in SQLite at `symbol_cache.db` by default and is reused across runs.

## Quick Start

Requirements:

- Go `1.24.0`
- `GITHUB_TOKEN` with access to the target repository's Dependabot alerts
- Optional `ANTHROPIC_API_KEY` for the LLM fallback extractor

```bash
# Build from source
go build -o builds/depcut ./cmd/depcut

# Scan one repository and write JSON results
export GITHUB_TOKEN="ghp_..."
./builds/depcut scan --repo owner/name --output results.json

# Enable LLM fallback for advisories with no GHSA vulnerable_functions data
export ANTHROPIC_API_KEY="sk-ant-..."
./builds/depcut scan --repo owner/name --output results.json

# Emit SARIF for GitHub Code Scanning or downstream tooling
./builds/depcut scan --repo owner/name --sarif results.sarif

# Preview the pipeline without writing JSON or SARIF
./builds/depcut scan --repo owner/name --dry-run --verbose
```

Without `--output`, JSON is written to stdout.

## CLI Surface

| Flag | Default | Description |
|------|---------|-------------|
| `--repo` | | Repository to scan in `owner/name` format |
| `--token` | `$GITHUB_TOKEN` | GitHub personal access token |
| `--anthropic-api-key` | `$ANTHROPIC_API_KEY` | Anthropic API key for the LLM fallback extractor |
| `-o, --output` | stdout | Write JSON results to a file instead of stdout |
| `--sarif` | | Write SARIF output to a file |
| `--include-tests` | false | Include `*.test.*`, `*.spec.*`, and `__tests__/` files in the import index |
| `--dry-run` | false | Execute the pipeline without writing JSON or SARIF output |
| `--cache-path` | `symbol_cache.db` | Path to the SQLite symbol cache |
| `-v, --verbose` | false | Enable debug logging |

`--dry-run` uses an in-memory cache and suppresses JSON/SARIF writes. It is for pipeline preview, not for producing artifacts.

## Supported Today

| Area | Support |
|------|---------|
| Ecosystem | npm alerts only |
| Source files | `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts`, `.cts` |
| Lockfiles | npm `package-lock.json` v1/v2/v3, Yarn classic and Berry, pnpm v5/v6/v9 |
| Repo layouts | Single-package repos and JS/TS monorepos |
| Monorepo scoping | Per-alert lockfile selection via `Alert.ManifestPath` |
| Test files | Excluded by default, opt-in with `--include-tests` |

## Output Model

Each alert is classified into one of three states:

| State | Meaning | Typical next action |
|-------|---------|---------------------|
| `REACHABLE` | A vulnerable symbol was matched through a supported import pattern | Prioritize remediation or manual confirmation |
| `UNREACHABLE` | The package is absent from the alert-specific dependency graph, or the symbol is not imported | Downgrade triage priority |
| `INDETERMINATE` | The package is imported, but the tool cannot confirm symbol usage statically | Manual follow-up if the advisory matters |

`INDETERMINATE` is intentional. It keeps uncertainty visible instead of turning ambiguous cases into false negatives or false positives.

### Match Levels

| Level | Pattern | Confidence |
|-------|---------|------------|
| `L1_named_import` | ESM named import of the vulnerable symbol | High |
| `L2_namespace_member` | Namespace/default import plus confirmed member access in the same file | High |
| `L3_import_no_member` | Package import is present, but member access is not confirmed | Medium |
| `L4_require_destructured` | CommonJS destructured `require()` of the vulnerable symbol | High |
| `L5_package_imported` | Package import is present but symbol use cannot be confirmed | Low |

## Example JSON Output

```json
{
  "tool": "depcut",
  "version": "0.1.0-dev",
  "run_id": "6f6a2a6b-8f8f-4f9e-8d39-3b6ff5a48f31",
  "timestamp": "2026-04-23T18:08:56Z",
  "results": [
    {
      "alert_number": 42,
      "repository": "acme/api",
      "ghsa_id": "GHSA-72xf-g2v4-qvf3",
      "package": "tough-cookie",
      "installed_version": "4.1.2",
      "severity": "high",
      "scope": "runtime",
      "state": "REACHABLE",
      "match_level": "L4_require_destructured",
      "confidence": "high",
      "evidence": [
        {
          "vulnerable_symbol": "Cookie",
          "found_in_file": "src/session.js",
          "line": 12,
          "column": 6,
          "import_type": "require_destructured",
          "match_level": "L4_require_destructured",
          "symbol_chain": "require('tough-cookie') -> Cookie",
          "raw_statement": "const { Cookie } = require('tough-cookie')"
        }
      ],
      "is_transitive": false,
      "manifest_path": "/package-lock.json",
      "alert_url": "https://github.com/acme/api/security/dependabot/42"
    }
  ],
  "summary": {
    "total_alerts": 1,
    "unique_advisories": 1,
    "repos_analyzed": 1,
    "reachable_alerts": 1,
    "unreachable_alerts": 0,
    "indeterminate_alerts": 0,
    "reduction_percentage": 0,
    "total_duration_seconds": 2.31,
    "llm_calls_made": 0,
    "llm_calls_cached": 0,
    "symbol_cache_hit_rate": 100
  }
}
```

The envelope always contains top-level run metadata plus per-alert results. Evidence records show the matched symbol, source file, location, import style, and raw import statement. `line` and `column` are zero-indexed, matching the parser output.

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Success, with no reachable critical/high alerts |
| `1` | Error |
| `2` | At least one reachable critical/high alert was found |

## Guarantees and Deliberate Limits

`depcut` makes a narrow set of promises:

- If a vulnerable symbol is imported through a supported pattern, it will be flagged.
- If the vulnerable package is not present in the alert-specific dependency graph, the alert will be marked `UNREACHABLE`.

It does not try to answer broader runtime questions:

- No runtime reachability analysis: dead code, feature flags, and execution paths are out of scope.
- No cross-file alias tracking: re-exports and wrappers are not followed across files.
- Dynamic `require()` / `import()` remains `INDETERMINATE`.
- No transitive symbol flow: wrappers around vulnerable APIs are not resolved back to the original package.
- No exploitability scoring: this is triage tooling, not a full attack-path engine.

If you need dataflow or exploitability analysis, use a different class of tool on top of `depcut`, not instead of it.

## Project Layout

```text
cmd/depcut/          CLI entrypoint and scan orchestration
internal/cache/      SQLite symbol cache
internal/extractor/  GHSA + LLM symbol extraction pipeline
internal/github/     GitHub API client and tarball download
internal/indexer/    tree-sitter import indexing and lockfile parsing
internal/matcher/    reachability classification and evidence assembly
internal/output/     JSON and SARIF emitters
testdata/            parser, lockfile, extractor, and repo fixtures
docs/img/            README assets
```

## Development

```bash
go test ./...
go vet ./...
go build -o builds/depcut ./cmd/depcut
```

The current in-tree CLI version string is `0.1.0-dev`.
