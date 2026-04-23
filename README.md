# depcut

`depcut` filters Dependabot alerts by checking symbol-level reachability in the consuming repository. It does not do taint tracking or runtime reachability; it answers a narrower question fast: "is the vulnerable package and symbol imported in code we can statically observe?"

This v0.1 release supports single-repository scans only via `--repo owner/name`.

## Quick start

```bash
# Build from source
go build -o builds/depcut ./cmd/depcut

# Scan one repository and write JSON results
export GITHUB_TOKEN="ghp_..."
./builds/depcut scan --repo owner/name --output results.json

# Add LLM fallback for advisories without GHSA vulnerable_functions data
export ANTHROPIC_API_KEY="sk-ant-..."
./builds/depcut scan --repo owner/name --output results.json

# Emit SARIF for GitHub Code Scanning or downstream tooling
./builds/depcut scan --repo owner/name --sarif results.sarif

# Preview what would run without writing JSON or SARIF
./builds/depcut scan --repo owner/name --dry-run
```

## CLI surface

| Flag | Default | Description |
|------|---------|-------------|
| `--repo` | | Repository to scan in `owner/name` format |
| `--token` | `$GITHUB_TOKEN` | GitHub personal access token |
| `--anthropic-api-key` | `$ANTHROPIC_API_KEY` | Anthropic API key for the LLM fallback extractor |
| `-o, --output` | stdout | Write JSON results to a file instead of stdout |
| `--sarif` | | Write SARIF results to a file |
| `--include-tests` | false | Include test files in the import index |
| `--dry-run` | false | Run the pipeline without writing JSON or SARIF output |
| `--cache-path` | `symbol_cache.db` | Path to the SQLite symbol cache |
| `-v, --verbose` | false | Enable debug logging |

## Output model

Each alert is classified into one of three states:

| State | Meaning |
|-------|---------|
| `REACHABLE` | A vulnerable symbol was matched through a supported import pattern |
| `UNREACHABLE` | The package is not in the alert's dependency tree, or the specific symbol is not imported |
| `INDETERMINATE` | The package is imported, but the tool cannot confirm the vulnerable symbol statically |

`INDETERMINATE` is intentional. It keeps uncertainty visible instead of collapsing it into a false-safe or false-positive answer.

### Match levels

| Level | Pattern | Confidence |
|-------|---------|------------|
| `L1_named_import` | ESM named import of the vulnerable symbol | High |
| `L2_namespace_member` | Namespace/default import plus confirmed member access in the same file | High |
| `L3_import_no_member` | Package import present, but member access not confirmed | Medium |
| `L4_require_destructured` | CommonJS destructured `require()` of the vulnerable symbol | High |
| `L5_package_imported` | Package import present but symbol cannot be confirmed | Low |

## Symbol extraction

Symbols are extracted once per advisory, not once per alert. The current extractor is a 2-layer pipeline:

1. GHSA `vulnerable_functions` data when GitHub provides it.
2. LLM fallback when the GHSA advisory has no usable function list.

Extraction results are cached in SQLite indefinitely regardless of source.

## Supported scope

- Ecosystem: npm-based JavaScript and TypeScript repositories
- Import parsing: `.js`, `.mjs`, `.cjs`, `.ts`, `.tsx`
- Lockfiles: npm v1/v2/v3, Yarn classic and Berry, pnpm v5/v6/v9
- Monorepos: supported via per-alert `ManifestPath` scoping

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success, with no reachable critical/high alerts |
| `1` | Error |
| `2` | Reachable critical/high alert found |

## Project layout

```text
cmd/depcut/          CLI entrypoint and scan orchestration
internal/cache/      SQLite symbol cache
internal/extractor/  GHSA + LLM symbol extraction pipeline
internal/github/     GitHub API client and tarball download
internal/indexer/    tree-sitter import indexing and lockfile parsing
internal/matcher/    reachability classification and evidence assembly
internal/output/     JSON and SARIF emitters
testdata/            parser, lockfile, and extractor fixtures
```

## Known limitations

- No runtime reachability analysis: dead code, feature flags, and execution paths are out of scope.
- No cross-file alias tracking: re-exports and wrapper modules are not followed across files.
- Dynamic `require()` / `import()` remains `INDETERMINATE`.
- No transitive symbol flow: wrappers around vulnerable APIs are not resolved back to the original package.
- The tool is intentionally symbol-level only. If you need dataflow, use a different class of product.

## Requirements

- Go `1.24.0`
- GitHub personal access token with access to Dependabot alert APIs
- Optional Anthropic API key for LLM fallback extraction

