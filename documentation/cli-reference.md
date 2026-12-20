# CLI reference

```text
mcp-doctor [scan] [config.json ...] [options]   scan (auto-discovers configs)
mcp-doctor fix [config.json ...] [--write]       safe autofix (dry-run by default)
mcp-doctor diff <before.json> <after.json>       score + finding delta
mcp-doctor explain <rule>                        why a rule matters + how to fix it
mcp-doctor lock [config.json ...] [--out file]   write mcp-lock.json baseline
mcp-doctor serve                                 MCP server (stdio): scan/score/fix/explain
```

With no config files, `scan`, `fix` and `lock` auto-discover configs (see
[Getting started](getting-started.md#first-scan)).

## Commands

### `scan` (default)

Audits configs and prints findings + score. Checks include hard-coded and
plain-text secrets, shell/filesystem access, sudo and blanket-permission
flags, unpinned `npx -y` / `uvx` / `bunx` packages (including Windows
`npx.cmd`), plain-HTTP remotes, dead servers, tool poisoning / prompt
injection / shadowing / suspicious unicode in descriptions, and schema drift
against an `mcp-lock` baseline.

### `fix`

Dry-run by default: prints the safe autofixes it would apply and the score
before/after. `--write` applies them and keeps a `.bak` backup next to each
file. It never invents a version pin and never deletes a server; anything
needing judgement is listed as manual.

### `diff <before.json> <after.json>`

Scans two configs and prints the score and finding delta. Exits 1 if the
score got worse.

### `explain <rule>`

Prints why a rule matters and how to fix it, e.g. `mcp-doctor explain
leaked-secret`. An unknown rule lists every known rule id.

### `lock`

Writes an `mcp-lock.json` baseline (per-server schema hashes) so later scans
can catch silent tool/schema changes (rug-pulls):

```bash
mcp-doctor lock --out mcp-lock.json
mcp-doctor scan --lock mcp-lock.json
```

### `serve`

Runs mcp-doctor itself as an MCP server over stdio. See
[MCP server mode](mcp-server.md).

## Options

| Flag | Meaning |
|---|---|
| `--format <fmt>` | `text` (default), `json`, `sarif`, `markdown`, `html`, `badge`, `github` |
| `--json` | Shorthand for `--format json` |
| `--check-network` | Probe remote (http) servers for reachability |
| `--lock <file>` | Compare against an mcp-lock baseline (schema drift) |
| `--baseline <file>` | Compare against a previous `--json` report (score delta) |
| `--fail-on <level>` | Exit 1 at/above `critical`/`high`/`medium`/`low` (default `high`) |
| `--min-score <n>` | Exit 1 if the score is below `n` (CI gate) |
| `--watch` | Re-scan whenever a config file changes |
| `--no-animation` | Plain output (also `NO_COLOR`, `CI`, non-TTY auto-disable) |
| `--write` | `fix`: actually write files (keeps a `.bak` backup) |
| `--out <file>` | Lock baseline / report output file |
| `-h`, `--help` | Help |
| `-v`, `--version` | Version |

## Output formats

- `text` - human report (animated on interactive terminals only)
- `json` - full machine-readable report
- `sarif` - SARIF 2.1.0 for GitHub code scanning
- `markdown` - PR-ready report
- `html` - standalone HTML report
- `badge` - score-badge SVG
- `github` - GitHub Actions annotations

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No findings at/above `--fail-on`, score at/above `--min-score` |
| 1 | Gate failed (findings at/above `--fail-on`, score below `--min-score`, or `diff` got worse) |
| 2 | Usage error (unknown option/format, missing file, no configs found) |
