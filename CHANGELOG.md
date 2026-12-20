# Changelog

All notable changes to `@omnilertlab/mcp-doctor` (CLI + MCP server).
Format follows [Keep a Changelog](https://keepachangelog.com); versions are
the npm releases.

## Unreleased (0.4.0, pending npm publish)

- **Opt-in analytics + crash reporting, off by default**: `telemetry
  on|off|status|preview|delete`, `--telemetry/--no-telemetry`,
  `DO_NOT_TRACK` honoured, never prompts or sends in CI/non-TTY. Payload
  allowlist only (version, OS, score band, finding counts by category,
  scrubbed crash frames) — never configs, secrets, paths or server names.
  40 tests.

- **Windows + Linux support, tested**: config discovery for Claude Desktop,
  Cursor, VS Code and Windsurf on Windows (`%APPDATA%`) and Linux (`~/.config`),
  with per-platform unit tests; CI matrix now runs Ubuntu, Windows and macOS
  (Node 20/22) plus good/bad fixture scans. Windows runners (`npx.cmd`) are
  recognised for unpinned-package checks, bare commands resolve through
  `PATHEXT`, and `C:\` / `C:/` filesystem roots are critical. 33 tests.
- **Documentation**: [documentation/](documentation/README.md) - getting
  started, CLI reference, MCP server mode, CI usage, Mac app guide, Verified.

## 0.3.1

- **Animated terminal UX**: banner, staged spinner, cascading findings,
  count-up score bar with colors on interactive terminals. Auto-disabled for
  pipes/CI/`NO_COLOR`/`--no-animation`, so scripts and JSON stay byte-clean.
  26 tests.

## 0.3.0

- **Autofix** (`fix`, dry-run + `--write` with `.bak`): secrets to `${VAR}`,
  sudo/blanket flags removed, broad filesystem paths scoped, http to https,
  TLS re-enabled, invisible unicode stripped; score before/after; judgement
  calls listed as manual. Also an MCP `fix` tool (read-only).
- **Formats**: SARIF 2.1.0 (GitHub code scanning), Markdown PR report,
  standalone HTML report, score-badge SVG, GitHub Actions annotations
  (`--format`, `--out`).
- **Diff & gates**: `diff before after`, `--baseline report.json` score
  delta, `--min-score` CI gate, `--watch` re-scan on change, `explain <rule>`
  catalog + MCP `explain` tool. 23 tests.

## 0.2.0

- **MCP server mode**: `mcp-doctor serve` (stdio) with `scan`, `score`, `fix`
  and `explain` tools, so agents can audit their own MCP setup. Registry
  metadata: `server.json`, `glama.json`, `smithery.yaml`.
- Tool-poisoning / prompt-injection / exfiltration / shadowing /
  suspicious-unicode checks on tool & server descriptions.
- Professional repo scaffolding: CI, issue templates, banner.

## 0.1.0

- Secret, dangerous-tool, dead-server, unpinned-package and schema-drift
  (rug-pull) scan + security score + lock baseline. 10 tests.
