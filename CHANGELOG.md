# Changelog

All notable changes to `@omnilertlab/mcp-doctor` (CLI + MCP server).
Format follows [Keep a Changelog](https://keepachangelog.com); versions are
the npm releases.

## 0.5.2

- **Fix: `--version` now reports the real package version.** 0.5.1 shipped
  with a stale internal version string, so `mcp-doctor --version` (and the
  SARIF `tool.driver.version`) printed `0.5.0`. The string now matches
  `package.json`, and a regression test fails the build if they drift again
  (this also keeps the Homebrew formula's `--version` test honest) (#14).
- **Docs**: mcp-lock links point to its now-public GitHub repo.

## 0.5.1

- Patch release on npm (see the GitHub release notes for v0.5.1).

## 0.5.0

- **Instruction-file scanning**: `SKILL.md`, `CLAUDE.md`, `.cursorrules`
  (and `.cursor/rules/*.mdc`) are scanned alongside MCP configs — hidden
  directives, prompt-injection phrasing, exfiltration instructions,
  bidi/zero-width unicode smuggling, directive-bearing HTML comments,
  dangerous commands (`curl|sh`, `rm -rf /`, `chmod 777`), wildcard shell
  grants and hard-coded secrets. Pass them explicitly or let auto-discovery
  pick them up from the project directory. Static, local text analysis
  only; findings count toward the score.
- **Lethal-trifecta analysis**: across all configured servers, warns when
  private-data access + untrusted content + external communication are all
  present (critical when a shell server is involved), and notes two-leg
  setups at info level. Capabilities are inferred statically from
  names/commands/tools; servers are never run.
- **Autofix auto-pin**: `mcp-doctor fix` now rewrites `npx -y pkg` /
  `bunx --yes pkg` (including `--package=pkg` and `sudo npx …`) to the
  exact version the npm registry reports as `latest`. Only package names
  are sent to the registry; `--no-pin` stays fully offline. If the lookup
  fails the spec is left unpinned and reported as manual — a version is
  never guessed. Dry-run and `.bak` behaviour unchanged.
- **Honest scope wording**: tool-poisoning findings and every report
  format now state that analysis is static and local, servers are never
  started, live tool descriptions are not fetched, and a clean score does
  not prove a server or skill is safe.
- **Tests**: 40 → 85, including clean known-good fixtures (pinned
  sequential-thinking/memory/time/git, https remote, clean
  SKILL.md/CLAUDE.md/.cursorrules) asserted to produce zero findings.

## 0.4.0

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
