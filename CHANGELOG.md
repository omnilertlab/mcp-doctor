# Changelog
## 0.3.1
- **Animated terminal UX**: banner, staged spinner, cascading findings, count-up score bar with colors on interactive terminals. Auto-disabled for pipes/CI/`NO_COLOR`/`--no-animation`, so scripts and JSON stay byte-clean. 26 tests.
## 0.3.0
- **Autofix** (`fix`, dry-run + `--write` with `.bak`): secrets → `${VAR}`, sudo/blanket flags removed, broad filesystem paths scoped, http→https, TLS re-enabled, invisible unicode stripped; score before→after; judgement calls listed as manual. Also an MCP `fix` tool (read-only).
- **Formats**: SARIF 2.1.0 (GitHub code scanning), Markdown PR report, standalone HTML report, score-badge SVG, GitHub Actions annotations (`--format`, `--out`).
- **Diff & gates**: `diff before after`, `--baseline report.json` score delta, `--min-score` CI gate, `--watch` re-scan on change, `explain <rule>` catalog + MCP `explain` tool. 23 tests.
## Unreleased
- MCP server mode: `mcp-doctor serve` (stdio) with `scan` and `score` tools, so agents can audit their own MCP setup. Registry metadata: `server.json`, `glama.json`, `smithery.yaml`. 18 tests.
- Tool-poisoning / prompt-injection / exfiltration / shadowing / suspicious-unicode checks on tool & server descriptions
- Professional repo scaffolding: CI, release workflow, issue templates, banner
## 0.1.0
- Secret, dangerous-tool, dead-server, unpinned-package and schema-drift (rug-pull) scan + security score + lock baseline. 10 tests.
