# Distribution submissions — prepared 2026-12-19

Repo: https://github.com/omnilertlab/mcp-doctor (v0.2.0, CI green)
Server mode shipped: `node dist/index.js serve` (stdio MCP, tools: `scan`, `score`, 18 tests).
Registry metadata in repo root: `server.json`, `glama.json`, `smithery.yaml`.
Public content is English-only. Nothing below has been submitted yet — each item
names its exact blocker so it can be fired in order.

## 1. Glama — ready, needs browser login
- `glama.json` claim file is in the repo root (`maintainers: ["omnilertlab"]`).
- Action (Mehrshad's Chrome, GitHub OAuth): glama.ai/mcp/servers → Add MCP Server →
  repo `omnilertlab/mcp-doctor`, name `mcp-doctor`, description below.
- After listing, badge: `https://glama.ai/mcp/servers/omnilertlab/mcp-doctor/badges/score.svg`
  (required by awesome-mcp-servers; add it to README once it resolves).

## 2. awesome-mcp-servers (punkpeye) — entry ready, blocked on Glama badge
Category: Security (alphabetical). Entry line:

```markdown
- [omnilertlab/mcp-doctor](https://github.com/omnilertlab/mcp-doctor) ![omnilertlab/mcp-doctor MCP server](https://glama.ai/mcp/servers/omnilertlab/mcp-doctor/badges/score.svg) 📇 🏠 🍎 🪟 🐧 - Scans your MCP configs for leaked secrets, dangerous tools, tool poisoning and schema drift, with a 0-100 security score. Also a CLI and CI check.
```

PR title: `Add omnilertlab/mcp-doctor` · Fork → branch `add-mcp-doctor` → one-line diff only.
Do not open until the Glama badge URL returns 200 (their check-glama CI rejects otherwise).

## 3. Smithery — prepared, route uncertain
- `smithery.yaml` (stdio start command) is in the repo root.
- Current Smithery publishing wants a public Streamable-HTTP URL or an MCPB bundle
  (`smithery mcp publish <bundle>.mcpb -n omnilertlab/mcp-doctor`, account/API key),
  and late-2026 reports say public submission may be paused/curated.
- Next step when reopened: build MCPB bundle from `dist/` + manifest, publish, verify listing.
  Do not claim a listing until smithery.ai shows it.

## 4. Official MCP Registry — ready except npm publish
- `server.json` (name `io.github.omnilertlab/mcp-doctor`) + `mcpName` in package.json are set.
- Blocker: `@omnilertlab/mcp-doctor` is not on npm yet (publish needs owner npm 2FA).
- After npm publish: `mcp-publisher login github` → `mcp-publisher publish`, then restore
  npm badges + `npx @omnilertlab/mcp-doctor` quickstart in README.

## One-line descriptions (reuse everywhere)
- Short: "Scan your MCP configs for leaked keys, root shells and tool poisoning. Security score out."
- Dev: "Zero-dependency TypeScript MCP server + CLI, 18 tests, CI exit codes, mcp-lock drift detection."
