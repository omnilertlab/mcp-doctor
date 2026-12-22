<div align="center">
<img src="assets/logo.svg" alt="mcp-doctor logo" width="96" height="96">
<h1>mcp-doctor</h1>
<p><strong><code>@omnilertlab/mcp-doctor</code> — the MCP config security scanner.</strong><br>
Find leaked secrets, dangerous permissions, tool poisoning and schema drift<br>
in Claude, Cursor, VS Code and Windsurf — before your agent finds them for you.</p>
<p><code>npx @omnilertlab/mcp-doctor@0.3.1</code></p>
<p><strong>100% offline · zero telemetry · secrets always redacted.</strong> Free, local, no account. If it catches something in your config, a ⭐ <a href="https://github.com/omnilertlab/mcp-doctor">star</a> helps other MCP users find it.</p>
<p>
<a href="https://github.com/omnilertlab/mcp-doctor/actions/workflows/ci.yml"><img src="https://github.com/omnilertlab/mcp-doctor/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="MIT license"></a>
<a href="https://www.npmjs.com/package/@omnilertlab/mcp-doctor"><img src="https://img.shields.io/npm/v/%40omnilertlab%2Fmcp-doctor.svg" alt="npm"></a>
<a href="https://glama.ai/mcp/servers/omnilertlab/mcp-doctor"><img src="https://glama.ai/mcp/servers/omnilertlab/mcp-doctor/badges/score.svg" alt="Glama"></a>
<a href="https://registry.modelcontextprotocol.io/v0.1/servers/io.github.omnilertlab%2Fmcp-doctor/versions/latest"><img src="https://img.shields.io/badge/MCP%20Registry-io.github.omnilertlab%2Fmcp--doctor-blue.svg" alt="Official MCP Registry"></a>
<a href="https://mcpservers.org/servers/omnilertlab/mcp-doctor"><img src="https://mcpservers.org/badge.svg" alt="Listed on mcpservers.org"></a>
<a href="https://github.com/Sagargupta16/awesome-mcp-servers"><img src="https://sagargupta.online/awesome-mcp-servers/badge.svg" alt="Listed in Awesome MCP Servers"></a>
<a href="https://www.tensorblock.co/mcp/servers/github-omnilertlab-mcp-doctor-b1910885"><img src="https://mcp-index.tensorblock.co/v1/servers/github-omnilertlab-mcp-doctor-b1910885/badge.svg" alt="Indexed on TensorBlock MCP Index"></a>
<a href="https://peerpush.com/p/mcp-doctor"><img src="https://img.shields.io/badge/PeerPush-mcp--doctor-blue.svg" alt="PeerPush"></a>
<a href="https://mcprush.com/omnilertlab/doctor-mcp"><img src="https://img.shields.io/badge/mcprush-Grade_A_96%2F100-green.svg" alt="mcprush Grade A"></a>
<a href="https://ledger.omnilert.tech/verified/mcp-doctor"><img src="https://ledger-api.omnilert.tech/v1/badge/verified/mcp-doctor.svg" alt="mcp-doctor Verified"></a>
</p>
<p>
<a href="#quick-start">Quick start</a> ·
<a href="#demo">Demo</a> ·
<a href="#what-it-checks">Checks</a> ·
<a href="#use-it-as-an-mcp-server">MCP server mode</a> ·
<a href="#mac-app--pro">Mac app</a> ·
<a href="#mcp-doctor-verified--for-server-authors">Verified for authors</a> ·
<a href="documentation/README.md">Documentation</a> ·
<a href="CHANGELOG.md">Changelog</a> ·
<a href="https://glama.ai/mcp/servers/omnilertlab/mcp-doctor">Glama listing</a>
</p>
<p><a href="https://mcp-doctor.omnilert.tech"><strong>🌐 Website: mcp-doctor.omnilert.tech</strong></a></p>
</div>

> **Your MCP config is probably leaking a key and giving an agent root. Find out in 10 seconds.**
>
> Broken server, dead binary, `spawn … ENOENT`, leaked token, unpinned `npx -y` — mcp-doctor names the exact problem and the fix, locally, with nothing transmitted.

MCP servers run with your privileges, and your agent decides when to call them.
One filesystem server pointed at `/`, one shell server, one unpinned `npx -y`
package or one hard-coded API key is all it takes. `mcp-doctor` audits every
MCP config on your machine, explains each risk in plain language, tells you
exactly how to fix it, and scores your setup from 0–100.

| 🔒 Local & private | ⚡ Zero setup | 🧪 40 tests | 📦 Zero dependencies |
|---|---|---|---|
| Nothing leaves your machine; secrets are always redacted | Auto-discovers Claude, Cursor, VS Code & Windsurf configs | CLI + MCP server modes covered end-to-end | Pure TypeScript, Node ≥ 18, MIT licensed |

## Quick start

```bash
npx @omnilertlab/mcp-doctor@0.3.1
```

That's it. No config, no account, nothing leaves your machine. The version is
pinned on purpose — a security scanner should not auto-install whatever shipped
today. Prefer a global install? `npm install -g @omnilertlab/mcp-doctor@0.3.1`,
then run `mcp-doctor`. In CI: `npx @omnilertlab/mcp-doctor@0.3.1 --json`.

## Demo

```
$ node dist/index.js examples/bad-config.json

🩺 mcp-doctor — MCP config health check
   files: 1 · servers: 4

🔴 [CRITICAL] filesystem — Filesystem server exposes your whole disk/home directory
     fix: Scope it to one project directory; never /, ~ or your home folder.
🔴 [CRITICAL] shell — OpenAI/Anthropic-style API key hard-coded in env.OPENAI_API_KEY (sk-e••••ef)
     fix: Move it to your OS keychain / a secret manager and rotate the exposed key.
🟠 [HIGH] shell — Runs the MCP server as root via sudo
🟠 [HIGH] shell — This server gives the agent shell/terminal access —
     a prompt injection becomes remote code execution
🟡 [MEDIUM] filesystem — Auto-installs unpinned package
     "@modelcontextprotocol/server-filesystem" on every launch
🟡 [MEDIUM] gone — Command "definitely-not-a-real-binary-xyz" not found — dead server

Security score: 0/100  (grade F)
```

## What it checks

| Check | Examples |
|---|---|
| 🔑 Leaked secrets | `sk-…`, GitHub/AWS/Slack/Google tokens, JWTs, private keys, plain-text secret env vars (always redacted in output) |
| 💥 Dangerous tools | shell/terminal servers, filesystem at `/` or `~`, `sudo`, `curl \| sh`, `rm -rf`, `chmod 777`, `--privileged`, TLS verification off, `--allow-all` |
| 📦 Supply chain | `npx -y <unpinned-package>` auto-installing whatever ships today |
| 💀 Dead servers | missing binaries, missing server scripts, unreachable remote endpoints (`--check-network`) |
| 🧪 Tool poisoning | hidden instructions, prompt injection, secret-exfiltration prompts, tool shadowing, invisible/bidi unicode in tool & server descriptions |
| 🔀 Schema drift | config/tool-surface changes vs an [mcp-lock](https://github.com/omnilertlab/mcp-lock) baseline — the rug-pull detector |

## Usage

```bash
node dist/index.js                       # auto-discover all client configs
node dist/index.js ~/.cursor/mcp.json    # scan one file
node dist/index.js --json                # CI-friendly output
node dist/index.js --check-network       # probe remote servers too
node dist/index.js lock                  # write mcp-lock.json baseline
node dist/index.js --lock mcp-lock.json  # fail on schema drift
node dist/index.js fix ~/.cursor/mcp.json          # safe autofix, dry-run
node dist/index.js fix ~/.cursor/mcp.json --write  # apply (keeps .bak)
node dist/index.js diff before.json after.json     # score delta ▲/▼
node dist/index.js --format sarif --out results.sarif  # GitHub code scanning
node dist/index.js --format markdown               # PR-comment report
node dist/index.js --format html --out report.html # shareable report
node dist/index.js --format badge                  # score badge SVG for your README
node dist/index.js --format github                 # Actions annotations
node dist/index.js --min-score 80                  # CI gate
node dist/index.js --watch                         # re-scan on every config change
node dist/index.js explain leaked-secret           # why + how to fix a rule
node dist/index.js scan --no-animation             # plain output for scripts/CI (auto-off when piped)
```

Exit code is `1` when a finding at/above `--fail-on` (default `high`) exists — drop it in CI
or a pre-commit hook so a dangerous MCP config never lands in your repo.

Supported config shapes: `mcpServers` (Claude/Cursor/Windsurf), `servers` (VS Code),
and nested per-project `.claude.json`.

## GitHub Action — scan MCP configs in CI

Gate pull requests on your MCP config security score:

```yaml
name: MCP config scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write # only needed for the SARIF upload below
jobs:
  mcp-doctor:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: scan
        uses: omnilertlab/mcp-doctor@v1
        with:
          paths: .cursor/mcp.json .vscode/mcp.json
          fail-on: high        # critical|high|medium|low
          min-score: "80"      # 0 disables the score gate
          format: github       # text|json|sarif|markdown|github
          sarif-file: mcp-doctor.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: mcp-doctor.sarif
      - run: echo "score=${{ steps.scan.outputs.score }} grade=${{ steps.scan.outputs.grade }}"
```

Inputs: `paths` (space/newline separated), `fail-on`, `min-score`, `format`,
`version` (pinned npm version, default `0.3.1`), `sarif-file`.
Outputs: `score`, `grade`, `findings`. The action runs the pinned npm
release — a security scanner should not auto-install whatever shipped today.

## Install with Homebrew

```bash
brew tap omnilertlab/tap
brew install mcp-doctor
```

Or the one-liner that needs no install at all:
`npx @omnilertlab/mcp-doctor@0.3.1`.

## Use it as an MCP server

`mcp-doctor` also speaks MCP itself, so your agent can audit its own setup.
Add it to any MCP client (stdio transport):

```json
{
  "mcpServers": {
    "mcp-doctor": {
      "command": "npx",
      "args": ["-y", "@omnilertlab/mcp-doctor@0.3.1", "serve"]
    }
  }
}
```

From a local clone instead: `"command": "node", "args": ["/path/to/mcp-doctor/dist/index.js", "serve"]`.

Tools:

| Tool | What it returns |
|---|---|
| `scan` | Full report: findings with redacted evidence + fixes, per-server breakdown, score |
| `score` | Just the 0–100 security score, grade (A–F) and finding counts |
| `fix` | Safely auto-fixed config copy + action list + score before/after (read-only, never returns a secret) |
| `explain` | Why a rule matters and exactly how to fix it |

Both accept `paths` (config files; omit to auto-discover Claude Desktop / Cursor /
VS Code / Windsurf), an inline `config` object, `check_network`, and `lock_path`
for mcp-lock schema-drift detection. Read-only; nothing leaves your machine.

Then ask your agent: *"Use mcp-doctor to scan my MCP configs and fix anything critical."*

## Autofix — not just a report

Most scanners tell you what's wrong and leave. `mcp-doctor fix` repairs the
mechanical stuff safely: secrets move out of the file into `${VAR}` references,
`sudo` and blanket-permission flags are removed, a filesystem server pointed at
`/` is scoped to `${workspaceFolder}`, plain-HTTP remotes upgrade to HTTPS, TLS
verification is re-enabled and invisible unicode is stripped. It shows the score
before → after, keeps a `.bak` backup, and never guesses: pinning a package
version stays a manual step, listed for you. Dry-run by default.

On the bundled bad example: **score 0 (F) → 68 (C)** in one command, with the
two remaining manual pins called out.

## Why

MCP servers run with *your* privileges and your agent decides when to call them.
A filesystem server pointed at `/`, a shell server, an unpinned `npx -y` package, or a
hard-coded API key in a config that gets synced to the cloud is all it takes.
Most people have at least one of these. Now you can check.

## Mac app + Pro

Free fixes today. **Pro catches the rug-pull tomorrow.**

[**mcp-doctor for Mac**](https://github.com/omnilertlab/mcp-doctor-mac/releases/latest)
(v1.1.0, Apple Silicon, macOS 14+) is the native menu-bar version: it discovers
10 clients (the CLI covers Claude Desktop, Cursor, VS Code and Windsurf), shows
every finding with a visible **Fix** button, and scores your setup with the same
weights as the CLI. Free includes the scan, verdict, Trust tab, fix plan and
your first applied autofix.

**Pro is $19 once** — not a subscription — with a **14-day free trial, no card**:
continuous watching with alerts for new critical/high findings, schema-drift
alerts against an [mcp-lock](https://github.com/omnilertlab/mcp-lock) baseline,
unlimited one-click autofix, a config-change timeline and a weekly digest.
One licence covers 3 Macs.

[Download for Mac](https://github.com/omnilertlab/mcp-doctor-mac/releases/latest) ·
[See it in action](https://mcp-doctor.omnilert.tech/#mac)

## mcp-doctor Verified — for server authors

Authors compete on trust. **mcp-doctor Verified** is a **$49 one-time**
check-and-fix audit of what installing your server does to a user's machine:
install snippet, tool surface and schema drift, scored against the published
[Criteria v1.0](https://ledger.omnilert.tech/verified/criteria).

- **Pass bar:** score **≥ 80** with **zero critical/high** findings — stricter
  than a directory quality grade, and payment never changes the score.
- **You get:** a private findings report, PR-ready fixes, one free re-audit
  after fixes, and — on pass — a dated, revocable Verified badge linked to a
  public verification page, plus 12 months of drift monitoring
  (renewal $29/yr; the badge expires without it, which is what makes it mean
  something).
- **Honest terms:** an audit result, not a guarantee. If the re-audit still
  fails, you keep the report and fixes; no badge, and no refund except if we
  miss the 3-business-day SLA.

We dogfood it: this repo scores
[100/100](https://ledger.omnilert.tech/verified/mcp-doctor) under its own criteria.

[Get Verified — $49](https://buy.polar.sh/polar_cl_zGPg3kagWeOzlePITYXXy1gVcHGy4N5e1MrFH41x06b) ·
[Read the criteria](https://ledger.omnilert.tech/verified/criteria)

## How it compares

| | @omnilertlab/mcp-doctor | Snyk Agent Scan | Cisco mcp-scanner | CheckMCP |
|---|---|---|---|---|
| Focus | Your local MCP **configs** + install impact | Agent/MCP/skill inventory | Server/tool analysis | Hosted audit of public servers |
| Runs | Fully local, zero dependencies, no account or token | Sends tool descriptions to Snyk API, needs token | YARA/LLM analyzers, API analyzer is paid | Hosted service |
| Fix | Safe autofix with diff + backup, score before → after | Report | Report | Report |
| Price | CLI free (MIT) · Mac Pro $19 once · Verified $49 once | Free tier, enterprise via Snyk | Free, API analyzer paid | Free audits · Verified badge $79 once |

Different tools for different jobs: if you want fleet-wide agent inventory or
deep server-code analysis, Snyk and Cisco are built for that. If you want to
know what your own configs are leaking — locally, in 10 seconds, with the fix
applied — that's this.

## Development

```bash
npm install
npm test          # build + 40 tests (Ubuntu/Windows/macOS CI)
npm run scan:example
```

Zero runtime dependencies. Node ≥ 18. TypeScript.

## Score guide

| Score | Grade | Meaning |
|---:|:---:|---|
| 90–100 | A | Clean setup — keep it pinned and monitored |
| 75–89 | B | Minor hygiene issues |
| 55–74 | C | Real risks worth fixing this week |
| 35–54 | D | Dangerous permissions or exposed secrets |
| 0–34 | F | Stop and fix before your agent runs again |

## Supported clients

| Client | Auto-discovered |
|---|:---:|
| Claude Desktop | ✅ |
| Cursor | ✅ |
| VS Code | ✅ |
| Windsurf | ✅ |
| Any `mcpServers` / `servers` JSON | ✅ |

## FAQ

**Is it free?** The CLI is free forever (MIT, everything included). The Mac app
is free with an optional Pro upgrade ($19 once, 14-day no-card trial).
mcp-doctor Verified ($49 once) is an optional paid audit for server authors.

**Which mcp-doctor is this?** This is the scoped package
`@omnilertlab/mcp-doctor` — the MCP **config** scanner. Other unrelated tools
share the `mcp-doctor` name; always install with the `@omnilertlab` scope.

**Does it send my config anywhere?** No. The CLI and Mac scan are fully local,
zero runtime dependencies, secrets always redacted in output. Analytics and
crash reporting are opt-in and off by default (`mcp-doctor telemetry
on|off|status|preview|delete`, aggregate counts only, `DO_NOT_TRACK` honoured;
in 0.4.0 — the published 0.3.1 sends nothing at all). Mac Pro licence
activation sends your licence key and hostname to Polar to verify the licence
— never your configs.

**Can my agent run it?** Yes — `serve` mode exposes `scan`, `score`, `fix`, and
`explain` MCP tools, so an agent can audit its own setup and prepare safe fixes.

**CI?** `--json` plus exit code `1` on findings at/above `--fail-on` (default `high`).

**npm package?** Yes — [`@omnilertlab/mcp-doctor`](https://www.npmjs.com/package/@omnilertlab/mcp-doctor) on npm; `npx @omnilertlab/mcp-doctor` runs it with zero install.

## Documentation

Full docs live in [documentation/](documentation/README.md):
[getting started](documentation/getting-started.md) ·
[CLI reference](documentation/cli-reference.md) ·
[MCP server mode](documentation/mcp-server.md) ·
[CI usage](documentation/ci.md) ·
[Mac app guide](documentation/mac-app.md) ·
[mcp-doctor Verified](documentation/verified.md).
Release history: [CHANGELOG.md](CHANGELOG.md).

## Contributing

Issues and PRs welcome — especially new secret patterns, dangerous-command
signatures, and client config locations. Run `npm test` before submitting.

## License

MIT © OmniLertLab. If this caught something scary in your config, a ⭐ helps other
people find it before their agent does something creative.
