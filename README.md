<div align="center">
<img src="assets/logo.svg" alt="mcp-doctor logo" width="96" height="96">
<h1>mcp-doctor</h1>
<p><strong><code>@omnilertlab/mcp-doctor</code> — the MCP config security scanner.</strong><br>
Find leaked secrets, dangerous permissions, tool poisoning and schema drift<br>
in Claude, Cursor, VS Code and Windsurf — before your agent finds them for you.</p>
<p><code>npx @omnilertlab/mcp-doctor</code></p>
<p><strong>100% local · no upload · no token · secrets always redacted.</strong> Free (MIT), no account, no API key — unlike cloud scanners, your config never leaves your machine. If it catches something in your config, a ⭐ <a href="https://github.com/omnilertlab/mcp-doctor">star</a> helps other MCP users find it.</p>
<p>
<a href="https://github.com/omnilertlab/mcp-doctor/actions/workflows/ci.yml"><img src="https://github.com/omnilertlab/mcp-doctor/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="MIT license"></a>
<a href="https://www.npmjs.com/package/@omnilertlab/mcp-doctor"><img src="https://img.shields.io/npm/v/%40omnilertlab%2Fmcp-doctor.svg" alt="npm"></a>
<a href="https://www.npmjs.com/package/@omnilertlab/mcp-doctor"><img src="https://img.shields.io/npm/dw/%40omnilertlab%2Fmcp-doctor.svg" alt="npm downloads per week"></a>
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
<a href="#how-it-compares">Comparison</a> ·
<a href="#free-scan-badge--for-server-authors">Free badge for authors</a> ·
<a href="https://mcp-doctor.omnilert.tech/scan?utm_source=github&utm_medium=readme&utm_campaign=free-scan">Free scan</a> ·
<a href="#48h-mcp-hardening-audit">48h audit</a> ·
<a href="documentation/README.md">Documentation</a> ·
<a href="CHANGELOG.md">Changelog</a> ·
<a href="https://glama.ai/mcp/servers/omnilertlab/mcp-doctor">Glama listing</a>
</p>
<p><a href="https://mcp-doctor.omnilert.tech"><strong>🌐 Website: mcp-doctor.omnilert.tech</strong></a></p>
<p><strong><a href="https://mcp-doctor.omnilert.tech/scan?utm_source=github&utm_medium=readme&utm_campaign=free-scan">▶ Free scan — check your MCP config in the browser, no install</a></strong><br>
<sub>Reading this on npm? <a href="https://mcp-doctor.omnilert.tech/scan?utm_source=npm&utm_medium=readme&utm_campaign=free-scan">Use this free-scan link</a> so we can tell the two apart. The scan is free; an optional paid full report / human audit is offered after it — see <a href="#48h-mcp-hardening-audit">48h audit</a>.</sub></p>
</div>
> **Your MCP config is probably leaking a key and giving an agent root. Find out in 10 seconds.**
>
> Broken server, dead binary, `spawn … ENOENT`, leaked token, unpinned `npx -y` — mcp-doctor names the exact problem and the fix, locally, with nothing transmitted.

MCP servers run with your privileges, and your agent decides when to call them.
One filesystem server pointed at `/`, one shell server, one unpinned `npx -y`
package or one hard-coded API key is all it takes. `mcp-doctor` audits every
MCP config on your machine, explains each risk in plain language, tells you
exactly how to fix it, and scores your setup from 0–100.

| 🔒 Local & private | ⚡ Zero setup | 🧪 92 tests | 📦 Zero dependencies |
|---|---|---|---|
| Nothing leaves your machine; secrets are always redacted | Auto-discovers Claude, Cursor, VS Code & Windsurf configs | CLI + MCP server modes covered end-to-end | Pure TypeScript, Node ≥ 18, MIT licensed |

## Why not Snyk / Cisco?
Cloud scanners need an account/token and send config/tool data to their API.
mcp-doctor is **100% local: no upload, no token, no account** — it never starts
your servers. We scanned 4,625 public agent config files (`mcp.json`,
`CLAUDE.md`, `SKILL.md`, `.cursorrules`, `AGENTS.md`; popular-repo biased):
mutable-default execution (unpinned `npx`/`uvx`, floating refs) was the real
exposure at 205/3,485 core snapshots (5.88%); zero-click lethal trifectas: 0.
Honest numbers, local tool. [Methodology](https://github.com/omnilertlab/agent-killcam/blob/main/docs/methodology.md).

Share your score: `npx @omnilertlab/mcp-doctor --format card > score.svg`
Weekly MCP threat digest is opt-in only (no account, unsubscribe anytime) — planned with the January launch; VS Code/Cursor extension is a later phase after the CLI gate.
Update/star notices are once-only, dismissible (`MCP_DOCTOR_NO_NOTICES=1`), silent in CI.

> **Versioning note:** the CLI on npm is versioned separately (currently
> `0.5.2` — see the npm badge above). The GitHub `v1.0.0` / `v1` tags version
> the **GitHub Action** (`action.yml`) only, so `uses: omnilertlab/mcp-doctor@v1`
> in CI and `npx @omnilertlab/mcp-doctor` are both current — they are not the
> same version line.

## Quick start

```bash
npx @omnilertlab/mcp-doctor          # scan your real configs
npx @omnilertlab/mcp-doctor demo     # 10-second demo, nothing to install
```

That's it. No config, no account, no token, nothing uploaded. Prefer a global
install? `npm install -g @omnilertlab/mcp-doctor`, then run `mcp-doctor`.
In CI, pin an exact version (`npx @omnilertlab/mcp-doctor@<version> --json`) —
a security scanner should not auto-install whatever shipped today.

## Demo

![mcp-doctor scanning a deliberately bad MCP config: critical leaked key and whole-disk filesystem access, security score 0/100](assets/demo.gif)

Real output from the bundled `examples/bad-config.json` (12 seconds, unedited findings).


```
$ npx @omnilertlab/mcp-doctor examples/bad-config.json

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
| 🧪 Tool-poisoning *signals* | Static patterns only: hidden instructions, prompt-injection phrasing, secret-exfiltration prompts, tool shadowing, invisible/bidi unicode in tool & server descriptions present in the config |
| 🔀 Schema drift | config/tool-surface changes vs an [mcp-lock](https://github.com/omnilertlab/mcp-lock) baseline — the rug-pull detector |

**Honest scope:** mcp-doctor is a static config scanner. It never starts your
MCP servers and never sees live tool lists, so it cannot prove a server is
free of tool poisoning at runtime — it flags poisoning *signals* written into
configs and descriptions, plus the permissions and secrets that make poisoning
dangerous. For live tool-surface analysis, use a scanner that connects to
servers (see comparison below); the two are complementary.

## Usage

```bash
npx @omnilertlab/mcp-doctor                       # auto-discover all client configs
npx @omnilertlab/mcp-doctor ~/.cursor/mcp.json    # scan one file
npx @omnilertlab/mcp-doctor --json                # CI-friendly output
npx @omnilertlab/mcp-doctor --check-network       # probe remote servers too
npx @omnilertlab/mcp-doctor lock                  # write mcp-lock.json baseline
npx @omnilertlab/mcp-doctor --lock mcp-lock.json  # fail on schema drift
npx @omnilertlab/mcp-doctor fix ~/.cursor/mcp.json          # safe autofix, dry-run
npx @omnilertlab/mcp-doctor fix ~/.cursor/mcp.json --write  # apply (keeps .bak)
npx @omnilertlab/mcp-doctor diff before.json after.json     # score delta ▲/▼
npx @omnilertlab/mcp-doctor --format sarif --out results.sarif  # GitHub code scanning
npx @omnilertlab/mcp-doctor --format markdown               # PR-comment report
npx @omnilertlab/mcp-doctor --format html --out report.html # shareable report
npx @omnilertlab/mcp-doctor --format badge                  # score badge SVG for your README
npx @omnilertlab/mcp-doctor --format github                 # Actions annotations
npx @omnilertlab/mcp-doctor --min-score 80                  # CI gate
npx @omnilertlab/mcp-doctor --watch                         # re-scan on every config change
npx @omnilertlab/mcp-doctor explain leaked-secret           # why + how to fix a rule
npx @omnilertlab/mcp-doctor scan --no-animation             # plain output for scripts/CI (auto-off when piped)
```

Every rule, with why it matters and how to fix it, is documented at
[the rules reference](https://mcp-doctor.omnilert.tech/rules/).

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
`version` (pinned npm version; defaults to the version pinned in `action.yml`), `sarif-file`.
Outputs: `score`, `grade`, `findings`. The action runs the pinned npm
release — a security scanner should not auto-install whatever shipped today.

## Install with Homebrew

```bash
brew tap omnilertlab/tap
brew install mcp-doctor
```

Or the one-liner that needs no install at all:
`npx @omnilertlab/mcp-doctor`.

## Use it as an MCP server

`mcp-doctor` also speaks MCP itself, so your agent can audit its own setup.
Add it to any MCP client (stdio transport):

```json
{
  "mcpServers": {
    "mcp-doctor": {
      "command": "npx",
      "args": ["-y", "@omnilertlab/mcp-doctor", "serve"]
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

## Mac app (frozen)

The native Mac app is **frozen**: no new features are planned, and the CLI is
where development happens. The existing build stays available as-is for anyone
who prefers a menu-bar UI — [mcp-doctor for Mac](https://github.com/omnilertlab/mcp-doctor-mac/releases/latest)
(Apple silicon, macOS 14+) — but everything in this README works without it,
for free.

## Free scan badge — for server authors

Server authors: run the same scan your users will run, fix what it finds, and
show the result. The badge is **free** — earning it never requires a
checkout. (The optional [48h Hardening Audit](#48h-mcp-hardening-audit)
is separate human review time; it is not required for the badge and does
not affect the score.) A badge means one thing only: the published install snippet scored
**≥ 80 with zero critical/high findings** against the public
[Criteria v1.0](https://ledger.omnilert.tech/verified/criteria) on the date
shown. It is a scan result, not a guarantee, and it can be revoked if the
tool surface drifts.

```bash
npx @omnilertlab/mcp-doctor --format badge > mcp-doctor-badge.svg
```

We dogfood it: this repo's own record is public at
[ledger.omnilert.tech/verified/mcp-doctor](https://ledger.omnilert.tech/verified/mcp-doctor).
[Read the criteria](https://ledger.omnilert.tech/verified/criteria) ·
[Get the free badge](https://ledger.omnilert.tech/verified)

## How it compares

| | **mcp-doctor** (this) | [Snyk Agent Scan](https://github.com/snyk/agent-scan) | [Cisco mcp-scanner](https://github.com/cisco-ai-defense/mcp-scanner) | [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector) |
|---|---|---|---|---|
| Focus | Your local MCP **client configs**: leaked secrets, dangerous permissions, unpinned packages, dead servers | Installed agents, MCP servers and skills across many clients | MCP server/tool analysis (remote + stdio) | AI agent **skills** (`SKILL.md`, plugins) before install |
| Runs where | Fully local, static, zero runtime dependencies | Local discovery + Snyk analysis API; starts stdio servers (with consent) to fetch tool descriptions | YARA locally; optional Cisco AI Defense API and LLM analyzers | Static analysis locally; optional LLM semantic pass (`--no-llm` for static-only) |
| Account / token | **None** | Snyk API token required | API/LLM keys only for those analyzers; YARA needs none | None for static-only; provider key for LLM pass |
| Data leaving your machine | **Nothing** (opt-in `--check-network` probes only endpoints you configured) | Component info incl. MCP configs/signatures, tool names/descriptions, skill content (secrets redacted) sent to Snyk API | Whatever you send to the Cisco/LLM APIs if you enable them | Nothing in static-only mode; skill content to your LLM provider if enabled |
| Fixes | Safe autofix with diff + `.bak`, score before → after | Report | Report | Report + install recommendation |
| Price | Free, MIT | Free tier; enterprise via Snyk | Free/open source; API analyzer needs Cisco access | Free/open source |

Different tools for different jobs, honestly: Snyk gives fleet-wide agent
inventory with cloud analysis, Cisco does deep server/tool analysis, and
SkillSpector is the one to run before installing a skill. mcp-doctor answers
one narrower question — *what is my own MCP config leaking or over-permitting,
right now, without uploading it anywhere?* — and then fixes it. Run more than
one; they overlap less than they look.

## 48h MCP Hardening Audit

**Start free:** run the [free scan](https://mcp-doctor.omnilert.tech/scan?utm_source=github&utm_medium=readme&utm_campaign=free-scan)
(no install; npm readers: [this link](https://mcp-doctor.omnilert.tech/scan?utm_source=npm&utm_medium=readme&utm_campaign=free-scan))
or `npx @omnilertlab/mcp-doctor` locally. The scan, the CLI and the author
badge are free, and buying anything below never changes your score.

Want the full picture? OmniLertLab, the maintainers of mcp-doctor, offer a
fixed-scope human audit of **one MCP server/config** on top of the free
scan — a prioritised full report with concrete fixes, not just the
scanner's raw findings.

<!-- INTERIM PRICING (2027-01-01): current live price is £149 via the
     checkout link defined once below. When the new full-report checkout
     is live, swap ONLY the [audit-checkout] URL and the £149 mentions in
     this section. Do not advertise a price the checkout does not charge. -->
[audit-checkout]: https://buy.polar.sh/polar_cl_FZmpMQDlAI0CYwTdhcsEPQ91gsFkHx5bg6xue3DHrgd?utm_source=github&utm_medium=readme&utm_campaign=mcp-doctor-audit

Current price: a one-time **£149** ($189 at checkout depending on
presentment currency) — no subscription.

Within **48 hours of receiving your repo/config access details** you get:

- an mcp-doctor scan plus manual review of auth, transport, tool permissions
  and secret handling;
- a prioritised findings report with concrete fixes;
- patch suggestions / a PR-ready diff where the fix is unambiguous.

**[Book the 48h MCP Hardening Audit — £149][audit-checkout]**

After checkout, email your repo URL (or config) to `hi@omnilert.tech` from
your checkout email address. One MCP server per audit. This is a security
review, not a certification and not a guarantee that every issue will be
found, and it does not guarantee any particular score or badge outcome.
The CLI itself stays free (MIT) — the audit is optional human time, not a
paywall on checks.

## Development

```bash
npm install
npm test          # build + 91 tests (Ubuntu/Windows/macOS CI)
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

**Is it free?** Yes — the CLI is free forever (MIT, everything included), and
the author scan badge is free too. There is no paid tier to unlock checks;
the optional [48h Hardening Audit](#48h-mcp-hardening-audit) is
human review time, not a paywall. Start with the [free scan](https://mcp-doctor.omnilert.tech/scan?utm_source=github&utm_medium=readme&utm_campaign=free-scan).
The Mac app is frozen (see above); you do not need it.

**Which mcp-doctor is this?** This is the scoped package
`@omnilertlab/mcp-doctor` — the MCP **config** scanner. Other unrelated tools
share the `mcp-doctor` name; always install with the `@omnilertlab` scope.

**Does it send my config anywhere?** No. The CLI and Mac scan are fully local,
zero runtime dependencies, secrets always redacted in output. Analytics and
crash reporting are opt-in and off by default (`mcp-doctor telemetry
on|off|status|preview|delete`, aggregate counts only, `DO_NOT_TRACK` honoured).
Scanning itself makes no network calls unless you pass `--check-network`.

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
[Free scan badge](documentation/verified.md).
Release history: [CHANGELOG.md](CHANGELOG.md).

## Contributing

Issues and PRs welcome — especially new secret patterns, dangerous-command
signatures, and client config locations. Run `npm test` before submitting.

## License

MIT © OmniLertLab. If this caught something scary in your config, a ⭐ helps other
people find it before their agent does something creative.
