# Mac app guide

mcp-doctor for Mac is the native menu-bar companion to the CLI: it watches
every MCP config on your Mac and tells you in plain language what could hurt
you - leaked keys, dangerous commands, poisoned tool descriptions, silent
schema drift. Apple Silicon (arm64); download from
[mcp-doctor.omnilert.tech](https://mcp-doctor.omnilert.tech) or the
[GitHub releases](https://github.com/omnilertlab/mcp-doctor-mac/releases).

Free fixes today. Pro catches the rug-pull tomorrow.

## Free

- Security score, findings first, with a visible **Fix** on every finding
- Manual scan across 10 clients, trust analysis, quarantine kill switch,
  vet-before-you-install
- Fix plan with projected score, reports, and your first autofix

## Pro - $19 one-time

- Continuous watching: rescans the moment a config changes
- Drift alerts against your mcp-lock baseline
- Unlimited one-click autofix (masked diff + backup first)
- Config-change timeline and weekly digest

No subscription. A 14-day Pro trial (opt-in, no card) starts from the moment
you choose it - onboarding, a paid toggle, or finishing your free fix - never
silently at install. When it expires you keep everything; watching pauses.

## Licence keys

Buy Pro and your licence key (prefix `MCPD-`) is shown on the Polar
confirmation page and in your Polar customer portal - the confirmation email
contains the portal link, not the key itself. Paste the key in Settings to
activate on up to 3 Macs. Paste is forgiving: spaces, line breaks and quotes
from copying are normalised, and activation is automatic. Everything runs
locally; licence activation sends the key and your Mac's hostname to Polar.

## Launch at login

Enable it in Settings once the app lives in `/Applications` - macOS only
allows login items from there, and the app says so instead of erroring.

Changelog: [mcp-doctor-mac CHANGELOG](https://github.com/omnilertlab/mcp-doctor-mac/blob/main/CHANGELOG.md)
