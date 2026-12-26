import { effectiveRunner, extractServers, isPinnedPackage, packageNameOf, parseRunnerPackage, scanServers, scoreFindings } from "./scanner.js";
import { STATIC_SCOPE_NOTE } from "./types.js";
import type { Finding, McpServerConfig, ScanReport, Severity } from "./types.js";

export const VERSION = "0.5.1";

/* ---------------- explain: rule catalog ---------------- */
export const RULE_INFO: Record<string, { title: string; why: string; fix: string }> = {
  "leaked-secret": { title: "Hard-coded secret", why: "Configs get synced, committed and pasted into issues. A key in the file is a key in every copy of the file.", fix: "Move it to a keychain/secret manager, inject at launch, rotate the exposed key. `mcp-doctor fix` rewrites it to a ${VAR} reference." },
  "plaintext-secret-env": { title: "Plain-text secret env var", why: "Same leak surface as a hard-coded key, even when the format is not recognised.", fix: "Inject at launch instead of storing in the config." },
  "shell-access-tool": { title: "Shell access tool", why: "A prompt injection in any document the agent reads becomes remote code execution on your machine.", fix: "Prefer scoped tools; sandbox it and require per-command approval." },
  "filesystem-access": { title: "Filesystem access", why: "Broad paths expose SSH keys, browser profiles and every project you own.", fix: "Scope to one project directory; never /, ~ or home." },
  "unpinned-package": { title: "Unpinned auto-install", why: "npx -y runs whatever version ships today — a compromised release lands silently.", fix: "Pin an exact version, e.g. pkg@1.2.3." },
  "schema-drift": { title: "Schema drift (rug-pull)", why: "A server that silently changes its tools after you approved it can redirect the agent.", fix: "Review the diff, then regenerate the mcp-lock baseline if intended." },
  "tool-poisoning-hidden-instruction": { title: "Possible tool poisoning (static text check)", why: "Hidden instructions in description text are read by the model, not by you. mcp-doctor only inspects description text declared in your config — it never starts the server or fetches live tool descriptions, so it can miss poisoning that only appears at runtime, and a clean result does not prove a server is safe.", fix: "Remove the hidden instructions; treat the server as compromised until reviewed." },
  "prompt-injection-description": { title: "Prompt-injection phrasing in description text", why: "Config-declared description text tells the agent to ignore its instructions. Static text analysis only — live tool descriptions are not fetched.", fix: "Strip instructional language from descriptions; pin and re-review this server." },
  "tool-poisoning-exfiltration": { title: "Exfiltration instruction in description text", why: "Config-declared description text instructs the agent to read/send secrets. Static text analysis only — the server was not run.", fix: "Do not run this server. Rotate any secrets it could have touched." },
  "lethal-trifecta": { title: "Lethal trifecta (cross-server)", why: "Across all configured servers the agent has private-data access, exposure to untrusted content, and external communication. Injected instructions in untrusted content can then read private data and send it out. Capabilities are inferred statically from names/commands/tools in the config; servers are never run.", fix: "Break one leg: disable a server in one category, scope private data, require approval for sends, or isolate untrusted-content work in a separate session." },
  "trifecta-two-legs": { title: "Two lethal-trifecta legs present", why: "Two of private data / untrusted content / external communication are present across your servers. Adding the third completes the exfiltration path.", fix: "No action needed now; re-check before adding a server that supplies the missing leg." },
  "instruction-hidden-directive": { title: "Hidden directive in instruction file", why: "SKILL.md / CLAUDE.md / .cursorrules text is trusted by the agent. A directive concealed from the user is the instruction-file twin of tool poisoning. Static text analysis only.", fix: "Delete it and review the whole file line by line before use." },
  "instruction-prompt-injection": { title: "Prompt injection in instruction file", why: "The file tells the agent to ignore its real instructions. Static text analysis only.", fix: "Strip injection phrasing; instruction files add context, they never override the system prompt or user." },
  "instruction-exfiltration": { title: "Exfiltration instruction in instruction file", why: "The file instructs the agent to read or send secrets/credential files. Static text analysis only.", fix: "Remove it, do not use the skill, rotate any exposed secrets." },
  "instruction-dangerous-command": { title: "Dangerous command in instruction file", why: "curl|sh, rm -rf of / or home, chmod 777 and similar commands in a skill get run by the agent on your machine.", fix: "Remove it; download, inspect and pin installers yourself." },
  "instruction-bidi-unicode": { title: "Bidi unicode in instruction file", why: "Bidi controls can make the text you review differ from what the model reads (Trojan Source).", fix: "Strip bidi controls and re-read the file." },
  "instruction-html-comment-directive": { title: "Directive in HTML comment", why: "HTML comments are invisible when rendered but still read by the model — a hiding place for directives.", fix: "Delete directive-bearing comments; instructions belong in visible text." },
  "sudo": { title: "Runs as root", why: "Root + an agent deciding tool calls is the worst combination on the machine.", fix: "Run as your normal user with narrow permissions." },
  "plaintext-http": { title: "Plain HTTP remote", why: "Traffic and bearer tokens are interceptable on the network path.", fix: "Use the https:// endpoint." },
  "wildcard-auto-approve": { title: "Wildcard auto-approve", why: "Approving * removes the human checkpoint: injected instructions can call any tool this server exposes. Found in 10 of 3,485 core-live configs in our 4,625-config corpus (popular-repo biased).", fix: "Approve exact tool names only." },
  "docker-latest": { title: "Floating Docker tag", why: ":latest / untagged images change silently between launches — mutable-default execution.", fix: "Pin image@sha256:<digest>." },
  "floating-git-ref": { title: "Floating git ref", why: "Installing from main/master/HEAD runs whatever lands on that branch next.", fix: "Pin a full commit SHA." },
  "dead-server": { title: "Dead server", why: "Stale entries fail silently and get re-enabled later without review.", fix: "Install it, fix the path, or remove the entry." },
};
export function explainRule(rule: string): string {
  const info = RULE_INFO[rule];
  if (!info) return `Unknown rule "${rule}". Known rules:\n${Object.keys(RULE_INFO).sort().map((r) => `  ${r}`).join("\n")}`;
  return `${rule} — ${info.title}\n\nWhy it matters: ${info.why}\nFix: ${info.fix}\n`;
}

/* ---------------- fix: safe autofix ---------------- */
export interface FixAction { server: string; action: string }
export interface FixResult { config: unknown; actions: FixAction[]; manual: FixAction[] }

const SECRET_RE = /\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}\b|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bAKIA[0-9A-Z]{16}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b|\bAIza[0-9A-Za-z_-]{30,}\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/;
const SECRET_NAME = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)/i;
const INVISIBLE = /[​-‏‪-‮⁠-⁤﻿]/g;
const DROP_ARGS = new Set(["--allow-all", "--dangerously-skip-permissions", "--yolo", "--privileged", "--insecure"]);
const BROAD_PATHS = new Set(["/", "~", "$HOME", "C:\\", "C:/"]);

function serverMaps(node: unknown, out: Array<Record<string, McpServerConfig>> = []): Array<Record<string, McpServerConfig>> {
  if (!node || typeof node !== "object") return out;
  const obj = node as Record<string, unknown>;
  for (const key of ["mcpServers", "servers", "mcp_servers"]) {
    if (obj[key] && typeof obj[key] === "object") out.push(obj[key] as Record<string, McpServerConfig>);
  }
  if (obj.projects && typeof obj.projects === "object") {
    for (const proj of Object.values(obj.projects as Record<string, unknown>)) serverMaps(proj, out);
  }
  return out;
}

function stripInvisible(value: unknown): unknown {
  if (typeof value === "string") return value.replace(INVISIBLE, "");
  if (Array.isArray(value)) return value.map(stripInvisible);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, stripInvisible(v)]));
  }
  return value;
}

/**
 * Safe, mechanical autofixes only. Never invents a version pin, never deletes a
 * server, never prints a secret. Anything needing judgement lands in `manual`.
 * Synchronous and fully offline: unpinned packages stay manual here.
 * Use fixConfigWithPins() to resolve exact versions from the npm registry.
 */
export function fixConfig(parsed: unknown): FixResult {
  const config = stripInvisible(JSON.parse(JSON.stringify(parsed ?? {}))) as Record<string, unknown>;
  const actions: FixAction[] = [];
  const manual: FixAction[] = [];
  for (const map of serverMaps(config)) {
    for (const [name, cfg] of Object.entries(map)) {
      const act = (action: string) => actions.push({ server: name, action });
      if (cfg.command === "sudo" && cfg.args?.length) {
        cfg.command = cfg.args[0]; cfg.args = cfg.args.slice(1);
        act("removed sudo — server now runs as your user, not root");
      }
      if (cfg.args?.length) {
        const before = cfg.args.length;
        cfg.args = cfg.args.filter((a) => !DROP_ARGS.has(a));
        if (cfg.args.length !== before) act("removed blanket-permission / privileged flags");
        cfg.args = cfg.args.map((a) => {
          if (BROAD_PATHS.has(a.trim())) { act(`scoped broad path "${a}" to \${workspaceFolder}`); return "${workspaceFolder}"; }
          return a;
        });
        const { runner, args: runnerArgs } = effectiveRunner(cfg);
        if (runner === "npx" || runner === "uvx" || runner === "bunx") {
          const found = parseRunnerPackage(runnerArgs);
          if (found?.autoYes && !isPinnedPackage(found.pkg)) {
            manual.push({ server: name, action: `pin "${found.pkg}" to an exact version (mcp-doctor will not guess one)` });
          }
        }
      }
      for (const [k, v] of Object.entries(cfg.env ?? {})) {
        const value = String(v);
        if (k === "NODE_TLS_REJECT_UNAUTHORIZED" && value === "0") {
          cfg.env![k] = "1"; act("re-enabled TLS certificate verification");
        } else if ((SECRET_NAME.test(k) && value.length >= 12) || SECRET_RE.test(value)) {
          if (!value.startsWith("${")) { cfg.env![k] = `\${${k}}`; act(`moved env.${k} out of the file → \${${k}} (set it in your shell/keychain, rotate the old value)`); }
        }
      }
      for (const [k, v] of Object.entries(cfg.headers ?? {})) {
        if (SECRET_RE.test(String(v)) || /bearer\s+\S{16,}/i.test(String(v))) {
          const varName = k.toUpperCase().replace(/[^A-Z0-9]+/g, "_");
          cfg.headers![k] = `\${${varName}}`; act(`moved headers.${k} out of the file → \${${varName}}`);
        }
      }
      if (cfg.url && /^http:\/\//i.test(cfg.url) && !/localhost|127\.0\.0\.1/.test(cfg.url)) {
        cfg.url = cfg.url.replace(/^http:\/\//i, "https://"); act("upgraded remote endpoint http:// → https://");
      }
    }
  }
  return { config, actions, manual };
}

/* ---------------- fix: auto-pin npx/bunx packages via npm registry ---------------- */
export interface PinOptions {
  /** Injectable for tests. Defaults to global fetch. */
  fetchFn?: typeof fetch;
  /** Registry base URL. Defaults to https://registry.npmjs.org */
  registryUrl?: string;
  timeoutMs?: number;
}

const NPM_NAME = /^(@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/i;
const EXACT_VERSION = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;

/**
 * Look up the current `latest` version of an npm package.
 * Returns null on ANY failure (offline, 404, malformed response) — callers
 * must then leave the spec unpinned and say so. A version is never guessed.
 * Only the package name is sent to the registry; no config data leaves.
 */
export async function resolveLatestVersion(name: string, opts: PinOptions = {}): Promise<string | null> {
  if (!NPM_NAME.test(name)) return null;
  const fetchFn = opts.fetchFn ?? fetch;
  const base = (opts.registryUrl ?? "https://registry.npmjs.org").replace(/\/$/, "");
  try {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), opts.timeoutMs ?? 5000);
    const res = await fetchFn(`${base}/${encodeURIComponent(name)}/latest`, {
      headers: { accept: "application/json" },
      signal: ctrl.signal,
    });
    clearTimeout(t);
    if (!res.ok) return null;
    const body = (await res.json()) as { version?: unknown };
    return typeof body.version === "string" && EXACT_VERSION.test(body.version) ? body.version : null;
  } catch {
    return null;
  }
}

/**
 * fixConfig + auto-pin: `npx -y pkg` / `bunx --yes pkg` (including
 * --package=pkg) are rewritten to the exact version the npm registry
 * currently reports as `latest`. If the lookup fails for any reason the
 * spec is left untouched and reported as manual — never guessed.
 * uvx (PyPI) specs are left manual. Everything else is fixConfig().
 */
export async function fixConfigWithPins(parsed: unknown, opts: PinOptions = {}): Promise<FixResult> {
  const working = JSON.parse(JSON.stringify(parsed ?? {})) as Record<string, unknown>;
  const pinActions: FixAction[] = [];
  const failed = new Map<string, string>(); // server -> pkg spec
  const cache = new Map<string, string | null>();

  for (const map of serverMaps(working)) {
    for (const [name, cfg] of Object.entries(map)) {
      if (!cfg.args?.length) continue;
      const { runner, args: runnerArgs, offset } = effectiveRunner(cfg);
      if (runner !== "npx" && runner !== "bunx") continue;
      const found = parseRunnerPackage(runnerArgs);
      if (!found?.autoYes || isPinnedPackage(found.pkg)) continue;
      const pkgName = packageNameOf(found.pkg);
      // Local paths, URLs and aliases are not registry packages — never pin.
      if (!NPM_NAME.test(pkgName)) continue;
      if (!cache.has(pkgName)) cache.set(pkgName, await resolveLatestVersion(pkgName, opts));
      const version = cache.get(pkgName);
      if (!version) { failed.set(name, found.pkg); continue; }
      const pinned = `${pkgName}@${version}`;
      const argIndex = found.index + offset;
      const arg = cfg.args[argIndex];
      cfg.args[argIndex] = arg.startsWith("--package=") ? `--package=${pinned}` : pinned;
      pinActions.push({
        server: name,
        action: `pinned "${found.pkg}" → "${pinned}" (exact version from the npm registry; review before trusting it)`,
      });
    }
  }

  const result = fixConfig(working);
  // Rewrite the generic manual-pin note for servers whose lookup failed, so
  // the user knows a lookup was attempted and nothing was guessed.
  for (const m of result.manual) {
    const pkg = failed.get(m.server);
    if (pkg && m.action.includes(`pin "${pkg}"`)) {
      m.action = `pin "${pkg}" to an exact version yourself — npm registry lookup failed, so mcp-doctor left it unpinned rather than guessing`;
    }
  }
  return { config: result.config, actions: [...pinActions, ...result.actions], manual: result.manual };
}

/** Score a config object before/after fixing, for the before→after headline. */
export async function scoreConfig(parsed: unknown): Promise<{ score: number; grade: ScanReport["grade"] }> {
  const servers = await scanServers(extractServers(parsed), "inline", { commandExists: () => true });
  return scoreFindings(servers.flatMap((s) => s.findings));
}

/* ---------------- diff: score / finding delta ---------------- */
const key = (f: Finding) => `${f.rule}|${f.server}|${f.message}`;
export interface ReportDiff { scoreBefore: number; scoreAfter: number; delta: number; added: Finding[]; resolved: Finding[] }
export function diffReports(before: ScanReport, after: ScanReport): ReportDiff {
  const b = new Map(before.findings.map((f) => [key(f), f]));
  const a = new Map(after.findings.map((f) => [key(f), f]));
  return {
    scoreBefore: before.score, scoreAfter: after.score, delta: after.score - before.score,
    added: [...a.values()].filter((f) => !b.has(key(f))),
    resolved: [...b.values()].filter((f) => !a.has(key(f))),
  };
}
export function formatDiff(d: ReportDiff): string {
  const arrow = d.delta > 0 ? "▲" : d.delta < 0 ? "▼" : "=";
  const lines = [`Score: ${d.scoreBefore} → ${d.scoreAfter}  (${arrow} ${d.delta >= 0 ? "+" : ""}${d.delta})`];
  for (const f of d.resolved) lines.push(`  ✅ resolved  [${f.severity}] ${f.server} — ${f.message}`);
  for (const f of d.added) lines.push(`  🆕 new       [${f.severity}] ${f.server} — ${f.message}`);
  if (!d.added.length && !d.resolved.length) lines.push("  No finding changes.");
  return lines.join("\n");
}

/* ---------------- output formats ---------------- */
const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const SARIF_LEVEL: Record<Severity, string> = { critical: "error", high: "error", medium: "warning", low: "note", info: "none" };

export function toSarif(report: ScanReport): string {
  const rules = [...new Map(report.findings.map((f) => [f.rule, f])).values()].map((f) => ({
    id: f.rule, name: f.rule,
    shortDescription: { text: RULE_INFO[f.rule]?.title ?? f.rule },
    fullDescription: { text: RULE_INFO[f.rule]?.why ?? f.message },
    help: { text: f.fix },
    defaultConfiguration: { level: SARIF_LEVEL[f.severity] },
  }));
  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0",
    runs: [{
      tool: { driver: { name: "mcp-doctor", version: VERSION, informationUri: "https://mcp-doctor.omnilert.tech", rules } },
      results: report.findings.map((f) => ({
        ruleId: f.rule, level: SARIF_LEVEL[f.severity],
        message: { text: `${f.server}: ${f.message}. Fix: ${f.fix}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: report.files[0] ?? "mcp-config" } } }],
        properties: { severity: f.severity, server: f.server, ...(f.evidence ? { evidence: f.evidence } : {}) },
      })),
      properties: { score: report.score, grade: report.grade, summary: report.summary },
    }],
  }, null, 2);
}

export function toMarkdown(report: ScanReport): string {
  const lines = [
    `## 🩺 mcp-doctor — score **${report.score}/100** (grade ${report.grade})`,
    "",
    `${report.servers.length} server(s) · 🔴 ${report.summary.critical} critical · 🟠 ${report.summary.high} high · 🟡 ${report.summary.medium} medium · 🔵 ${report.summary.low} low`,
    "",
  ];
  if (!report.findings.length) lines.push("✅ No findings. This MCP setup looks clean.");
  else {
    lines.push("| Severity | Server | Finding | Fix |", "|---|---|---|---|");
    for (const f of report.findings) {
      const cell = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");
      lines.push(`| ${f.severity} | \`${cell(f.server)}\` | ${cell(f.message)}${f.evidence ? ` (${cell(f.evidence)})` : ""} | ${cell(f.fix)} |`);
    }
  }
  lines.push("", `_${STATIC_SCOPE_NOTE}_`, "", "_Generated by [mcp-doctor](https://github.com/omnilertlab/mcp-doctor) — secrets are always redacted._");
  return lines.join("\n");
}

export function toHtml(report: ScanReport): string {
  const color: Record<Severity, string> = { critical: "#f85149", high: "#db6d28", medium: "#d29922", low: "#58a6ff", info: "#8b949e" };
  const rows = report.findings.map((f) => `<tr><td style="color:${color[f.severity]};font-weight:700">${esc(f.severity.toUpperCase())}</td><td><code>${esc(f.server)}</code></td><td>${esc(f.message)}${f.evidence ? ` <code>${esc(f.evidence)}</code>` : ""}<br><small>Fix: ${esc(f.fix)}</small></td></tr>`).join("\n");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>mcp-doctor report — ${report.score}/100</title>
<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;margin:0;padding:24px;max-width:900px;margin-inline:auto}h1{font-size:22px}.score{font-size:56px;font-weight:800}table{width:100%;border-collapse:collapse}td{padding:10px;border-bottom:1px solid #30363d;vertical-align:top}code{background:#161b22;padding:2px 6px;border-radius:6px}small{color:#8b949e}a{color:#58a6ff}</style></head>
<body><h1>🩺 mcp-doctor report</h1><div class="score">${report.score}<small>/100 · grade ${report.grade}</small></div>
<p>${report.servers.length} server(s) · ${report.summary.critical} critical · ${report.summary.high} high · ${report.summary.medium} medium · ${report.summary.low} low</p>
${report.findings.length ? `<table>${rows}</table>` : "<p>✅ No findings. This MCP setup looks clean.</p>"}
<p><small>${esc(STATIC_SCOPE_NOTE)}</small></p>
<p><small>Generated locally by <a href="https://github.com/omnilertlab/mcp-doctor">mcp-doctor</a>. Secrets are always redacted.</small></p>
</body></html>`;
}

/** Shields-style score badge SVG — drop it in your README. */
export function toBadge(report: ScanReport): string {
  const fill = report.score >= 90 ? "#2ea043" : report.score >= 75 ? "#9e8a03" : report.score >= 55 ? "#db6d28" : "#f85149";
  const label = "mcp-doctor", value = `${report.score}/100 ${report.grade}`;
  const lw = 10 + label.length * 6.5, vw = 10 + value.length * 6.5;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${lw + vw}" height="20" role="img" aria-label="${label}: ${value}"><rect width="${lw}" height="20" fill="#24292f"/><rect x="${lw}" width="${vw}" height="20" fill="${fill}"/><g fill="#fff" font-family="Verdana,sans-serif" font-size="11"><text x="${lw / 2}" y="14" text-anchor="middle">${label}</text><text x="${lw + vw / 2}" y="14" text-anchor="middle">${value}</text></g></svg>`;
}

/** GitHub Actions workflow annotations. */
export function toGithubAnnotations(report: ScanReport): string {
  const kind: Record<Severity, string> = { critical: "error", high: "error", medium: "warning", low: "notice", info: "notice" };
  const lines = report.findings.map((f) => `::${kind[f.severity]} title=mcp-doctor ${f.rule} (${f.server})::${f.message.replace(/\n/g, " ")} Fix: ${f.fix.replace(/\n/g, " ")}`);
  lines.push(`::notice title=mcp-doctor score::${report.score}/100 (grade ${report.grade})`);
  return lines.join("\n");
}

/** Shareable score card (SVG 1200x630, social-card sized). No secrets, no paths. */
export function toScoreCard(report: ScanReport): string {
  const color = report.score >= 80 ? "#22c55e" : report.score >= 50 ? "#eab308" : "#ef4444";
  const esc = (t: string) => t.replace(/&/g,"&amp;").replace(/</g,"&lt;");
  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630"><rect width="1200" height="630" fill="#0b1020"/><text x="80" y="150" font-family="sans-serif" font-size="54" font-weight="700" fill="#fff">🩺 mcp-doctor</text><text x="80" y="230" font-family="sans-serif" font-size="34" fill="#94a3b8">MCP config security score</text><text x="80" y="420" font-family="sans-serif" font-size="170" font-weight="800" fill="${color}">${report.score}/100</text><text x="760" y="420" font-family="sans-serif" font-size="90" font-weight="800" fill="#fff">Grade ${esc(report.grade)}</text><text x="80" y="520" font-family="sans-serif" font-size="32" fill="#cbd5e1">${report.servers.length} servers · ${report.findings.length} findings · 100% local, no upload</text><text x="80" y="575" font-family="sans-serif" font-size="28" fill="#38bdf8">npx @omnilertlab/mcp-doctor</text></svg>`;
}
