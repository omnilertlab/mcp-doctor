import { extractServers, runnerName, scanServers, scoreFindings } from "./scanner.js";
import type { Finding, McpServerConfig, ScanReport, Severity } from "./types.js";

export const VERSION = "0.4.0";

/* ---------------- explain: rule catalog ---------------- */
export const RULE_INFO: Record<string, { title: string; why: string; fix: string }> = {
  "leaked-secret": { title: "Hard-coded secret", why: "Configs get synced, committed and pasted into issues. A key in the file is a key in every copy of the file.", fix: "Move it to a keychain/secret manager, inject at launch, rotate the exposed key. `mcp-doctor fix` rewrites it to a ${VAR} reference." },
  "plaintext-secret-env": { title: "Plain-text secret env var", why: "Same leak surface as a hard-coded key, even when the format is not recognised.", fix: "Inject at launch instead of storing in the config." },
  "shell-access-tool": { title: "Shell access tool", why: "A prompt injection in any document the agent reads becomes remote code execution on your machine.", fix: "Prefer scoped tools; sandbox it and require per-command approval." },
  "filesystem-access": { title: "Filesystem access", why: "Broad paths expose SSH keys, browser profiles and every project you own.", fix: "Scope to one project directory; never /, ~ or home." },
  "unpinned-package": { title: "Unpinned auto-install", why: "npx -y runs whatever version ships today — a compromised release lands silently.", fix: "Pin an exact version, e.g. pkg@1.2.3." },
  "schema-drift": { title: "Schema drift (rug-pull)", why: "A server that silently changes its tools after you approved it can redirect the agent.", fix: "Review the diff, then regenerate the mcp-lock baseline if intended." },
  "tool-poisoning-hidden-instruction": { title: "Tool poisoning", why: "Hidden instructions in a tool description are read by the model, not by you.", fix: "Remove them; treat the server as compromised until reviewed." },
  "sudo": { title: "Runs as root", why: "Root + an agent deciding tool calls is the worst combination on the machine.", fix: "Run as your normal user with narrow permissions." },
  "plaintext-http": { title: "Plain HTTP remote", why: "Traffic and bearer tokens are interceptable on the network path.", fix: "Use the https:// endpoint." },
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
        const runner = runnerName(cfg.command ?? "");
        if ((runner === "npx" || runner === "uvx" || runner === "bunx") && cfg.args.some((a) => a === "-y" || a === "--yes")) {
          const pkg = cfg.args.find((a) => !a.startsWith("-"));
          if (pkg && !/@\d+\.\d+\.\d+/.test(pkg) && !pkg.includes("==")) {
            manual.push({ server: name, action: `pin "${pkg}" to an exact version (mcp-doctor will not guess one)` });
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
  lines.push("", "_Generated by [mcp-doctor](https://github.com/omnilertlab/mcp-doctor) — secrets are always redacted._");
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
<p><small>Generated locally by <a href="https://github.com/omnilertlab/mcp-doctor">mcp-doctor</a>. Secrets are always redacted; nothing left this machine.</small></p>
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
