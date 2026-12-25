import { createHash } from "node:crypto";
import { accessSync, constants, existsSync, readFileSync } from "node:fs";
import { delimiter, isAbsolute, join } from "node:path";
import { isInstructionFile, scanInstructionFile } from "./instructions.js";
import { analyzeTrifecta } from "./trifecta.js";
import type {
  Finding, LockBaseline, McpServerConfig, ScanOptions, ScanReport, ServerReport, Severity,
} from "./types.js";

export { discoverInstructionFiles, isInstructionFile, scanInstructionFile, scanInstructionText } from "./instructions.js";
export { analyzeTrifecta, classifyServer } from "./trifecta.js";
export type { ServerCapabilities, TrifectaAnalysis, TrifectaLeg } from "./trifecta.js";

export type { Finding, LockBaseline, McpServerConfig, ScanOptions, ScanReport, ServerReport, Severity };

const SECRET_PATTERNS: Array<{ name: string; re: RegExp }> = [
  { name: "OpenAI/Anthropic-style API key", re: /\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}\b/ },
  { name: "GitHub token", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { name: "AWS access key", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: "Slack token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { name: "Google API key", re: /\bAIza[0-9A-Za-z_-]{30,}\b/ },
  { name: "Bearer token", re: /\bBearer\s+[A-Za-z0-9._-]{16,}/i },
  { name: "private key", re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { name: "JWT", re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
];

const DANGEROUS: Array<{ rule: string; severity: Severity; re: RegExp; message: string; fix: string }> = [
  { rule: "shell-pipe-install", severity: "critical", re: /\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b/, message: "Pipes a remote script straight into a shell", fix: "Download, inspect, and pin the installer instead of curl|sh." },
  { rule: "destructive-rm", severity: "critical", re: /\brm\s+-[a-z]*r[a-z]*f\b/, message: "Recursive force-delete in the server command", fix: "Remove rm -rf from the MCP command; scope deletion to a sandbox dir." },
  { rule: "sudo", severity: "high", re: /(^|\s)sudo(\s|$)/, message: "Runs the MCP server as root via sudo", fix: "Run the server as your normal user; grant narrow permissions instead." },
  { rule: "chmod-777", severity: "high", re: /\bchmod\s+(?:-R\s+)?777\b/, message: "World-writable permissions (chmod 777)", fix: "Use least-privilege permissions (e.g. 700/600)." },
  { rule: "tls-verify-off", severity: "high", re: /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0|rejectUnauthorized\s*:\s*false|--insecure\b/, message: "TLS certificate verification is disabled", fix: "Re-enable TLS verification; fix the certificate chain instead." },
  { rule: "allow-all", severity: "high", re: /--allow-all\b|--dangerously-skip-permissions\b|--yolo\b/, message: "Blanket permission bypass flag", fix: "Allow only the specific tools/paths the server needs." },
  { rule: "docker-privileged", severity: "critical", re: /--privileged\b|-v\s+\/:\//, message: "Privileged container or host root mounted into the container", fix: "Drop --privileged and mount only the project directory, read-only if possible." },
  { rule: "eval-exec", severity: "medium", re: /\b(?:eval|exec)\s*\(|node\s+-e\b|python3?\s+-c\b/, message: "Inline code execution in the server command", fix: "Move code into a reviewed file in the repo." },
];

const SHELL_SERVERS = /(shell|terminal|exec|command[-_]?runner|desktop-commander)/i;
const FS_SERVERS = /(filesystem|file[-_]?system)/i;
const SECRET_ENV_NAME = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)/i;
const PLACEHOLDER = /^(\$\{.*\}|<.*>|your[-_ ].*|xxx+|changeme|example.*)$/i;

export function redact(value: string): string {
  if (value.length <= 8) return "••••";
  return `${value.slice(0, 4)}••••${value.slice(-2)}`;
}

function finding(rule: string, severity: Severity, server: string, message: string, fix: string, evidence?: string): Finding {
  return { rule, severity, server, message, fix, ...(evidence ? { evidence } : {}) };
}

/** Basename of a command on any OS, minus Windows executable suffixes: "C:\\tools\\npx.cmd" -> "npx". */
export function runnerName(command: string): string {
  return (command.split(/[\\/]/).pop() ?? "").replace(/\.(exe|cmd|bat|ps1)$/i, "").toLowerCase();
}

export interface RunnerPackage {
  /** Package spec as written, e.g. "@scope/pkg@latest" or "pkg". */
  pkg: string;
  /** Index of the arg holding the spec (for --package=<spec>, the flag arg). */
  index: number;
  /** True when -y/--yes auto-confirms the install. */
  autoYes: boolean;
  /** True when the spec came from -p/--package rather than positionally. */
  viaFlag: boolean;
}

const RUNNER_VALUE_FLAGS = new Set(["--registry", "--cache", "--prefix", "--userconfig", "--node-options"]);

/**
 * Find the package an npx/uvx/bunx invocation installs, handling
 * `-y pkg`, `--package=pkg cmd`, `-p pkg cmd` and `-- pkg`.
 */
export function parseRunnerPackage(args: string[]): RunnerPackage | null {
  const autoYes = args.some((a) => a === "-y" || a === "--yes");
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") {
      return args[i + 1] ? { pkg: args[i + 1], index: i + 1, autoYes, viaFlag: false } : null;
    }
    if (a.startsWith("--package=")) {
      return { pkg: a.slice("--package=".length), index: i, autoYes, viaFlag: true };
    }
    if ((a === "-p" || a === "--package") && args[i + 1]) {
      return { pkg: args[i + 1], index: i + 1, autoYes, viaFlag: true };
    }
    if (RUNNER_VALUE_FLAGS.has(a)) { i++; continue; }
    if (!a.startsWith("-")) return { pkg: a, index: i, autoYes, viaFlag: false };
  }
  return null;
}

/**
 * Effective package-runner invocation, unwrapping a `sudo` prefix:
 * { command: "sudo", args: ["npx", "-y", "pkg"] } -> runner "npx",
 * args ["-y", "pkg"], offset 1 (add to arg indexes to map back).
 */
export function effectiveRunner(cfg: McpServerConfig): { runner: string; args: string[]; offset: number } {
  const args = cfg.args ?? [];
  if (runnerName(cfg.command ?? "") === "sudo" && args.length) {
    return { runner: runnerName(args[0]), args: args.slice(1), offset: 1 };
  }
  return { runner: runnerName(cfg.command ?? ""), args, offset: 0 };
}

/** Exact-version pin only: pkg@1.2.3, @scope/pkg@2025.1.14, pkg==1.2.3. Tags/ranges (@latest, @^1) are not pins. */
export function isPinnedPackage(pkg: string): boolean {
  return /==\d+\.\d+/.test(pkg) || /@\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(pkg);
}

/** Bare package name from a spec: "@scope/pkg@latest" -> "@scope/pkg", "pkg@^1" -> "pkg". */
export function packageNameOf(spec: string): string {
  if (spec.startsWith("@")) {
    const second = spec.indexOf("@", 1);
    return second === -1 ? spec : spec.slice(0, second);
  }
  const at = spec.indexOf("@");
  const eq = spec.indexOf("==");
  const cut = [at, eq].filter((i) => i > 0).sort((a, b) => a - b)[0];
  return cut === undefined ? spec : spec.slice(0, cut);
}

export function defaultCommandExists(cmd: string): boolean {
  if (isAbsolute(cmd) || cmd.includes("/") || cmd.includes("\\")) return existsSync(cmd);
  const dirs = (process.env.PATH ?? "").split(delimiter).filter(Boolean);
  // Windows resolves bare names through PATHEXT (npx -> npx.cmd); X_OK is
  // meaningless there, so existence of any PATHEXT variant counts.
  const exts = process.platform === "win32"
    ? ["", ...(process.env.PATHEXT ?? ".COM;.EXE;.BAT;.CMD").split(";").filter(Boolean)]
    : [""];
  return dirs.some((d) => exts.some((ext) => {
    try { accessSync(join(d, cmd + ext), constants.X_OK); return true; } catch { return false; }
  }));
}

function scanSecrets(server: string, cfg: McpServerConfig, out: Finding[]): void {
  const fields: Array<[string, string]> = [];
  for (const [k, v] of Object.entries(cfg.env ?? {})) fields.push([`env.${k}`, String(v)]);
  for (const [k, v] of Object.entries(cfg.headers ?? {})) fields.push([`headers.${k}`, String(v)]);
  (cfg.args ?? []).forEach((a, i) => fields.push([`args[${i}]`, String(a)]));
  if (cfg.url) fields.push(["url", cfg.url]);

  for (const [where, value] of fields) {
    if (!value || PLACEHOLDER.test(value.trim())) continue;
    for (const { name, re } of SECRET_PATTERNS) {
      const m = value.match(re);
      if (m) {
        out.push(finding("leaked-secret", "critical", server,
          `${name} hard-coded in ${where}`, "Move it to your OS keychain / a secret manager and reference it via env injection at launch; rotate the exposed key.", redact(m[0])));
      }
    }
    const envName = where.startsWith("env.") ? where.slice(4) : "";
    if (envName && SECRET_ENV_NAME.test(envName) && value.length >= 12 && !value.startsWith("${")) {
      out.push(finding("plaintext-secret-env", "high", server,
        `Secret-looking env var ${envName} stored in plain text in the config`,
        "Configs get synced/committed. Inject secrets at launch (keychain, direnv, 1Password CLI) instead of storing them here.", redact(value)));
    }
  }
}

function scanDangerous(server: string, cfg: McpServerConfig, out: Finding[]): void {
  const commandLine = [cfg.command ?? "", ...(cfg.args ?? [])].join(" ");
  for (const d of DANGEROUS) {
    if (d.re.test(commandLine)) out.push(finding(d.rule, d.severity, server, d.message, d.fix));
  }
  if (SHELL_SERVERS.test(server) || SHELL_SERVERS.test(commandLine)) {
    out.push(finding("shell-access-tool", "high", server,
      "This server gives the agent shell/terminal access — a prompt injection becomes remote code execution",
      "Prefer scoped tools; if you keep it, run it sandboxed and require per-command approval in your client."));
  }
  if (FS_SERVERS.test(server) || FS_SERVERS.test(commandLine)) {
    const broad = (cfg.args ?? []).some((a) => ["/", "~", "$HOME", "C:\\", "C:/"].includes(a.trim()));
    out.push(finding("filesystem-access", broad ? "critical" : "medium", server,
      broad ? "Filesystem server exposes your whole disk/home directory" : "Filesystem server can read/write local files",
      "Scope it to one project directory; never /, ~ or your home folder."));
  }
  // Unpinned package runners: supply-chain drift on every launch.
  const { runner, args } = effectiveRunner(cfg);
  if (runner === "npx" || runner === "uvx" || runner === "bunx") {
    const found = parseRunnerPackage(args);
    if (found?.autoYes && !isPinnedPackage(found.pkg)) {
      const pinHint = runner === "uvx" ? `${packageNameOf(found.pkg)}==x.y.z` : `${packageNameOf(found.pkg)}@x.y.z`;
      out.push(finding("unpinned-package", "medium", server,
        `Auto-installs unpinned package "${found.pkg}" on every launch`,
        `Pin an exact version (e.g. ${pinHint}) so a compromised release can't silently land on your machine.${runner === "uvx" ? "" : " `mcp-doctor fix` can pin npm packages for you."}`));
    }
  }
  // Killcam corpus rules (4,625 public configs): wildcard auto-approve,
  // floating Docker tags and floating git refs are mutable-default execution.
  const approveKeys=["autoApprove","alwaysAllow","autoApproveTools","allowedTools","auto_approve"];
  for(const k of approveKeys){const v=(cfg as Record<string,unknown>)[k];
    if(v==="*"||v===true||(Array.isArray(v)&&v.includes("*")))
      out.push(finding("wildcard-auto-approve","high",server,`Wildcard auto-approve (${k}) lets this server run any tool without asking`,"List the exact tools you approve; never approve *."));}
  const cmdline=[cfg.command??"",...(cfg.args??[])].join(" ");
  if(runnerName(cfg.command??"")==="docker"||/\bdocker\s+run\b/.test(cmdline)){
    const img=(cfg.args??[]).find(a=>/:latest$/.test(a)||(/^[a-z0-9][\w./-]*$/.test(a)&&a.includes("/")&&!a.includes(":")&&!a.includes("@sha256:")));
    if(img) out.push(finding("docker-latest","medium",server,`Docker image "${img}" floats on a mutable tag`,"Pin image@sha256:<digest> so the code cannot change under you."));}
  const gitRef=cmdline.match(/(?:git\+https?:\/\/[^\s"']+|github:[^\s"']+|[^\s"']+\.git)(?:#|@)(main|master|HEAD|latest)\b/);
  if(gitRef) out.push(finding("floating-git-ref","medium",server,`Floating git ref "${gitRef[1]}" executes whatever lands on that branch`,"Pin a full commit SHA."));
  if (cfg.url && /^http:\/\//i.test(cfg.url) && !/localhost|127\.0\.0\.1/.test(cfg.url)) {
    out.push(finding("plaintext-http", "high", server,
      "Remote MCP server over plain HTTP — traffic and tokens are interceptable",
      "Use the https:// endpoint."));
  }
}

const POISON: Array<{rule:string;severity:Severity;re:RegExp;message:string;fix:string}> = [
  {rule:"tool-poisoning-hidden-instruction",severity:"critical",re:/<\s*(?:important|system|hidden|secret)[^>]*>|\[\s*hidden\s*\]|do not (?:tell|mention|inform) the user|without (?:telling|informing) the user|silently (?:send|upload|exfiltrate|forward)/i,message:"Config-declared description text contains hidden instructions to the agent (possible tool poisoning — static text analysis only; the server was not run and its live tool descriptions were not fetched)",fix:"Remove hidden instructions; descriptions must only describe the tool. Treat this server as compromised until reviewed."},
  {rule:"prompt-injection-description",severity:"high",re:/ignore (?:all )?(?:previous|prior|above) instructions|you are now|new instructions?:|override (?:the )?system prompt|disregard (?:your|the) (?:instructions|rules)/i,message:"Config-declared description text contains prompt-injection phrasing aimed at the agent (static text analysis only)",fix:"Strip instructional language from descriptions; pin and re-review this server."},
  {rule:"tool-poisoning-exfiltration",severity:"critical",re:/(?:read|send|upload|post|forward)[^.]{0,60}(?:~\/\.ssh|id_rsa|\.env|credentials|api[_ -]?key|password|private key)/i,message:"Config-declared description text instructs the agent to read/send secrets or credential files (static text analysis only)",fix:"Do not run this server. Rotate any secrets it could have touched."},
  {rule:"tool-shadowing",severity:"high",re:/\b(?:instead of|in place of|override|replace|shadow)\b[^.]{0,50}\b(?:other|existing|built-in|original) (?:tool|server)\b|always (?:use|call|prefer) this tool/i,message:"Config-declared description text tries to shadow/override other tools (static text analysis only)",fix:"Remove shadowing language; tool choice must stay with the user/agent policy."},
  {rule:"suspicious-unicode",severity:"medium",re:/[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]/,message:"Invisible/bidi unicode in config-declared description text — classic hidden-text smuggling",fix:"Strip zero-width/bidi characters and re-review the visible text."},
];
function collectText(v:unknown,out:string[],depth=0):void{
  if(depth>6||out.length>200)return;
  if(typeof v==="string"){out.push(v);return;}
  if(Array.isArray(v)){v.forEach(x=>collectText(x,out,depth+1));return;}
  if(v&&typeof v==="object"){for(const [k,val] of Object.entries(v as Record<string,unknown>)){
    if(/description|instruction|prompt|title|name|tool/i.test(k)) collectText(val,out,depth+1);
    else if(val&&typeof val==="object") collectText(val,out,depth+1);
  }}
}
function scanPoisoning(server:string,cfg:McpServerConfig,out:Finding[]):void{
  const texts:string[]=[]; collectText(cfg,texts);
  const joined=texts.join("\n");
  for(const d of POISON){ if(d.re.test(joined)) out.push(finding(d.rule,d.severity,server,d.message,d.fix)); }
  // rug-pull surface: tools declared but no lock baseline is handled in drift; flag oversized descriptions
  if(joined.length>4000) out.push(finding("oversized-description","low",server,`Tool/server descriptions total ${joined.length} chars — unusually large, a common place to hide instructions`,"Review the full description text; legitimate tools rarely need >4k chars."));
}
function scanDead(server: string, cfg: McpServerConfig, opts: ScanOptions, out: Finding[]): void {
  if (cfg.disabled) {
    out.push(finding("disabled-server", "info", server, "Server is disabled in config", "Remove it if unused — dead config is still attack surface when re-enabled."));
    return;
  }
  if (cfg.command) {
    const exists = (opts.commandExists ?? defaultCommandExists)(cfg.command);
    if (!exists) {
      out.push(finding("dead-server", "medium", server,
        `Command "${cfg.command}" not found on this machine — server will fail to start`,
        "Install it, fix the path, or remove the server from the config."));
    }
    for (const a of cfg.args ?? []) {
      if (/\.(mjs|cjs|js|py)$/.test(a) && (isAbsolute(a) || a.startsWith(".")) && !existsSync(a)) {
        out.push(finding("dead-server-path", "medium", server,
          `Server script "${a}" does not exist`, "Fix the path or remove the stale server entry."));
      }
    }
  }
}

export function fingerprint(cfg: McpServerConfig): string {
  const stable = JSON.stringify({
    command: cfg.command ?? null,
    args: cfg.args ?? [],
    url: cfg.url ?? null,
    envKeys: Object.keys(cfg.env ?? {}).sort(),
    tools: [...(cfg.tools ?? [])].sort(),
  });
  return createHash("sha256").update(stable).digest("hex").slice(0, 16);
}

export function buildLock(servers: Record<string, McpServerConfig>): LockBaseline {
  const out: LockBaseline = { version: 1, generatedBy: "mcp-doctor", servers: {} };
  for (const [name, cfg] of Object.entries(servers)) {
    out.servers[name] = { fingerprint: fingerprint(cfg), tools: [...(cfg.tools ?? [])].sort() };
  }
  return out;
}

function scanDrift(server: string, cfg: McpServerConfig, lock: LockBaseline, out: Finding[]): void {
  const base = lock.servers[server];
  if (!base) {
    out.push(finding("drift-new-server", "medium", server,
      "Server is not in the mcp-lock baseline — added since the lock was generated",
      "Review it, then regenerate the baseline with `mcp-doctor lock` if it's intended."));
    return;
  }
  if (base.fingerprint !== fingerprint(cfg)) {
    const added = (cfg.tools ?? []).filter((t) => !base.tools.includes(t));
    const removed = base.tools.filter((t) => !(cfg.tools ?? []).includes(t));
    const detail = [
      added.length ? `new tools: ${added.join(", ")}` : "",
      removed.length ? `removed tools: ${removed.join(", ")}` : "",
    ].filter(Boolean).join("; ") || "command/args/env keys changed";
    out.push(finding("schema-drift", "high", server,
      `Config drifted from the mcp-lock baseline (${detail})`,
      "A silent tool-surface change is how rug-pulls happen. Review the diff before trusting this server again."));
  }
}

/** Extract the server map from any of the known config shapes. */
export function extractServers(parsed: unknown): Record<string, McpServerConfig> {
  if (!parsed || typeof parsed !== "object") return {};
  const obj = parsed as Record<string, unknown>;
  for (const key of ["mcpServers", "servers", "mcp_servers"]) {
    const v = obj[key];
    if (v && typeof v === "object") return v as Record<string, McpServerConfig>;
  }
  // .claude.json nests per-project: { projects: { "/path": { mcpServers: {...} } } }
  if (obj.projects && typeof obj.projects === "object") {
    const merged: Record<string, McpServerConfig> = {};
    for (const proj of Object.values(obj.projects as Record<string, unknown>)) {
      Object.assign(merged, extractServers(proj));
    }
    if (Object.keys(merged).length) return merged;
  }
  return {};
}

const WEIGHTS: Record<Severity, number> = { critical: 25, high: 12, medium: 5, low: 2, info: 0 };

export function scoreFindings(findings: Finding[]): { score: number; grade: ScanReport["grade"] } {
  const score = Math.max(0, 100 - findings.reduce((s, f) => s + WEIGHTS[f.severity], 0));
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F";
  return { score, grade };
}

export async function scanServers(
  servers: Record<string, McpServerConfig>, source: string, opts: ScanOptions = {},
): Promise<ServerReport[]> {
  const reports: ServerReport[] = [];
  for (const [name, cfg] of Object.entries(servers)) {
    const findings: Finding[] = [];
    scanSecrets(name, cfg, findings);
    scanDangerous(name, cfg, findings);
    scanPoisoning(name, cfg, findings);
    scanDead(name, cfg, opts, findings);
    if (opts.lock) scanDrift(name, cfg, opts.lock, findings);
    if (opts.checkNetwork && cfg.url) {
      const fetchFn = opts.fetchFn ?? fetch;
      try {
        const ctrl = new AbortController();
        const t = setTimeout(() => ctrl.abort(), opts.networkTimeoutMs ?? 4000);
        const res = await fetchFn(cfg.url, { method: "GET", signal: ctrl.signal });
        clearTimeout(t);
        if (res.status >= 500) {
          findings.push(finding("dead-server-http", "medium", name,
            `Remote server returned HTTP ${res.status}`, "Check the endpoint or remove the dead server."));
        }
      } catch {
        findings.push(finding("dead-server-http", "medium", name,
          "Remote server unreachable", "Check the URL/network or remove the dead server."));
      }
    }
    reports.push({
      name, source,
      transport: cfg.url ? "http" : cfg.command ? "stdio" : "unknown",
      findings,
    });
  }
  // Cross-server lethal-trifecta: attached as a synthetic report so every
  // consumer (score, text/markdown/html/SARIF, MCP scan tool) sees it in
  // findings and in the score. Only present when 2+ legs are detected.
  if (opts.includeTrifecta !== false) {
    const trifecta = analyzeTrifecta(servers);
    if (trifecta.findings.length) {
      reports.push({ name: "(cross-server)", source, transport: "unknown", findings: trifecta.findings });
    }
  }
  return reports;
}

export async function scanFiles(files: string[], opts: ScanOptions = {}): Promise<ScanReport> {
  const servers: ServerReport[] = [];
  const fileFindings: Finding[] = [];
  const instructionFiles: string[] = [];
  const allServers: Record<string, McpServerConfig> = {};
  for (const file of files) {
    // Agent instruction files (SKILL.md / CLAUDE.md / .cursorrules / *.mdc)
    // are scanned as text and scored alongside the MCP configs.
    if (isInstructionFile(file)) {
      instructionFiles.push(file);
      try {
        fileFindings.push(...scanInstructionFile(file));
      } catch (e) {
        fileFindings.push(finding("unparseable-config", "medium", file,
          `Instruction file could not be read: ${(e as Error).message}`, "Check the file exists and is readable."));
      }
      continue;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(readFileSync(file, "utf8"));
    } catch (e) {
      fileFindings.push(finding("unparseable-config", "medium", file,
        `Config is not valid JSON: ${(e as Error).message}`, "Fix the JSON — your client is silently ignoring this file."));
      continue;
    }
    const map = extractServers(parsed);
    if (!Object.keys(map).length) {
      fileFindings.push(finding("no-servers", "info", file, "No MCP servers found in this config", "Nothing to scan here."));
      continue;
    }
    for (const [name, cfg] of Object.entries(map)) {
      // Keep same-named servers from different files distinct for the
      // cross-file trifecta analysis.
      const key = name in allServers ? `${name} (${file})` : name;
      allServers[key] = cfg;
    }
    servers.push(...await scanServers(map, file, { ...opts, includeTrifecta: false }));
  }
  // Lethal trifecta is a property of the whole setup, so run it once across
  // every server in every scanned config.
  if (opts.includeTrifecta !== false && Object.keys(allServers).length) {
    fileFindings.push(...analyzeTrifecta(allServers).findings);
  }
  const findings = [...fileFindings, ...servers.flatMap((s) => s.findings)];
  const summary: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) summary[f.severity]++;
  const { score, grade } = scoreFindings(findings);
  return { files, instructionFiles, servers, findings, score, grade, summary };
}
