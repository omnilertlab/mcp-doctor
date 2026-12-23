/**
 * Opt-in analytics + crash reporting (Phase 18). Privacy contract:
 * - Default OFF. Nothing is sent unless the user explicitly opts in
 *   (`mcp-doctor telemetry on`, `--telemetry`, MCP_DOCTOR_TELEMETRY=1,
 *   or answering yes to the one-time interactive prompt).
 * - Hard-off overrides always win: MCP_DOCTOR_TELEMETRY=0,
 *   DO_NOT_TRACK=1, any CI environment, non-TTY (never prompt, never send).
 * - Allowlist payload only: version, OS, arch, score band, finding
 *   counts by category, scrubbed crash frames. NEVER config contents,
 *   secrets, paths, server names, usernames, error messages, or IDs.
 * - Backend stores aggregate counters only (no raw events, no IPs).
 * Design reviewed by Neon High (Carbon/Claude quota 429 on 2026-12-20).
 */
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";
import { VERSION } from "./features.js";
import type { ScanReport } from "./types.js";

export const CONSENT_VERSION = 1;
export const TELEMETRY_ENDPOINT = "https://ledger-api.omnilert.tech/v1/events";
export type ConsentState = "unset" | "opted-in" | "opted-out";

export const CATEGORIES = [
  "secrets", "permissions", "transport", "supply_chain", "config_hygiene", "other",
] as const;
export type Category = (typeof CATEGORIES)[number];

const RULE_CATEGORY: Record<string, Category> = {
  "leaked-secret": "secrets", "plaintext-secret-env": "secrets",
  "allow-all": "permissions", "chmod-777": "permissions", "sudo": "permissions",
  "docker-privileged": "permissions", "destructive-rm": "permissions",
  "eval-exec": "permissions", "shell-access-tool": "permissions",
  "filesystem-access": "permissions",
  "plaintext-http": "transport", "tls-verify-off": "transport",
  "dead-server": "transport", "dead-server-http": "transport", "dead-server-path": "transport",
  "unpinned-package": "supply_chain", "shell-pipe-install": "supply_chain",
  "schema-drift": "supply_chain", "drift-new-server": "supply_chain",
  "tool-poisoning-exfiltration": "config_hygiene",
  "tool-poisoning-hidden-instruction": "config_hygiene",
  "prompt-injection-description": "config_hygiene",
  "oversized-description": "config_hygiene", "suspicious-unicode": "config_hygiene",
  "tool-shadowing": "config_hygiene", "unparseable-config": "config_hygiene",
  "disabled-server": "config_hygiene", "no-servers": "config_hygiene",
  "lethal-trifecta": "permissions", "trifecta-two-legs": "permissions",
  "instruction-hidden-directive": "config_hygiene",
  "instruction-prompt-injection": "config_hygiene",
  "instruction-exfiltration": "config_hygiene",
  "instruction-dangerous-command": "permissions",
  "instruction-permission-bypass": "permissions",
  "instruction-tool-shadowing": "config_hygiene",
  "instruction-bidi-unicode": "config_hygiene",
  "instruction-zero-width-unicode": "config_hygiene",
  "instruction-html-comment-directive": "config_hygiene",
  "instruction-leaked-secret": "secrets",
};

export function categoryForRule(rule: string): Category {
  return RULE_CATEGORY[rule] ?? "other";
}

export function scoreBand(score: number): string {
  if (score >= 90) return "90-100";
  if (score >= 75) return "75-89";
  if (score >= 50) return "50-74";
  if (score >= 25) return "25-49";
  return "0-24";
}

function osName(platform: string = process.platform): string {
  return ["darwin", "linux", "win32"].includes(platform) ? platform : "other";
}
function archName(arch: string = process.arch): string {
  return ["arm64", "x64"].includes(arch) ? arch : "other";
}

export interface ScanEvent {
  schema_version: 1; event_type: "scan_completed"; client: "cli" | "mac_app";
  app_version: string; os: string; arch: string; score_band: string;
  finding_counts: Record<Category, number>;
}
export interface CrashFrame { module: string; fn: string; line: number }
export interface CrashEvent {
  schema_version: 1; event_type: "crash"; client: "cli" | "mac_app";
  app_version: string; os: string; arch: string;
  error_type: string; frames: CrashFrame[];
}
export type TelemetryEvent = ScanEvent | CrashEvent;

export function buildScanEvent(report: ScanReport, client: "cli" | "mac_app" = "cli"): ScanEvent {
  const finding_counts = Object.fromEntries(CATEGORIES.map((c) => [c, 0])) as Record<Category, number>;
  for (const f of report.findings) {
    const c = categoryForRule(f.rule);
    finding_counts[c] = Math.min(1000, finding_counts[c] + 1);
  }
  return {
    schema_version: 1, event_type: "scan_completed", client,
    app_version: VERSION, os: osName(), arch: archName(),
    score_band: scoreBand(report.score), finding_counts,
  };
}

const FIRST_PARTY = new Set([
  "index.js", "scanner.js", "features.js", "configs.js", "report.js",
  "server.js", "ui.js", "telemetry.js", "types.js",
]);
const SAFE_FN = /^[A-Za-z0-9_$.<>]{1,64}$/;

/** Scrub a crash: error class + first-party frames only. Message dropped. */
export function buildCrashEvent(err: unknown, client: "cli" | "mac_app" = "cli"): CrashEvent {
  const name = err instanceof Error ? err.constructor.name : "Error";
  const error_type = /^[A-Za-z][A-Za-z0-9_]{0,47}$/.test(name) ? name : "Error";
  const frames: CrashFrame[] = [];
  let sawExternal = false;
  const stack = err instanceof Error && typeof err.stack === "string" ? err.stack : "";
  for (const line of stack.split("\n").slice(1)) {
    if (frames.length >= 15) break;
    const m = line.match(/at\s+(?:async\s+)?([^\s(]+)?\s*\(?([^()\s]+):(\d+):\d+\)?/);
    if (!m) continue;
    const base = m[2].split(/[\\/]/).pop() ?? "";
    if (FIRST_PARTY.has(base)) {
      const fn = (m[1] ?? "anonymous").split(".").pop() ?? "anonymous";
      frames.push({
        module: `mcp-doctor/${base}`,
        fn: SAFE_FN.test(fn) ? fn : "anonymous",
        line: Math.min(100000, Number(m[3]) || 0),
      });
    } else if (!sawExternal) {
      sawExternal = true;
      frames.push({ module: "<external>", fn: "<external>", line: 0 });
    }
  }
  if (!frames.length) frames.push({ module: "<external>", fn: "<external>", line: 0 });
  return {
    schema_version: 1, event_type: "crash", client, app_version: VERSION,
    os: osName(), arch: archName(), error_type, frames,
  };
}

const FORBIDDEN = [
  /\/Users\//, /\/home\//, /[A-Za-z]:\\/, /:\/\//, /@/,
  /\bsk-[A-Za-z0-9]/, /\bghp_[A-Za-z0-9]/, /\bBearer\s/, /\beyJ[A-Za-z0-9_-]{10,}/,
];
/** Fail-closed preflight: serialized payload must match the allowlist. */
export function validateEvent(event: TelemetryEvent): boolean {
  const json = JSON.stringify(event);
  if (json.length > 4096) return false;
  if (FORBIDDEN.some((re) => re.test(json))) return false;
  if (!/^\d+\.\d+\.\d+$/.test(event.app_version)) return false;
  if (event.event_type === "scan_completed") {
    return Object.keys(event.finding_counts).every((k) =>
      (CATEGORIES as readonly string[]).includes(k));
  }
  return event.frames.every((f) =>
    f.module === "<external>" || /^mcp-doctor\/[a-zA-Z0-9_./-]{1,80}$/.test(f.module));
}

// ---- consent state -------------------------------------------------------
export function consentPath(env: NodeJS.ProcessEnv = process.env): string {
  if (env.MCP_DOCTOR_TELEMETRY_FILE) return env.MCP_DOCTOR_TELEMETRY_FILE;
  const base = env.XDG_CONFIG_HOME || join(homedir(), ".config");
  return join(base, "mcp-doctor", "telemetry.json");
}

export function readConsent(env: NodeJS.ProcessEnv = process.env): ConsentState {
  try {
    const raw = JSON.parse(readFileSync(consentPath(env), "utf8")) as {
      state?: string; consent_version?: number;
    };
    // Schema/policy bump fails closed until re-consent.
    if (raw.consent_version !== CONSENT_VERSION) return "unset";
    return raw.state === "opted-in" || raw.state === "opted-out" ? raw.state : "unset";
  } catch { return "unset"; }
}

export function writeConsent(state: Exclude<ConsentState, "unset">,
                             env: NodeJS.ProcessEnv = process.env): void {
  const path = consentPath(env);
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeFileSync(path, JSON.stringify({ state, consent_version: CONSENT_VERSION }) + "\n",
                { mode: 0o600 });
}

export function deleteConsent(env: NodeJS.ProcessEnv = process.env): void {
  rmSync(consentPath(env), { force: true });
}

const CI_VARS = ["CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "CIRCLECI"];
export function isCI(env: NodeJS.ProcessEnv = process.env): boolean {
  return CI_VARS.some((v) => env[v]);
}

/**
 * Effective opt-in for this run. Hard-off overrides (env 0, DO_NOT_TRACK,
 * CI) beat everything, including --telemetry. Explicit per-run flag/env=1
 * counts as consent for that run only.
 */
export function telemetryEnabled(opts: {
  flag?: boolean | null; env?: NodeJS.ProcessEnv;
} = {}): boolean {
  const env = opts.env ?? process.env;
  if (env.MCP_DOCTOR_TELEMETRY === "0" || env.DO_NOT_TRACK === "1" || isCI(env)) return false;
  if (opts.flag === false) return false;
  if (opts.flag === true || env.MCP_DOCTOR_TELEMETRY === "1") return true;
  return readConsent(env) === "opted-in";
}

export const CONSENT_PROMPT =
  "Share anonymous usage stats to help improve mcp-doctor? " +
  "Sends only: app version, OS, score band, finding counts by category, " +
  "and scrubbed crash frames. Never config contents, secrets, paths or " +
  "server names. Stored as aggregate counters only. " +
  "Change anytime: mcp-doctor telemetry off. [y/N] ";

/** One-time prompt: interactive TTY only, default No, EOF/Ctrl-C = No. */
export async function maybePromptConsent(opts: {
  flag?: boolean | null; env?: NodeJS.ProcessEnv;
  input?: NodeJS.ReadStream; output?: NodeJS.WriteStream;
} = {}): Promise<void> {
  const env = opts.env ?? process.env;
  const input = opts.input ?? process.stdin;
  const output = opts.output ?? process.stderr;
  if (opts.flag != null || env.MCP_DOCTOR_TELEMETRY || env.DO_NOT_TRACK === "1" || isCI(env)) return;
  if (!input.isTTY || !output.isTTY) return;
  if (readConsent(env) !== "unset") return;
  const rl = createInterface({ input, output });
  const answer = await new Promise<string>((resolve) => {
    let done = false;
    const finish = (v: string) => { if (!done) { done = true; rl.close(); resolve(v); } };
    rl.on("close", () => finish(""));
    rl.question(CONSENT_PROMPT, finish);
  });
  writeConsent(/^\s*y(es)?\s*$/i.test(answer) ? "opted-in" : "opted-out", env);
}

/** Fire-and-forget send: 1.5s timeout, zero retries, silent on failure. */
export async function sendEvent(event: TelemetryEvent, opts: {
  flag?: boolean | null; env?: NodeJS.ProcessEnv; fetchFn?: typeof fetch;
} = {}): Promise<boolean> {
  if (!telemetryEnabled(opts)) return false;
  if (!validateEvent(event)) return false;
  const env = opts.env ?? process.env;
  const url = env.MCP_DOCTOR_TELEMETRY_URL || TELEMETRY_ENDPOINT;
  if (!url.startsWith("https://") && !/^http:\/\/(127\.0\.0\.1|localhost)(:|\/|$)/.test(url)) return false;
  try {
    const resp = await (opts.fetchFn ?? fetch)(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(event),
      signal: AbortSignal.timeout(1500),
    });
    return resp.ok;
  } catch { return false; }
}
