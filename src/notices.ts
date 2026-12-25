// Tasteful update + star notices. Rules: interactive TTY only, never CI,
// never non-text formats, at most once/day update check, star prompt once
// ever after a completed scan, both dismissible forever via env or state.
// Opt out: MCP_DOCTOR_NO_NOTICES=1 (or NO_UPDATE_NOTIFIER=1 for updates).
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

export interface NoticeState { lastUpdateCheck?: number; latestSeen?: string; starPrompted?: boolean; dismissed?: boolean }
export function statePath(env: NodeJS.ProcessEnv = process.env): string {
  return env.MCP_DOCTOR_STATE ?? join(homedir(), ".config", "mcp-doctor", "notices.json");
}
export function readState(path = statePath()): NoticeState {
  try { return JSON.parse(readFileSync(path, "utf8")) as NoticeState; } catch { return {}; }
}
export function writeState(state: NoticeState, path = statePath()): void {
  try { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, JSON.stringify(state)); } catch { /* never fail a scan for a notice */ }
}
export function noticesAllowed(env: NodeJS.ProcessEnv = process.env, isTTY = Boolean(process.stdout.isTTY)): boolean {
  return isTTY && !env.CI && !env.MCP_DOCTOR_NO_NOTICES && env.TERM !== "dumb";
}
export function newer(a: string, b: string): boolean {
  const pa = a.split(".").map(Number), pb = b.split(".").map(Number);
  for (let i = 0; i < 3; i++) { if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) > (pb[i] ?? 0); }
  return false;
}
/** Returns a one-line update notice or null. Network: one npm registry GET/day max. */
export async function updateNotice(current: string, opts: { env?: NodeJS.ProcessEnv; isTTY?: boolean; fetchFn?: typeof fetch; now?: number; path?: string } = {}): Promise<string | null> {
  const env = opts.env ?? process.env;
  if (!noticesAllowed(env, opts.isTTY ?? Boolean(process.stdout.isTTY)) || env.NO_UPDATE_NOTIFIER) return null;
  const path = opts.path ?? statePath(env);
  const state = readState(path);
  if (state.dismissed) return null;
  const now = opts.now ?? Date.now();
  let latest = state.latestSeen;
  if (!state.lastUpdateCheck || now - state.lastUpdateCheck > 24 * 3600 * 1000) {
    try {
      const ctrl = new AbortController(); const t = setTimeout(() => ctrl.abort(), 1500);
      const res = await (opts.fetchFn ?? fetch)("https://registry.npmjs.org/@omnilertlab%2Fmcp-doctor/latest", { signal: ctrl.signal });
      clearTimeout(t);
      if (res.ok) latest = ((await res.json()) as { version?: string }).version ?? latest;
    } catch { /* offline is fine, stay silent */ }
    writeState({ ...state, lastUpdateCheck: now, latestSeen: latest }, path);
  }
  return latest && newer(latest, current)
    ? `⬆️  mcp-doctor ${latest} is available (you have ${current}). Update: npx @omnilertlab/mcp-doctor@${latest}  ·  silence: MCP_DOCTOR_NO_NOTICES=1`
    : null;
}
/** Once ever, only after value was delivered (a scan completed). */
export function starNotice(opts: { env?: NodeJS.ProcessEnv; isTTY?: boolean; path?: string } = {}): string | null {
  const env = opts.env ?? process.env;
  if (!noticesAllowed(env, opts.isTTY ?? Boolean(process.stdout.isTTY))) return null;
  const path = opts.path ?? statePath(env);
  const state = readState(path);
  if (state.dismissed || state.starPrompted) return null;
  writeState({ ...state, starPrompted: true }, path);
  return "⭐ If mcp-doctor caught something useful, a star helps other MCP users find it: https://github.com/omnilertlab/mcp-doctor (shown once; MCP_DOCTOR_NO_NOTICES=1 silences notices)";
}
export function dismissNotices(path = statePath()): void { writeState({ ...readState(path), dismissed: true }, path); }
export { existsSync };
