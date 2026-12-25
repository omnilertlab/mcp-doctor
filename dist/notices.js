// Tasteful update + star notices. Rules: interactive TTY only, never CI,
// never non-text formats, at most once/day update check, star prompt once
// ever after a completed scan, both dismissible forever via env or state.
// Opt out: MCP_DOCTOR_NO_NOTICES=1 (or NO_UPDATE_NOTIFIER=1 for updates).
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
export function statePath(env = process.env) {
    return env.MCP_DOCTOR_STATE ?? join(homedir(), ".config", "mcp-doctor", "notices.json");
}
export function readState(path = statePath()) {
    try {
        return JSON.parse(readFileSync(path, "utf8"));
    }
    catch {
        return {};
    }
}
export function writeState(state, path = statePath()) {
    try {
        mkdirSync(dirname(path), { recursive: true });
        writeFileSync(path, JSON.stringify(state));
    }
    catch { /* never fail a scan for a notice */ }
}
export function noticesAllowed(env = process.env, isTTY = Boolean(process.stdout.isTTY)) {
    return isTTY && !env.CI && !env.MCP_DOCTOR_NO_NOTICES && env.TERM !== "dumb";
}
export function newer(a, b) {
    const pa = a.split(".").map(Number), pb = b.split(".").map(Number);
    for (let i = 0; i < 3; i++) {
        if ((pa[i] ?? 0) !== (pb[i] ?? 0))
            return (pa[i] ?? 0) > (pb[i] ?? 0);
    }
    return false;
}
/** Returns a one-line update notice or null. Network: one npm registry GET/day max. */
export async function updateNotice(current, opts = {}) {
    const env = opts.env ?? process.env;
    if (!noticesAllowed(env, opts.isTTY ?? Boolean(process.stdout.isTTY)) || env.NO_UPDATE_NOTIFIER)
        return null;
    const path = opts.path ?? statePath(env);
    const state = readState(path);
    if (state.dismissed)
        return null;
    const now = opts.now ?? Date.now();
    let latest = state.latestSeen;
    if (!state.lastUpdateCheck || now - state.lastUpdateCheck > 24 * 3600 * 1000) {
        try {
            const ctrl = new AbortController();
            const t = setTimeout(() => ctrl.abort(), 1500);
            const res = await (opts.fetchFn ?? fetch)("https://registry.npmjs.org/@omnilertlab%2Fmcp-doctor/latest", { signal: ctrl.signal });
            clearTimeout(t);
            if (res.ok)
                latest = (await res.json()).version ?? latest;
        }
        catch { /* offline is fine, stay silent */ }
        writeState({ ...state, lastUpdateCheck: now, latestSeen: latest }, path);
    }
    return latest && newer(latest, current)
        ? `⬆️  mcp-doctor ${latest} is available (you have ${current}). Update: npx @omnilertlab/mcp-doctor@${latest}  ·  silence: MCP_DOCTOR_NO_NOTICES=1`
        : null;
}
/** Once ever, only after value was delivered (a scan completed). */
export function starNotice(opts = {}) {
    const env = opts.env ?? process.env;
    if (!noticesAllowed(env, opts.isTTY ?? Boolean(process.stdout.isTTY)))
        return null;
    const path = opts.path ?? statePath(env);
    const state = readState(path);
    if (state.dismissed || state.starPrompted)
        return null;
    writeState({ ...state, starPrompted: true }, path);
    return "⭐ If mcp-doctor caught something useful, a star helps other MCP users find it: https://github.com/omnilertlab/mcp-doctor (shown once; MCP_DOCTOR_NO_NOTICES=1 silences notices)";
}
export function dismissNotices(path = statePath()) { writeState({ ...readState(path), dismissed: true }, path); }
export { existsSync };
