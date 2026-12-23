import { existsSync, readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { discoverConfigs } from "./configs.js";
import { extractServers, scanFiles, scanServers, scoreFindings } from "./scanner.js";
import type { LockBaseline, ScanReport, Severity } from "./types.js";
import { explainRule, fixConfig, scoreConfig, VERSION } from "./features.js";

export const SERVER_INFO = { name: "mcp-doctor", version: VERSION };
export const PROTOCOL_VERSION = "2024-11-05";

const inputSchema = {
  type: "object",
  properties: {
    paths: { type: "array", items: { type: "string" }, description: "MCP config file paths to scan; SKILL.md / CLAUDE.md / .cursorrules instruction files are also accepted and scanned as text. Omit to auto-discover Claude Desktop, Cursor, VS Code and Windsurf configs." },
    config: { type: "object", description: "Inline MCP config object (mcpServers/servers shape) to scan instead of files." },
    check_network: { type: "boolean", description: "Probe remote http servers for reachability." },
    lock_path: { type: "string", description: "Path to an mcp-lock baseline JSON for schema-drift detection." },
  },
  additionalProperties: false,
} as const;

export const TOOLS = [
  {
    name: "scan",
    description: "Static, local scan of MCP client configs (and SKILL.md/CLAUDE.md/.cursorrules instruction files) for leaked secrets, dangerous tools, possible tool poisoning/prompt injection in config-declared description text, cross-server lethal-trifecta risk, dead servers, unpinned packages and schema drift. Servers are never started and live tool descriptions are not fetched, so a clean score does not prove a server is safe. Returns the full report with redacted evidence and fixes.",
    inputSchema,
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  },
  {
    name: "fix",
    description: "Return a safely auto-fixed copy of an MCP config (secrets moved to ${VAR} references, sudo/blanket flags removed, broad filesystem paths scoped, http upgraded to https) plus the action list and score before/after. Read-only and offline: never writes files, never returns a secret, and unpinned packages are reported as manual (the CLI fix command can auto-pin them via the npm registry). Pass config inline.",
    inputSchema,
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  },
  {
    name: "explain",
    description: "Explain one mcp-doctor rule: why it matters and how to fix it. Pass rule id, e.g. leaked-secret.",
    inputSchema: { type: "object", properties: { rule: { type: "string" } }, required: ["rule"], additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  },
  {
    name: "score",
    description: "Return only the 0-100 security score, grade (A-F) and finding counts for MCP client configs. Use for a quick health check.",
    inputSchema,
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  },
] as const;

interface ToolArgs { paths?: unknown; config?: unknown; check_network?: unknown; lock_path?: unknown; rule?: unknown }

async function runScan(args: ToolArgs): Promise<ScanReport> {
  let lock: LockBaseline | null = null;
  if (typeof args.lock_path === "string" && args.lock_path) {
    if (!existsSync(args.lock_path)) throw new Error(`Lock file not found: ${args.lock_path}`);
    lock = JSON.parse(readFileSync(args.lock_path, "utf8")) as LockBaseline;
  }
  const opts = { checkNetwork: args.check_network === true, lock };
  if (args.config && typeof args.config === "object") {
    const servers = await scanServers(extractServers(args.config), "inline-config", opts);
    const findings = servers.flatMap((s) => s.findings);
    const summary: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of findings) summary[f.severity]++;
    const { score, grade } = scoreFindings(findings);
    return { files: [], servers, findings, score, grade, summary };
  }
  const paths = Array.isArray(args.paths) ? args.paths.filter((p): p is string => typeof p === "string") : [];
  const targets = paths.length ? paths : discoverConfigs();
  if (!targets.length) throw new Error("No MCP configs found. Pass paths explicitly, e.g. [\"~/.cursor/mcp.json\"].");
  for (const f of targets) if (!existsSync(f)) throw new Error(`Config not found: ${f}`);
  return scanFiles(targets, opts);
}

export async function callTool(name: string, args: ToolArgs = {}): Promise<unknown> {
  if (name === "explain") return { explanation: explainRule(String(args.rule ?? "")) };
  if (name === "fix") {
    if (!args.config || typeof args.config !== "object") throw new Error("fix needs an inline config object");
    const before = await scoreConfig(args.config);
    const result = fixConfig(args.config);
    const after = await scoreConfig(result.config);
    return { ...result, scoreBefore: before, scoreAfter: after };
  }
  if (name !== "scan" && name !== "score") throw new Error(`Unknown tool: ${name}`);
  const report = await runScan(args ?? {});
  if (name === "score") {
    return { score: report.score, grade: report.grade, summary: report.summary, files: report.files, servers: report.servers.map((s) => s.name) };
  }
  return report;
}

type JsonRpc = { jsonrpc?: string; id?: string | number | null; method?: string; params?: Record<string, unknown> };

export async function handleMessage(msg: JsonRpc): Promise<Record<string, unknown> | null> {
  const id = msg.id ?? null;
  const ok = (result: unknown) => ({ jsonrpc: "2.0", id, result });
  const err = (code: number, message: string) => ({ jsonrpc: "2.0", id, error: { code, message } });
  switch (msg.method) {
    case "initialize": {
      const requested = typeof msg.params?.protocolVersion === "string" ? msg.params.protocolVersion : PROTOCOL_VERSION;
      return ok({ protocolVersion: requested, capabilities: { tools: {} }, serverInfo: SERVER_INFO });
    }
    case "notifications/initialized":
    case "notifications/cancelled":
      return null;
    case "ping":
      return ok({});
    case "tools/list":
      return ok({ tools: TOOLS });
    case "tools/call": {
      const name = String(msg.params?.name ?? "");
      const args = (msg.params?.arguments ?? {}) as ToolArgs;
      try {
        const result = await callTool(name, args);
        return ok({ content: [{ type: "text", text: JSON.stringify(result, null, 2) }], structuredContent: result, isError: false });
      } catch (e) {
        return ok({ content: [{ type: "text", text: `mcp-doctor error: ${(e as Error).message}` }], isError: true });
      }
    }
    default:
      return id === null ? null : err(-32601, `Method not found: ${msg.method}`);
  }
}

/** MCP server over stdio (newline-delimited JSON-RPC). Logs, if any, go to stderr only. */
export function serve(): void {
  process.stdout.on("error", () => process.exit(0)); // client closed the pipe
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg: JsonRpc;
    try { msg = JSON.parse(trimmed) as JsonRpc; }
    catch { process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }) + "\n"); return; }
    handleMessage(msg).then((res) => { if (res) process.stdout.write(JSON.stringify(res) + "\n"); })
      .catch((e) => process.stderr.write(`mcp-doctor serve: ${(e as Error).message}\n`));
  });
}
