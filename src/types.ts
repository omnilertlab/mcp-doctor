export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface McpServerConfig {
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
  headers?: Record<string, string>;
  /** Some clients / lockfiles declare the tool surface explicitly. */
  tools?: string[];
  description?: string;
  instructions?: string;
  disabled?: boolean;
  [key: string]: unknown;
}

export interface Finding {
  rule: string;
  severity: Severity;
  server: string;
  message: string;
  fix: string;
  /** Redacted evidence, never a full secret. */
  evidence?: string;
}

export interface ServerReport {
  name: string;
  source: string;
  transport: "stdio" | "http" | "unknown";
  findings: Finding[];
}

export interface ScanReport {
  files: string[];
  /** Agent instruction files (SKILL.md / CLAUDE.md / .cursorrules) included in this scan. */
  instructionFiles?: string[];
  servers: ServerReport[];
  findings: Finding[];
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  summary: Record<Severity, number>;
}

export interface LockBaseline {
  version: 1;
  generatedBy: string;
  servers: Record<string, { fingerprint: string; tools: string[] }>;
}

export interface ScanOptions {
  checkNetwork?: boolean;
  networkTimeoutMs?: number;
  lock?: LockBaseline | null;
  /** Injectable for tests. */
  commandExists?: (cmd: string) => boolean;
  /** Cross-server lethal-trifecta analysis (default true). scanFiles disables
   *  it per-file and runs it once across all files instead. */
  includeTrifecta?: boolean;
  fetchFn?: typeof fetch;
}

/**
 * Honest scope, printed in every report format: mcp-doctor is static,
 * local text analysis. It never starts a server, never fetches live tool
 * descriptions, and a clean score does not prove a server/skill is safe.
 */
export const STATIC_SCOPE_NOTE =
  "Scope: static, local analysis of config and instruction-file text only. " +
  "Servers are never started and live tool descriptions are not fetched, " +
  "so a clean score does not prove a server or skill is safe.";
