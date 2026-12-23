import type { Finding, McpServerConfig } from "./types.js";
/**
 * Lethal-trifecta analysis (Simon Willison's term): an agent setup is at
 * risk of data exfiltration via prompt injection when, across ALL configured
 * servers combined, it has
 *   1. access to private data,
 *   2. exposure to untrusted content, and
 *   3. a way to communicate externally.
 * Any two legs are usually manageable; all three together mean injected
 * instructions in untrusted content can read private data and send it out.
 *
 * Honest scope: capabilities are inferred statically from server names,
 * commands, args, declared tools and config descriptions. Servers are never
 * started and live tool lists are never fetched, so this is a heuristic
 * warning, not proof of exploitability — and a missing leg here does not
 * prove a setup is safe.
 */
export type TrifectaLeg = "private-data" | "untrusted-content" | "external-comms";
export interface ServerCapabilities {
    name: string;
    legs: TrifectaLeg[];
    shell: boolean;
}
export interface TrifectaAnalysis {
    /** Which enabled servers provide each leg. */
    legs: Record<TrifectaLeg, string[]>;
    capabilities: ServerCapabilities[];
    complete: boolean;
    findings: Finding[];
}
export declare function classifyServer(name: string, cfg: McpServerConfig): ServerCapabilities;
/**
 * Analyse a whole server map (one config, or all configs merged).
 * Disabled servers are excluded — they cannot be called by the agent.
 */
export declare function analyzeTrifecta(servers: Record<string, McpServerConfig>): TrifectaAnalysis;
