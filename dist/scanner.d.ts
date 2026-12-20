import type { Finding, LockBaseline, McpServerConfig, ScanOptions, ScanReport, ServerReport, Severity } from "./types.js";
export type { Finding, LockBaseline, McpServerConfig, ScanOptions, ScanReport, ServerReport, Severity };
export declare function redact(value: string): string;
/** Basename of a command on any OS, minus Windows executable suffixes: "C:\\tools\\npx.cmd" -> "npx". */
export declare function runnerName(command: string): string;
export declare function defaultCommandExists(cmd: string): boolean;
export declare function fingerprint(cfg: McpServerConfig): string;
export declare function buildLock(servers: Record<string, McpServerConfig>): LockBaseline;
/** Extract the server map from any of the known config shapes. */
export declare function extractServers(parsed: unknown): Record<string, McpServerConfig>;
export declare function scoreFindings(findings: Finding[]): {
    score: number;
    grade: ScanReport["grade"];
};
export declare function scanServers(servers: Record<string, McpServerConfig>, source: string, opts?: ScanOptions): Promise<ServerReport[]>;
export declare function scanFiles(files: string[], opts?: ScanOptions): Promise<ScanReport>;
