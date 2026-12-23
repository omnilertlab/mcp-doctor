import type { Finding, LockBaseline, McpServerConfig, ScanOptions, ScanReport, ServerReport, Severity } from "./types.js";
export { discoverInstructionFiles, isInstructionFile, scanInstructionFile, scanInstructionText } from "./instructions.js";
export { analyzeTrifecta, classifyServer } from "./trifecta.js";
export type { ServerCapabilities, TrifectaAnalysis, TrifectaLeg } from "./trifecta.js";
export type { Finding, LockBaseline, McpServerConfig, ScanOptions, ScanReport, ServerReport, Severity };
export declare function redact(value: string): string;
/** Basename of a command on any OS, minus Windows executable suffixes: "C:\\tools\\npx.cmd" -> "npx". */
export declare function runnerName(command: string): string;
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
/**
 * Find the package an npx/uvx/bunx invocation installs, handling
 * `-y pkg`, `--package=pkg cmd`, `-p pkg cmd` and `-- pkg`.
 */
export declare function parseRunnerPackage(args: string[]): RunnerPackage | null;
/**
 * Effective package-runner invocation, unwrapping a `sudo` prefix:
 * { command: "sudo", args: ["npx", "-y", "pkg"] } -> runner "npx",
 * args ["-y", "pkg"], offset 1 (add to arg indexes to map back).
 */
export declare function effectiveRunner(cfg: McpServerConfig): {
    runner: string;
    args: string[];
    offset: number;
};
/** Exact-version pin only: pkg@1.2.3, @scope/pkg@2025.1.14, pkg==1.2.3. Tags/ranges (@latest, @^1) are not pins. */
export declare function isPinnedPackage(pkg: string): boolean;
/** Bare package name from a spec: "@scope/pkg@latest" -> "@scope/pkg", "pkg@^1" -> "pkg". */
export declare function packageNameOf(spec: string): string;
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
