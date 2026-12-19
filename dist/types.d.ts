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
    servers: ServerReport[];
    findings: Finding[];
    score: number;
    grade: "A" | "B" | "C" | "D" | "F";
    summary: Record<Severity, number>;
}
export interface LockBaseline {
    version: 1;
    generatedBy: string;
    servers: Record<string, {
        fingerprint: string;
        tools: string[];
    }>;
}
export interface ScanOptions {
    checkNetwork?: boolean;
    networkTimeoutMs?: number;
    lock?: LockBaseline | null;
    /** Injectable for tests. */
    commandExists?: (cmd: string) => boolean;
    fetchFn?: typeof fetch;
}
