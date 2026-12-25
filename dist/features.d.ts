import type { Finding, ScanReport } from "./types.js";
export declare const VERSION = "0.5.0";
export declare const RULE_INFO: Record<string, {
    title: string;
    why: string;
    fix: string;
}>;
export declare function explainRule(rule: string): string;
export interface FixAction {
    server: string;
    action: string;
}
export interface FixResult {
    config: unknown;
    actions: FixAction[];
    manual: FixAction[];
}
/**
 * Safe, mechanical autofixes only. Never invents a version pin, never deletes a
 * server, never prints a secret. Anything needing judgement lands in `manual`.
 * Synchronous and fully offline: unpinned packages stay manual here.
 * Use fixConfigWithPins() to resolve exact versions from the npm registry.
 */
export declare function fixConfig(parsed: unknown): FixResult;
export interface PinOptions {
    /** Injectable for tests. Defaults to global fetch. */
    fetchFn?: typeof fetch;
    /** Registry base URL. Defaults to https://registry.npmjs.org */
    registryUrl?: string;
    timeoutMs?: number;
}
/**
 * Look up the current `latest` version of an npm package.
 * Returns null on ANY failure (offline, 404, malformed response) — callers
 * must then leave the spec unpinned and say so. A version is never guessed.
 * Only the package name is sent to the registry; no config data leaves.
 */
export declare function resolveLatestVersion(name: string, opts?: PinOptions): Promise<string | null>;
/**
 * fixConfig + auto-pin: `npx -y pkg` / `bunx --yes pkg` (including
 * --package=pkg) are rewritten to the exact version the npm registry
 * currently reports as `latest`. If the lookup fails for any reason the
 * spec is left untouched and reported as manual — never guessed.
 * uvx (PyPI) specs are left manual. Everything else is fixConfig().
 */
export declare function fixConfigWithPins(parsed: unknown, opts?: PinOptions): Promise<FixResult>;
/** Score a config object before/after fixing, for the before→after headline. */
export declare function scoreConfig(parsed: unknown): Promise<{
    score: number;
    grade: ScanReport["grade"];
}>;
export interface ReportDiff {
    scoreBefore: number;
    scoreAfter: number;
    delta: number;
    added: Finding[];
    resolved: Finding[];
}
export declare function diffReports(before: ScanReport, after: ScanReport): ReportDiff;
export declare function formatDiff(d: ReportDiff): string;
export declare function toSarif(report: ScanReport): string;
export declare function toMarkdown(report: ScanReport): string;
export declare function toHtml(report: ScanReport): string;
/** Shields-style score badge SVG — drop it in your README. */
export declare function toBadge(report: ScanReport): string;
/** GitHub Actions workflow annotations. */
export declare function toGithubAnnotations(report: ScanReport): string;
/** Shareable score card (SVG 1200x630, social-card sized). No secrets, no paths. */
export declare function toScoreCard(report: ScanReport): string;
