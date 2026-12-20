import type { Finding, ScanReport } from "./types.js";
export declare const VERSION = "0.4.0";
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
 */
export declare function fixConfig(parsed: unknown): FixResult;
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
