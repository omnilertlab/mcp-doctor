import type { ScanReport } from "./types.js";
export declare const CONSENT_VERSION = 1;
export declare const TELEMETRY_ENDPOINT = "https://ledger-api.omnilert.tech/v1/events";
export type ConsentState = "unset" | "opted-in" | "opted-out";
export declare const CATEGORIES: readonly ["secrets", "permissions", "transport", "supply_chain", "config_hygiene", "other"];
export type Category = (typeof CATEGORIES)[number];
export declare function categoryForRule(rule: string): Category;
export declare function scoreBand(score: number): string;
export interface ScanEvent {
    schema_version: 1;
    event_type: "scan_completed";
    client: "cli" | "mac_app";
    app_version: string;
    os: string;
    arch: string;
    score_band: string;
    finding_counts: Record<Category, number>;
}
export interface CrashFrame {
    module: string;
    fn: string;
    line: number;
}
export interface CrashEvent {
    schema_version: 1;
    event_type: "crash";
    client: "cli" | "mac_app";
    app_version: string;
    os: string;
    arch: string;
    error_type: string;
    frames: CrashFrame[];
}
export type TelemetryEvent = ScanEvent | CrashEvent;
export declare function buildScanEvent(report: ScanReport, client?: "cli" | "mac_app"): ScanEvent;
/** Scrub a crash: error class + first-party frames only. Message dropped. */
export declare function buildCrashEvent(err: unknown, client?: "cli" | "mac_app"): CrashEvent;
/** Fail-closed preflight: serialized payload must match the allowlist. */
export declare function validateEvent(event: TelemetryEvent): boolean;
export declare function consentPath(env?: NodeJS.ProcessEnv): string;
export declare function readConsent(env?: NodeJS.ProcessEnv): ConsentState;
export declare function writeConsent(state: Exclude<ConsentState, "unset">, env?: NodeJS.ProcessEnv): void;
export declare function deleteConsent(env?: NodeJS.ProcessEnv): void;
export declare function isCI(env?: NodeJS.ProcessEnv): boolean;
/**
 * Effective opt-in for this run. Hard-off overrides (env 0, DO_NOT_TRACK,
 * CI) beat everything, including --telemetry. Explicit per-run flag/env=1
 * counts as consent for that run only.
 */
export declare function telemetryEnabled(opts?: {
    flag?: boolean | null;
    env?: NodeJS.ProcessEnv;
}): boolean;
export declare const CONSENT_PROMPT: string;
/** One-time prompt: interactive TTY only, default No, EOF/Ctrl-C = No. */
export declare function maybePromptConsent(opts?: {
    flag?: boolean | null;
    env?: NodeJS.ProcessEnv;
    input?: NodeJS.ReadStream;
    output?: NodeJS.WriteStream;
}): Promise<void>;
/** Fire-and-forget send: 1.5s timeout, zero retries, silent on failure. */
export declare function sendEvent(event: TelemetryEvent, opts?: {
    flag?: boolean | null;
    env?: NodeJS.ProcessEnv;
    fetchFn?: typeof fetch;
}): Promise<boolean>;
