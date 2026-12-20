import type { ScanReport } from "./types.js";
export interface UiOptions {
    animate: boolean;
    color: boolean;
}
export declare function uiOptions(argv: string[], stream?: NodeJS.WriteStream): UiOptions;
export declare const paint: (on: boolean) => {
    bold: (s: string) => string;
    dim: (s: string) => string;
    green: (s: string) => string;
    red: (s: string) => string;
    yellow: (s: string) => string;
    cyan: (s: string) => string;
    magenta: (s: string) => string;
};
/** Run `work` behind a spinner with staged labels; resolves with its result. */
export declare function withSpinner<T>(ui: UiOptions, labels: string[], work: () => Promise<T>): Promise<T>;
export declare function banner(ui: UiOptions, version: string): string;
/** Animated, colored report for interactive terminals. */
export declare function printAnimatedReport(report: ScanReport, ui: UiOptions): Promise<void>;
