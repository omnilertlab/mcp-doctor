import { existsSync } from "node:fs";
export interface NoticeState {
    lastUpdateCheck?: number;
    latestSeen?: string;
    starPrompted?: boolean;
    dismissed?: boolean;
}
export declare function statePath(env?: NodeJS.ProcessEnv): string;
export declare function readState(path?: string): NoticeState;
export declare function writeState(state: NoticeState, path?: string): void;
export declare function noticesAllowed(env?: NodeJS.ProcessEnv, isTTY?: boolean): boolean;
export declare function newer(a: string, b: string): boolean;
/** Returns a one-line update notice or null. Network: one npm registry GET/day max. */
export declare function updateNotice(current: string, opts?: {
    env?: NodeJS.ProcessEnv;
    isTTY?: boolean;
    fetchFn?: typeof fetch;
    now?: number;
    path?: string;
}): Promise<string | null>;
/** Once ever, only after value was delivered (a scan completed). */
export declare function starNotice(opts?: {
    env?: NodeJS.ProcessEnv;
    isTTY?: boolean;
    path?: string;
}): string | null;
export declare function dismissNotices(path?: string): void;
export { existsSync };
