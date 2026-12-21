// `@boatramp/sdk/log` — leveled log lines through `wasi:logging` (the Rust SDK's `log` twin). The
// host captures them into the node log with the invocation's context and the level preserved.

import { log as hostLog } from "wasi:logging/logging";

/** A log level. */
export type Level = "trace" | "debug" | "info" | "warn" | "error" | "critical";

/** Emit one line at `level` under `context` (a free-form category, default `"app"`). */
export function log(level: Level, message: string, context = "app"): void {
  hostLog(level, context, message);
}

export const trace = (message: string): void => log("trace", message);
export const debug = (message: string): void => log("debug", message);
export const info = (message: string): void => log("info", message);
export const warn = (message: string): void => log("warn", message);
export const error = (message: string): void => log("error", message);
export const critical = (message: string): void => log("critical", message);
