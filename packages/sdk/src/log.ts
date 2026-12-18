// `@boatramp/sdk/log` — leveled log lines. They go to the component's stderr, which the host
// captures into the node log with the invocation's context (a JS route handler is built with
// `-d stdio`, which keeps stderr and drops stdout).

/** A log level. */
export type Level = "trace" | "debug" | "info" | "warn" | "error";

/** Emit one line at `level`. */
export function log(level: Level, message: string): void {
  console.error(`[${level}] ${message}`);
}

export const trace = (message: string): void => log("trace", message);
export const debug = (message: string): void => log("debug", message);
export const info = (message: string): void => log("info", message);
export const warn = (message: string): void => log("warn", message);
export const error = (message: string): void => log("error", message);
