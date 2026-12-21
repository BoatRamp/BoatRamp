import { host } from "./host.js";
export const log = (level: string, context: string, message: string): void =>
  host.call("logging", "log", [level, context, message]);
