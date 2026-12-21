import { host } from "./host.js";
export const send = (m: unknown): void => host.call("email", "send", [m]);
