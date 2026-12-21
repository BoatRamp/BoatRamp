import { host } from "./host.js";
export const emitHttpDynamic = (host_: string, port: number, req: unknown) =>
  host.call("http-egress", "emit-http-dynamic", [host_, port, req], { status: 200, headers: [], body: new Uint8Array() });
