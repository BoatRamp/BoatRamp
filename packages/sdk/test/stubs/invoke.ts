import { host } from "./host.js";
export class IncomingResponse {
  constructor(readonly chunks: Uint8Array[]) {}
  status(): number {
    return 200;
  }
  headers() {
    return [{ name: "x", value: new TextEncoder().encode("1") }];
  }
  read(_max: bigint): Uint8Array {
    return this.chunks.shift() ?? new Uint8Array();
  }
}
export const invoke = (t: string, r: unknown) =>
  host.call("invoke", "invoke", [t, r], { status: 200, headers: [], body: new Uint8Array() });
export const invokeStreaming = (t: string, r: unknown): IncomingResponse =>
  host.call("invoke", "invoke-streaming", [t, r], new IncomingResponse([]));
