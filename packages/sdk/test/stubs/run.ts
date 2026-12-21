import { host } from "./host.js";
type Ev = { runId: string; seq: bigint; kind: string; timestampMs: bigint; payload: Uint8Array };
export class RunStream {
  constructor(readonly events: Ev[]) {}
  next(): Ev | undefined {
    return this.events.shift();
  }
}
export const create = (): string => host.call("run", "create", [], "run-1");
export const emit = (id: string, kind: string, payload: Uint8Array): bigint =>
  host.call("run", "emit", [id, kind, new TextDecoder().decode(payload)], 1n);
export const attach = (id: string, after: bigint | undefined): RunStream =>
  host.call("run", "attach", [id, after], new RunStream([]));
export const cancel = (id: string): void => host.call("run", "cancel", [id]);
export const status = (id: string): string => host.call("run", "status", [id], "active");
