import { host } from "./host.js";
export class Bucket {
  constructor(readonly name: string) {}
  get(key: string): Uint8Array | undefined {
    return host.call("kv", "get", [this.name, key]);
  }
  set(key: string, value: Uint8Array): void {
    host.call("kv", "set", [this.name, key, value]);
  }
  delete(key: string): void {
    host.call("kv", "delete", [this.name, key]);
  }
  exists(key: string): boolean {
    return host.call("kv", "exists", [this.name, key], false);
  }
  listKeys(cursor: bigint | undefined): { keys: string[]; cursor?: bigint } {
    return host.call("kv", "list-keys", [this.name, cursor], { keys: [] });
  }
}
export const open = (name: string): Bucket => {
  host.call("kv", "open", [name]);
  return new Bucket(name);
};
