import { beforeEach, expect, test } from "vitest";
import * as env from "../src/env.js";
import { newV7, uuidV7Bytes } from "../src/id.js";
import { host } from "./stubs/host.js";

beforeEach(() => {
  host.reset();
  env.resetEnvCache();
});

test("env reads the host environment once per invocation", () => {
  host.env = [["A", "1"]];
  expect(env.get("A")).toBe("1");
  expect(env.get("B")).toBeUndefined();
  expect(() => env.require("B")).toThrow(/B is not set/);
  expect(env.all()).toEqual({ A: "1" });
  expect(host.calls.filter((c) => c.fn === "get-environment")).toHaveLength(1);
});

test("UUIDv7: version, variant and the millisecond timestamp", () => {
  const b = uuidV7Bytes(0x0123456789ab);
  expect([...b.slice(0, 6)]).toEqual([0x01, 0x23, 0x45, 0x67, 0x89, 0xab]);
  expect((b[6] as number) >> 4).toBe(7);
  expect((b[8] as number) >> 6).toBe(2);
  expect(newV7()).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  expect(newV7(1) < newV7(2)).toBe(true);
});
