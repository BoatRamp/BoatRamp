import { describe, expect, test } from "vitest";
import { lastMark, SQL_JSON } from "../src/requires.js";
import {
  asBool,
  asFloat,
  asInt,
  asJson,
  asText,
  asTimestamp,
  DecodeError,
  float,
  fromValue,
  int,
  json,
  NULL,
  timestampText,
  toValue,
} from "../src/value.js";

describe("toValue", () => {
  test("plain JavaScript converts unambiguously", () => {
    expect(toValue(null)).toEqual(NULL);
    expect(toValue(undefined)).toEqual(NULL);
    expect(toValue(true)).toEqual({ tag: "boolean", val: true });
    expect(toValue(3)).toEqual({ tag: "integer", val: 3n });
    expect(toValue(-7n)).toEqual({ tag: "integer", val: -7n });
    expect(toValue(1.5)).toEqual({ tag: "float", val: 1.5 });
    expect(toValue(2 ** 60)).toEqual({ tag: "float", val: 2 ** 60 }); // not a safe integer
    expect(toValue("x")).toEqual({ tag: "text", val: "x" });
    expect(toValue(new Uint8Array([1, 2]))).toEqual({ tag: "blob", val: new Uint8Array([1, 2]) });
    expect(toValue(new Date(Date.UTC(2026, 0, 2, 3, 4, 5)))).toEqual({
      tag: "text",
      val: "2026-01-02T03:04:05Z",
    });
    expect(toValue(float(3))).toEqual({ tag: "float", val: 3 });
  });

  test("an object is never silently a JSON document", () => {
    expect(() => toValue({ a: 1 } as never)).toThrow(/json\(x\)/);
  });

  test("json() marks sql-json", () => {
    expect(json({ a: [1, 2] })).toEqual({ tag: "json", val: '{"a":[1,2]}' });
    expect(lastMark()).toBe(SQL_JSON);
  });

  test("int() refuses what is not a 64-bit integer", () => {
    expect(() => int(1.5)).toThrow(RangeError);
    expect(() => int(2n ** 63n)).toThrow(RangeError);
    expect(int(-(2n ** 63n))).toEqual({ tag: "integer", val: -(2n ** 63n) });
  });

  test("timestamps spell like jiff (no zero fraction)", () => {
    expect(timestampText(new Date(Date.UTC(2026, 11, 17, 0, 0, 0, 0)))).toBe("2026-12-17T00:00:00Z");
    expect(timestampText(new Date(Date.UTC(2026, 11, 17, 0, 0, 0, 120)))).toBe("2026-12-17T00:00:00.12Z");
  });
});

describe("decoding cells", () => {
  test("typed accessors and their mismatches", () => {
    expect(asInt({ tag: "integer", val: 42n })).toBe(42);
    expect(() => asInt({ tag: "integer", val: 2n ** 60n })).toThrow(DecodeError);
    expect(() => asInt({ tag: "text", val: "1" })).toThrow("expected integer, found text");
    expect(asFloat({ tag: "integer", val: 2n })).toBe(2);
    expect(asText({ tag: "json", val: "{}" })).toBe("{}");
    expect(asBool({ tag: "integer", val: 1n })).toBe(true);
    expect(() => asBool({ tag: "integer", val: 2n })).toThrow(DecodeError);
    expect(asJson({ tag: "text", val: '{"a":1}' })).toEqual({ a: 1 });
    expect(asJson(NULL)).toBeNull();
    expect(asTimestamp({ tag: "integer", val: 60n }).toISOString()).toBe("1970-01-01T00:01:00.000Z");
    expect(asTimestamp({ tag: "text", val: "2026-01-02T03:04:05Z" }).getTime()).toBe(
      Date.UTC(2026, 0, 2, 3, 4, 5),
    );
  });

  test("fromValue gives the natural JavaScript value", () => {
    expect(fromValue({ tag: "integer", val: 5n })).toBe(5);
    expect(fromValue({ tag: "integer", val: 2n ** 62n })).toBe(2n ** 62n);
    expect(fromValue({ tag: "json", val: "[1]" })).toEqual([1]);
    expect(fromValue(NULL)).toBeNull();
  });
});
