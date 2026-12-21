// The fetch listener marks only what the host delivered — and refuses to serve once the off-host
// test harness (the one way to mark an arbitrary request) is loaded.
import { expect, test } from "vitest";
import { enableTestDelivery, httpCaller, serveHostRequests, VERIFIED_CLAIMS_HEADER } from "../src/caller.js";

test("serving marks host requests, and stops for good once the test harness is enabled", async () => {
  type Ev = { request: Request; respondWith(r: Response | Promise<Response>): void };
  let listener: ((e: Ev) => void) | undefined;
  const g = globalThis as unknown as { addEventListener?: unknown };
  const saved = g.addEventListener;
  g.addEventListener = (_t: string, f: (e: Ev) => void) => {
    listener = f;
  };
  try {
    serveHostRequests(async (req) => new Response(httpCaller(req)?.sub ?? "nobody"));
    const fire = async () => {
      let out: Response | Promise<Response> | undefined;
      listener?.({
        request: new Request("http://x/", { headers: { [VERIFIED_CLAIMS_HEADER]: '{"sub":"u1"}' } }),
        respondWith: (r) => {
          out = r;
        },
      });
      return out as Response | Promise<Response>;
    };
    expect(await (await fire()).text()).toBe("u1");
    enableTestDelivery();
    const refused = await fire();
    expect(refused.status).toBe(500);
  } finally {
    g.addEventListener = saved;
  }
});
