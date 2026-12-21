// One credential-header rule for both SDKs (parity with the Rust SDK's `redact::sensitive`; the
// shared vectors are test/fixtures/sensitive-headers.json).

/** Whether a header named `name` carries a credential (never logged; never re-sent across a followed redirect). */
export function isSensitiveHeader(name: string): boolean {
  const n = name.toLowerCase();
  return (
    n === "authorization" ||
    n === "proxy-authorization" ||
    n === "cookie" ||
    n === "set-cookie" ||
    n.includes("token") ||
    n.includes("secret") ||
    n.includes("password") ||
    n.includes("api-key") ||
    n.includes("apikey") ||
    n.endsWith("-key") ||
    n.includes("signature")
  );
}
