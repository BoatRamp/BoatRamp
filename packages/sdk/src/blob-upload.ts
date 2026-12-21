// `@boatramp/sdk/blob-upload` — mint a short-lived, scoped S3 upload credential
// (`boatramp:handlers/blob-upload`) an external client uses to upload DIRECTLY into one of this
// site's containers. Project and site are host-forced; TTL and size are clamped; the container must
// be allowlisted. Secrets in the result (the presigned URL, the secret key, the session token) are
// `Secret`s.

import { mint as hostMint } from "boatramp:handlers/blob-upload";
import { CapabilityError, rethrowHost } from "./error.js";
import { Secret } from "./secret.js";

/** Why a mint failed — the host's `mint-error`, every case kept. */
export type UploadErrorKind = "access-denied" | "no-resolved-site" | "invalid-request" | "failed";

/** A refused mint. */
export class UploadError extends CapabilityError<UploadErrorKind> {
  constructor(kind: UploadErrorKind, detail = "", context?: string) {
    super("blob-upload", kind, detail, context);
    this.name = "UploadError";
  }
}

/** What to mint a credential for (exactly one of `key` / `prefix`). */
export interface Upload {
  container: string;
  key?: string;
  prefix?: string;
  /** `put` (single-shot) and/or `multipart` (default: `put`). */
  perms?: ("put" | "multipart")[];
  maxBytes?: number | bigint;
  contentType?: string;
  requireSha256?: boolean;
  createOnly?: boolean;
  /** Requested lifetime in seconds (default 300; clamped). */
  ttlSeconds?: number;
}

/** A minted credential. */
export type Credentials =
  | {
      kind: "presigned-put";
      url: Secret;
      method: string;
      requiredHeaders: [string, string][];
      expiresAt: bigint;
      expiresInSecs: bigint;
    }
  | {
      kind: "temporary";
      accessKeyId: string;
      secret: Secret;
      sessionToken: Secret;
      endpoint: string;
      region: string;
      bucket: string;
      forcePathStyle: boolean;
      expiresAt: bigint;
      expiresInSecs: bigint;
      enforced: string[];
      advisory: string[];
    };

/** Mint an upload credential. */
export function mint(u: Upload): Credentials {
  let r: { tag: string; val: Record<string, unknown> };
  try {
    r = hostMint({
      container: u.container,
      target: { key: u.key, prefix: u.prefix },
      perms: u.perms ?? [],
      constraints: {
        maxBytes: u.maxBytes === undefined ? undefined : BigInt(u.maxBytes),
        contentType: u.contentType,
        requireSha256: u.requireSha256 ?? false,
        createOnly: u.createOnly ?? false,
      },
      ttlSeconds: BigInt(u.ttlSeconds ?? 300),
    }) as unknown as { tag: string; val: Record<string, unknown> };
  } catch (e) {
    rethrowHost(e, (kind, detail) => new UploadError(kind as UploadErrorKind, detail, "mint"), "failed");
  }
  const v = r.val as Record<string, never>;
  if (r.tag === "presigned-put") {
    return {
      kind: "presigned-put",
      url: new Secret(v.url),
      method: v.method,
      requiredHeaders: v.requiredHeaders,
      expiresAt: v.expiresAt,
      expiresInSecs: v.expiresInSecs,
    };
  }
  return {
    kind: "temporary",
    accessKeyId: v.accessKeyId,
    secret: new Secret(v.secret),
    sessionToken: new Secret(v.sessionToken),
    endpoint: v.endpoint,
    region: v.region,
    bucket: v.bucket,
    forcePathStyle: v.forcePathStyle,
    expiresAt: v.expiresAt,
    expiresInSecs: v.expiresInSecs,
    enforced: v.enforced,
    advisory: v.advisory,
  };
}
