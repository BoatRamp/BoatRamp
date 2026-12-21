// `@boatramp/sdk/kv` — the key/value store (`wasi:keyvalue`: store, atomics, batch).
//
// The host scopes every bucket to the calling site (and, under tenancy, the tenant): a guest only
// ever names keys inside its own space. Values are bytes; `getJson`/`setJson` carry JSON, and
// `increment` is an atomic counter.
//
// The atomic counter and the batch operations are standalone functions taking the bucket (as the
// WIT has them), each in its own module: esbuild drops an unused module — and with it its
// `wasi:keyvalue/atomics` / `batch` import — but never an unused method (and it keeps every external
// import of a module it keeps), and the component's imports are derived from what survives
// (ratified D3).
//
//   import * as kv from "@boatramp/sdk/kv";
//   const hits = kv.increment(kv.open(), "hits");


export { increment } from "./atomics.js";
export { deleteMany, getMany, setMany } from "./batch.js";
export { Bucket, type KeyPage, KvError, type KvErrorKind, open } from "./store.js";
