// `@boatramp/sdk/blob` — object storage (`wasi:blobstore`, plus the bounded prefix listing of
// `boatramp:handlers/blob-list`).
//
// The host confines every container to the calling site (and tenant): a container name is a
// single segment inside the component's own space, an object name any string inside it.
//
//   import * as blob from "@boatramp/sdk/blob";
//   const photos = blob.container("photos");
//   photos.put("cat.jpg", bytes);
//   const page = blob.listPage("photos", { prefix: "der/", limit: 100 });
//
// `listPage` is a standalone function in its own module, not a `Container` method: it is the
// separate `boatramp:handlers/blob-list` capability (its own `requires` token), and only an unused
// MODULE is dropped — with its import — from the bundle (ratified D3).

//
// This entry module only RE-EXPORTS: esbuild keeps every external import of a module it keeps, so
// the `wasi:blobstore` code (`container.ts`) and the `blob-list` code (`list.ts`) live in modules
// of their own that a bundle drops — with their imports — when it uses none of them.

export { BlobError, type BlobErrorKind, type Page } from "./common.js";
export {
  Container,
  type ContainerInfo,
  container,
  containerExists,
  containerOrCreate,
  copy,
  createContainer,
  DEFAULT_READ_LIMIT,
  deleteContainer,
  type ObjectId,
  type ObjectInfo,
  rename,
} from "./container.js";
export { listPage } from "./list.js";
