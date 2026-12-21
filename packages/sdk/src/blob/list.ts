// `blob.listPage` — the bounded, resumable prefix listing (`boatramp:handlers/blob-list`, its own
// `requires` token), in its own module so a component that never pages does not import it.

import { listPage as hostListPage } from "boatramp:handlers/blob-list";
import { fail, type Page } from "./common.js";

/**
 * One bounded page of up to `limit` (default 1000) object names in `container` under `prefix`
 * (container-relative, nested keys included — unlike `Container.list`), resuming strictly after the
 * opaque cursor `after` of a previous page.
 */
export function listPage(container: string, opts: { prefix?: string; after?: string; limit?: number } = {}): Page {
  try {
    const p = hostListPage(container, opts.prefix, opts.after, opts.limit ?? 1000);
    return { names: p.names, cursor: p.cursor };
  } catch (e) {
    fail(e, "list-page");
  }
}
