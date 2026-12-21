import { eventStream, handler, HttpError, json, text, type RoutedRequest } from "@boatramp/sdk";
import { col, insert, relatedCount, select } from "@boatramp/sdk/orm";
import { db, Order } from "./schema.js";

function idParam(req: RoutedRequest): number {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id)) throw HttpError.notFound();
  return id;
}

/** GET /orders[?status=…] — every order with its line count, newest first. */
export const list = handler({ route: "GET /orders", authorize: "public" }, (_ctx, req) => {
  let q = Order.select()
    .columnAs(relatedCount("order_lines", col("order_lines.order_id").eq(col("orders.id"))), "lines")
    .orderByDesc(Order.id);
  const status = new URL(req.url).searchParams.get("status");
  if (status !== null) q = q.filter(Order.status.eq(status));
  const rows = q
    .as((r) => ({ ...Order.decode(r), lines: r.int("lines") }))
    .fetch(db());
  return json(rows);
});

/** POST /orders {"total": 12.5} — a new open order owned by the verified caller. */
export const create = handler({ route: "POST /orders", authorize: "public", caller: "required" }, async (ctx, req) => {
  const caller = ctx.requireCaller();
  const body = (await req.json()) as { total?: unknown };
  if (typeof body.total !== "number") throw HttpError.badRequest("total must be a number");
  const d = db();
  Order.insert({ customer: caller.sub ?? "unknown", total: body.total, status: "open" }).execute(d);
  const order = Order.select().orderByDesc(Order.id).limit(1).fetchOne(d);
  return json(order, 201);
});

/** GET /orders/:id. */
export const get = handler({ route: "GET /orders/:id", authorize: "public" }, (_ctx, req) =>
  json(Order.select().filter(Order.id.eq(idParam(req))).fetchOne(db())),
);

/** POST /orders/:id/lines {"sku": "…"}. */
export const addLine = handler({ route: "POST /orders/:id/lines", authorize: "public" }, async (_ctx, req) => {
  const id = idParam(req);
  const line = (await req.json()) as { sku?: unknown };
  if (typeof line.sku !== "string") throw HttpError.badRequest("sku must be a string");
  const d = db();
  Order.select().filter(Order.id.eq(id)).fetchOne(d);
  insert("order_lines").value("order_id", id).value("sku", line.sku).execute(d);
  return new Response(null, { status: 204 });
});

/** POST /orders/:id/pay — staff only (checked before this body runs). */
export const pay = handler(
  { route: "POST /orders/:id/pay", caller: "required", authorize: "role(staff)" },
  (_ctx, req) => {
    const id = idParam(req);
    const updated = Order.update().set(Order.status, "paid").filter(Order.id.eq(id)).execute(db());
    if (updated === 0) throw HttpError.notFound();
    return text(`order ${id} paid\n`);
  },
);

/** GET /orders/:id/events — the order's state as server-sent events. */
export const events = handler({ route: "GET /orders/:id/events", authorize: "public", stream: true }, (_ctx, req) => {
  const id = idParam(req);
  const d = db();
  const order = Order.select().filter(Order.id.eq(id)).fetchOne(d);
  const skus = select("order_lines")
    .columns([col("sku")])
    .filter(col("order_id").eq(id))
    .orderBy(col("id"))
    .rows(d)
    .map((r) => r.text("sku"));
  return eventStream((out) => {
    out.send("status", order.status);
    for (const sku of skus) out.send("line", sku);
    out.send("end", "");
  });
});
