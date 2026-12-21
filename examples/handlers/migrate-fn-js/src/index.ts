// A boatramp MIGRATION-FUNCTION guest on the SDK (the TypeScript twin of examples/handlers/migrate-fn).
// The orchestrator invokes it as a migration step with the step's `args` as the request body; a
// live gate also invokes it as a NORMAL request to prove the context-gate. On the first body token:
//
//   exec <sql>        owner-role DDL/DML via migrate; 200 "exec-ok" / 500 "exec-err:<reason>"
//   query <sql>       an owner-role verification query; 200 "<json>" / 500 "query-err:<reason>"
//   fail-after <sql>  run <sql>, then 500 (a partial step that is NOT recorded)
//   sql-open          sql.open(""); 200 "sql:absent" / 500 "sql:present-LEAK" (binding-split)
//   (other)           200 "noop"
//
// `<reason>` is the migrate error kind (`not-a-migration` / `ledger-protected` / `txn-control` /
// `sql:<msg>`), so a gate can assert the exact refusal.

import { http, text } from "@boatramp/sdk";
import * as migrate from "@boatramp/sdk/migrate";
import * as sql from "@boatramp/sdk/sql";

function reason(e: unknown): string {
  if (e instanceof migrate.MigrateError) return e.kind === "sql" ? `sql:${e.detail}` : e.kind;
  return String(e);
}

http(async (_ctx, req) => {
  const cmd = (await req.text()).trim();
  const sp = cmd.indexOf(" ");
  const verb = sp < 0 ? cmd : cmd.slice(0, sp);
  const rest = sp < 0 ? "" : cmd.slice(sp + 1);
  switch (verb) {
    case "exec":
      try {
        migrate.exec(rest);
        return text("exec-ok");
      } catch (e) {
        return text(`exec-err:${reason(e)}`, 500);
      }
    case "query":
      try {
        return text(migrate.queryJson(rest));
      } catch (e) {
        return text(`query-err:${reason(e)}`, 500);
      }
    case "fail-after":
      // Run the DDL, then FAIL: a partial step that must NOT be recorded (idempotent re-run).
      try {
        migrate.exec(rest);
        return text("failed-after-partial-work", 500);
      } catch (e) {
        return text(`exec-err:${reason(e)}`, 500);
      }
    case "sql-open":
      // Binding-split probe: a migration invocation must have NO tenant sql binding.
      try {
        sql.open("");
        return text("sql:present-LEAK", 500);
      } catch {
        return text("sql:absent");
      }
    default:
      return text("noop");
  }
}, { authorize: "public" });
