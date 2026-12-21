// A single-function handler on the boatramp SDK that uses the `sql` capability: each request
// inserts a row into a per-site table and returns the running row count. The host scopes the
// database to the calling site and commits the invocation's transaction on a successful response.
// (The TypeScript twin of examples/handlers/sql-counter — same behaviour, same responses.)

import { http, text } from "@boatramp/sdk";
import * as sql from "@boatramp/sdk/sql";

function countRows(): number {
  const db = sql.open("");
  db.execute("CREATE TABLE IF NOT EXISTS hits (id INTEGER)");
  db.execute("INSERT INTO hits (id) VALUES (?1)", [1]);
  return db.queryOne("SELECT count(*) AS n FROM hits").int("n");
}

http(() => {
  try {
    return text(`rows=${countRows()}\n`);
  } catch (e) {
    // Surface a binding failure (e.g. capability not granted) as a 500 carrying the cause.
    return text(String((e as Error).message), 500);
  }
}, { authorize: "public" });
