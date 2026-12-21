import { host } from "./host.js";
export const exec = (script: string): void => host.call("migrate-ddl", "exec", [script]);
export const execBatch = (scripts: string[]): void => host.call("migrate-ddl", "exec-batch", [scripts]);
export const query = (sql: string): string => host.call("migrate-ddl", "query", [sql], '{"columns":[],"rows":[]}');
