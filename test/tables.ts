import { VaultTables } from "../src/store.ts";

const { DatabaseSync } = process.getBuiltinModule("node:sqlite");
type Value = string | number | null | Uint8Array;

export const SECTIONS = ["accounts", "payments"] as const;

export function tables() {
  const db = new DatabaseSync(":memory:");
  const sql = {
    exec(query: string, ...values: Value[]) {
      const rows = db.prepare(query).all(...values) as Record<string, Value>[];
      return { toArray: () => rows.map((row) => Object.fromEntries(Object.entries(row).map(([name, value]) => [name, value instanceof Uint8Array ? new Uint8Array(value).buffer : value]))) };
    },
  };
  const transaction = <T>(run: () => T) => {
    db.exec("BEGIN");
    try {
      const value = run();
      db.exec("COMMIT");
      return value;
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  };
  const vault = new VaultTables(sql as unknown as DurableObjectStorage["sql"], transaction, SECTIONS);
  const dump = () => JSON.stringify(["vault", "vault_rows", "vault_files", "sealed"].map((name) => db.prepare(`SELECT * FROM ${name} ORDER BY 1`).all()));
  return { vault, dump };
}
