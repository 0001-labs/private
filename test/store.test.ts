import fc from "fast-check";
import { assert, test } from "vitest";
import { b64, keysFrom, newVault, wrapKey, type LockedRow, type VaultMeta } from "../src/private.ts";
import { bucketsOf, changedRows } from "../src/rows.ts";
import { INBOX_LIMIT, type VaultTables } from "../src/store.ts";
import { bytes } from "./given.ts";
import { SECTIONS, tables } from "./tables.ts";

const records = new Uint8Array(32).fill(7);
const keys = keysFrom(records);
const wrap = (created: string) => ({ kind: "recovery" as const, wrapped: wrapKey(records, records, "recovery"), created });
const meta: VaultMeta = { ...newVault(keys), wraps: [wrap("first")] };

type Model = { meta: VaultMeta | null; version: number; plain: number; rows: Map<string, LockedRow>; files: Map<string, string>; inbox: Map<string, string> };
type Command = fc.Command<Model, VaultTables>;

const row = fc.record({ key: fc.constantFrom("a", "b", "c").map((c) => c.repeat(32)), section: fc.constantFrom(...SECTIONS), value: bytes(1, 6).map((b) => `v1.${b64(b)}`) });
const rows = fc.array(row, { maxLength: 4 });
const repeats = (put: LockedRow[]) => new Set(put.map((r) => r.key)).size !== put.length;
const id = fc.constantFrom("one", "two", "three");
const stale = fc.oneof({ weight: 4, arbitrary: fc.constant(0) }, fc.constantFrom(-1, 1));

const agrees = (m: Model, vault: VaultTables) => {
  const read = vault.read();
  assert.deepEqual(read.meta, m.meta);
  assert.strictEqual(read.version, m.version);
  assert.deepEqual(read.rows, [...m.rows.values()].sort((a, b) => (a.key < b.key ? -1 : 1)));
  assert.strictEqual(vault.sealedCount(), m.inbox.size);
  assert.deepEqual(vault.sealedList().map((s) => [s.id, s.body]).sort(), [...m.inbox].sort());
  for (const name of ["one", "two", "three"]) {
    const body = vault.fileGet(name);
    assert.strictEqual(body && b64(new Uint8Array(body)), m.files.get(name) ?? null);
  }
};
const step = (name: string, run: (m: Model, vault: VaultTables) => void): Command => ({
  check: () => true,
  run(m, vault) {
    run(m, vault);
    agrees(m, vault);
  },
  toString: () => name,
});

const commands = [
  fc.tuple(rows, stale).map(([put, off]) =>
    step(`adopt ${JSON.stringify(put)} ${off}`, (m, vault) => {
      let cleared = false;
      const run = () => vault.adopt(meta, put, m.plain + off, m.plain, () => (cleared = true));
      if (repeats(put)) return void assert.throws(run, /^Refused/);
      if (m.meta || off) return void (assert.throws(run, /^Conflict/), assert.isFalse(cleared));
      assert.deepEqual(run(), { version: m.plain + 1 });
      assert.isTrue(cleared);
      m.meta = meta;
      m.version = m.plain + 1;
      m.rows = new Map(put.map((r) => [r.key, r]));
    }),
  ),
  fc.tuple(rows, fc.array(row.map((r) => r.key), { maxLength: 2 }), stale, fc.boolean()).map(([put, del, off, refuse]) =>
    step(`write ${JSON.stringify(put)} ${del} ${off} ${refuse}`, (m, vault) => {
      const run = () => vault.write(put, del, m.version + off, refuse ? ["payments"] : []);
      if (repeats(put) || (refuse && put.some((r) => r.section === "payments")) || !m.meta) return void assert.throws(run, /^Refused/);
      if (off) return void assert.throws(run, /^Conflict/);
      assert.deepEqual(run(), { version: ++m.version });
      for (const key of del) m.rows.delete(key);
      for (const r of put) m.rows.set(r.key, r);
    }),
  ),
  fc.tuple(stale, fc.boolean(), fc.boolean()).map(([off, missed, fails]) =>
    step(`leave ${off} ${missed} ${fails}`, (m, vault) => {
      const inbox = [...m.inbox.keys()].slice(missed ? 1 : 0);
      const run = () =>
        vault.leave(m.version + off, inbox, (version) => {
          if (fails) throw Error("The records did not restore");
          m.plain = version;
        });
      if (!m.meta) return void assert.throws(run, /^Refused/);
      if (off || inbox.length !== m.inbox.size) return void assert.throws(run, /^Conflict/);
      if (fails) return void assert.throws(run, /did not restore/);
      assert.deepEqual(run(), { version: m.version + 1 });
      Object.assign(m, { meta: null, version: 0, rows: new Map(), files: new Map(), inbox: new Map() });
    }),
  ),
  fc.tuple(fc.constantFrom("second", "third"), fc.boolean()).map(([created, other]) =>
    step(`setWraps ${created} ${other}`, (m, vault) => {
      const sent = { ...meta, wraps: [wrap(created)], ...(other ? { check: "v1.AAAA" } : {}) };
      if (!m.meta || other) return void assert.throws(() => vault.setWraps(sent), /^Refused/);
      vault.setWraps(sent);
      m.meta = { ...m.meta, wraps: sent.wraps };
    }),
  ),
  fc.tuple(id, bytes(0, 8)).map(([name, body]) =>
    step(`filePut ${name}`, (m, vault) => {
      vault.filePut(name, body);
      m.files.set(name, b64(body));
    }),
  ),
  id.map((name) =>
    step(`fileDelete ${name}`, (m, vault) => {
      vault.fileDelete(name);
      m.files.delete(name);
    }),
  ),
  fc.tuple(id, fc.constantFrom("s1.a", "s1.b")).map(([name, body]) =>
    step(`sealedPut ${name} ${body}`, (m, vault) => {
      vault.sealedPut({ id: name, kind: "add", body, meta: { from: name } });
      if (!m.inbox.has(name)) m.inbox.set(name, body);
    }),
  ),
  fc.array(id, { maxLength: 3 }).map((names) =>
    step(`sealedDone ${names}`, (m, vault) => {
      vault.sealedDone(names);
      for (const name of names) m.inbox.delete(name);
    }),
  ),
];

test("any sequence of saves, stale saves, exits and deliveries leaves the store as a plain model says", () => {
  fc.assert(
    fc.property(fc.commands(commands, { maxCommands: 40 }), (sequence) => {
      fc.modelRun(() => ({ model: { meta: null, version: 0, plain: 0, rows: new Map(), files: new Map(), inbox: new Map() }, real: tables().vault }), sequence);
    }),
  );
});

test("records in any script fit the store's rows at the default bucket size", () => {
  for (const letter of ["a", "ø", "円", "💴"]) {
    const payments = Array.from({ length: 60 }, (_, i) => ({ id: `p${i}`, words: letter.repeat(50_000 / letter.length) }));
    const { put } = changedRows(bucketsOf("payments", payments, () => "all", (r) => r.id), keys, {});
    const { vault } = tables();
    vault.adopt(meta, put, 0, 0, () => undefined);
    assert.strictEqual(vault.read().rows.length, put.length);
  }
});

test("a full inbox refuses new deliveries but accepts one it already holds", () => {
  const { vault } = tables();
  const sent = (name: string) => ({ id: name, kind: "add", body: "s1.a", meta: {} });
  for (let i = 0; i < INBOX_LIMIT; i++) vault.sealedPut(sent(`m${i}`));
  assert.throws(() => vault.sealedPut(sent("new")), /^Refused/);
  vault.sealedPut(sent("m0"));
  assert.strictEqual(vault.sealedCount(), INBOX_LIMIT);
  vault.sealedDone(["m0"]);
  vault.sealedPut(sent("new"));
});
