import fc from "fast-check";
import { assert, describe, test } from "vitest";
import { b64, fromUtf8, keysFrom, lock, lockText, newVault, openSealed, recordsKeyFromRecovery, recoverySecret, recoveryText, seal, sealJson, openSealedJson, unb64, unlock, unlockText, unwrapKey, utf8, wrapKey, type LockedRow, type VaultMeta } from "../src/private.ts";
import { openedRows } from "../src/rows.ts";
import { attempt, bytes, secret, slow, words } from "./given.ts";
import { SECTIONS, tables } from "./tables.ts";

const records = new Uint8Array(32).map((_, i) => i);
const own = new Uint8Array(32).map((_, i) => 255 - i);
const keys = keysFrom(records);
const meta: VaultMeta = { ...newVault(keys), wraps: [{ kind: "recovery", wrapped: wrapKey(own, records, "recovery"), created: "2026-12-24" }] };
const plain = new Uint8Array([1, 2, 3, 4]);

const symbol = fc.oneof(fc.constantFrom(..."ABCxyz019-_=+/. \n"), fc.string({ unit: "binary", minLength: 1, maxLength: 1 }));
const damage = fc.array(fc.record({ at: fc.nat(), drop: fc.nat(3), add: fc.array(symbol, { maxLength: 3 }).map((all) => all.join("")) }), { minLength: 1, maxLength: 4 });
const damaged = (text: string, cuts: { at: number; drop: number; add: string }[]) => cuts.reduce((out, { at, drop, add }) => {
  const i = at % (out.length + 1);
  return out.slice(0, i) + add + out.slice(i + drop);
}, text);

describe("what an operator serves", () => {
  const readers: [string, string, (text: string) => Uint8Array][] = [
    ["locked text", lockText(keys.rows, fromUtf8(plain), "place"), (text) => utf8(unlockText(keys.rows, text, "place"))],
    ["a wrapped key", wrapKey(own, plain, "device"), (text) => unwrapKey(own, text, "device")],
    ["a seal", seal(keys.exchange.publicKey, plain, "inbox"), (text) => openSealed(keys, text, "inbox")],
  ];
  for (const [name, good, read] of readers) {
    test(`${name} that was damaged opens as the original or not at all`, () => {
      fc.assert(
        fc.property(damage, (cuts) => {
          const text = damaged(good, cuts);
          const opened = attempt(() => read(text));
          if (opened.value) assert.deepEqual([[...opened.value], text.replace(/=+$/, "").replaceAll("+", "-").replaceAll("/", "_")], [[...plain], good]);
        }),
      );
    });
    test(`${name} never opens from anything else`, () => {
      const prefix = fc.constantFrom("", "v1.", "s1.", "v2.");
      fc.assert(fc.property(prefix, fc.oneof(words, bytes(0, 120).map(b64)), (start, rest) => assert.ok(attempt(() => read(start + rest)).error)));
    });
  }
  test("raw bytes never open unless they were locked", () => {
    fc.assert(fc.property(secret, bytes(0, 200), (key, noise) => assert.ok(attempt(() => unlock(key, noise, "place")).error)));
  });
  test("locked bytes cut short or grown refuse", () => {
    fc.assert(
      fc.property(secret, bytes(), fc.nat(), bytes(1, 20), (key, body, at, more) => {
        const locked = lock(key, body, "place");
        assert.throws(() => unlock(key, locked.subarray(0, at % locked.length), "place"));
        assert.throws(() => unlock(key, new Uint8Array([...locked, ...more]), "place"));
      }),
    );
  });
  test("rows of any shape open as nothing but an error", () => {
    const row = fc.record({ section: fc.constantFrom(...SECTIONS, "other"), key: fc.oneof(words, fc.constantFrom("__proto__", "constructor")), value: fc.oneof(words, bytes(0, 80).map((b) => `v1.${b64(b)}`)) });
    fc.assert(fc.property(fc.array(row, { minLength: 1, maxLength: 4 }), (rows) => assert.ok(attempt(() => openedRows(rows, keys, SECTIONS)).error)));
  });
});

describe("what a person or program types", () => {
  test("a recovery key is 32 bytes or an error, and only the right one opens", () => {
    const good = recoveryText(own);
    fc.assert(
      fc.property(fc.oneof(words, damage.map((cuts) => damaged(good, cuts)), fc.string({ unit: fc.constantFrom(..."0123456789ABCDEFGHJKMNPQRSTVWXYZ"), minLength: 54, maxLength: 54 })), (text) => {
        const read = attempt(() => recoverySecret(text));
        if (read.value) assert.strictEqual(read.value.length, 32);
        const opened = attempt(() => recordsKeyFromRecovery(meta, text));
        if (opened.value) assert.deepEqual([[...read.value!], [...opened.value]], [[...own], [...records]]);
      }),
    );
  });
  test("base64 of any text is bytes or an error", () => {
    fc.assert(
      fc.property(words, (text) => {
        const read = attempt(() => unb64(text));
        if (read.value) assert.strictEqual(b64(read.value), text.replace(/=+$/, "").replaceAll("+", "-").replaceAll("/", "_"));
      }),
    );
  });
  test("any bytes read as text without failing", () => {
    fc.assert(fc.property(bytes(), (b) => assert.isString(fromUtf8(b))));
  });
  test("any JSON value comes back from its seal", () => {
    fc.assert(
      fc.property(fc.jsonValue(), (value) => {
        assert.deepEqual(openSealedJson(keys, sealJson(keys.exchange.publicKey, value, "inbox"), "inbox"), JSON.parse(JSON.stringify(value)));
      }),
      slow,
    );
  });
});

describe("what a client sends the store", () => {
  const locked = (key: string): LockedRow => ({ section: "payments", key: key.repeat(32), value: "v1.AAAA" });
  const nearly = <T extends object>(good: T) => fc.record(Object.fromEntries(Object.entries(good).map(([name, value]) => [name, fc.oneof({ weight: 4, arbitrary: fc.constant(value) }, fc.jsonValue())])), { requiredKeys: [] });
  const wrap = nearly({ ...meta.wraps[0], credential: "AAAA", salt: "AAAA" });
  const someMeta = fc.oneof(
    fc.constant(meta),
    fc.jsonValue(),
    fc.tuple(nearly(meta), fc.array(wrap, { maxLength: 22 }), fc.boolean()).map(([m, wraps, swap]) => (swap ? { ...m, wraps } : m)),
    words.map((publicKey) => ({ ...meta, publicKey })),
    bytes(30, 34).map((b) => ({ ...meta, publicKey: b64(b) })),
    secret.map((b) => ({ ...meta, publicKey: Buffer.from(b).toString("base64").slice(0, 43) })),
  );
  const someRows = fc.oneof({ weight: 3, arbitrary: fc.subarray([locked("a"), locked("b")]) }, fc.jsonValue(), fc.array(fc.oneof(fc.constantFrom(locked("a"), locked("b")), nearly(locked("c")), fc.jsonValue()), { maxLength: 4 }));
  const someNames = fc.oneof(fc.jsonValue(), fc.array(fc.oneof(fc.string({ maxLength: 70 }), fc.jsonValue()), { maxLength: 4 }));
  const version = fc.oneof({ weight: 3, arbitrary: fc.constant(1) }, fc.constantFrom(0, 2), fc.jsonValue()) as fc.Arbitrary<number>;
  const answers = (run: () => unknown, dump: () => string) => {
    const before = dump();
    const { error } = attempt(run);
    if (!error) return true;
    assert.match(error.message, /^(Refused|Conflict): /);
    assert.strictEqual(dump(), before);
    return false;
  };

  test("a first lock is kept whole or refused in words, and what it keeps can be opened", () => {
    let locks = 0;
    fc.assert(
      fc.property(someMeta, someRows, version, (sent, rows, expected) => {
        const { vault, dump } = tables();
        if (!answers(() => vault.adopt(sent, rows as LockedRow[], expected, 1, () => undefined), dump)) return;
        locks++;
        const kept = vault.read();
        assert.strictEqual(kept.version, 2);
        assert.strictEqual(b64(unb64(kept.meta!.publicKey)), kept.meta!.publicKey);
        assert.ok(kept.meta!.wraps.length > 0);
        for (const row of kept.rows) assert.match(row.value, /^v1\.[A-Za-z0-9_-]+$/);
      }),
    );
    assert.isAbove(locks, 0);
  });
  test("a write, a new way in and an exit are kept whole or refused in words", () => {
    let changes = 0;
    fc.assert(
      fc.property(someMeta, someRows, someNames, version, fc.nat(2), (sent, rows, names, expected, call) => {
        const { vault, dump } = tables();
        vault.adopt(meta, [locked("a")], 0, 0, () => undefined);
        const calls = [() => vault.write(rows as LockedRow[], names as string[], expected), () => vault.setWraps(sent), () => vault.leave(expected, names as string[], () => undefined)];
        if (answers(calls[call], dump)) changes++;
        if (vault.meta()) assert.deepEqual([vault.meta()!.publicKey, vault.meta()!.check], [meta.publicKey, meta.check]);
      }),
    );
    assert.isAbove(changes, 0);
  });
});
