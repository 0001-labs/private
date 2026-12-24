import fc from "fast-check";
import { afterEach, assert, describe, test } from "vitest";
import { b64, fromUtf8, keysFrom, lock, lockText, newRecoverySecret, newVault, openSealed, recordsKeyFromRecovery, recoverySecret, recoveryText, rowKey, seal, unb64, unlock, unlockText, unwrapKey, useTextCipher, utf8, wrapKey } from "../src/private.ts";
import { bucketsOf, changedRows, openedRows } from "../src/rows.ts";
import { attempt, bytes, flip, place, purpose, secret, slow, words } from "./given.ts";

const same = (a: Uint8Array, b: Uint8Array) => assert.deepEqual([...a], [...b]);

afterEach(() => useTextCipher(null));

describe("text and bytes", () => {
  test("bytes read back from base64, with or without padding and in either alphabet", () => {
    fc.assert(
      fc.property(bytes(), (b) => {
        same(unb64(b64(b)), b);
        same(unb64(Buffer.from(b).toString("base64")), b);
        assert.strictEqual(b64(b), Buffer.from(b).toString("base64url"));
      }),
    );
  });
  test("base64 has one spelling: whatever reads is what those bytes write", () => {
    fc.assert(
      fc.property(fc.string({ unit: fc.constantFrom(..."ABCDwxyz0189-_"), maxLength: 12 }), (text) => {
        const read = attempt(() => unb64(text));
        if (read.value) assert.strictEqual(b64(read.value), text);
      }),
    );
  });
  test("any text reads back from UTF-8", () => {
    fc.assert(fc.property(words, (text) => assert.strictEqual(fromUtf8(utf8(text)), text)));
  });
});

describe("locks", () => {
  test("bytes open with their key and place, and never lock the same way twice", () => {
    fc.assert(
      fc.property(secret, bytes(), place, (key, plain, aad) => {
        const locked = lock(key, plain, aad);
        same(unlock(key, locked, aad), plain);
        assert.strictEqual(locked.length, plain.length + 28);
        assert.notStrictEqual(b64(locked), b64(lock(key, plain, aad)));
      }),
    );
  });
  test("one changed bit in the lock, the key or the place refuses", () => {
    fc.assert(
      fc.property(secret, bytes(), place, place, fc.nat(), (key, plain, aad, elsewhere, at) => {
        const locked = lock(key, plain, aad);
        assert.throws(() => unlock(key, flip(locked, at), aad));
        assert.throws(() => unlock(flip(key, at), locked, aad));
        if (elsewhere !== aad) assert.throws(() => unlock(key, locked, elsewhere));
      }),
    );
  });
  test("only a 32-byte key locks or opens", () => {
    fc.assert(
      fc.property(bytes(0, 64).filter((key) => key.length !== 32), bytes(), (key, plain) => {
        assert.throws(() => lock(key, plain, ""), /32 bytes/);
        assert.throws(() => unlock(key, new Uint8Array(28), ""), /32 bytes/);
      }),
    );
  });
  test("any text reads back from its lock", () => {
    fc.assert(fc.property(secret, words, place, (key, text, aad) => assert.strictEqual(unlockText(key, lockText(key, text, aad), aad), text)));
  });
});

describe("keys", () => {
  test("a records key gives the same four keys each time, all different", () => {
    fc.assert(
      fc.property(secret, (records) => {
        const keys = keysFrom(records);
        const all = [keys.records, keys.rows, keys.index, keys.exchange.privateKey, keys.exchange.publicKey].map(b64);
        assert.strictEqual(new Set(all).size, 5);
        const again = keysFrom(records, newVault(keys));
        assert.deepEqual([again.records, again.rows, again.index, again.exchange.privateKey, again.exchange.publicKey].map(b64), all);
      }),
      slow,
    );
  });
  test("a vault refuses every other records key", () => {
    fc.assert(
      fc.property(secret, fc.nat(), (records, at) => {
        const meta = newVault(keysFrom(records));
        assert.throws(() => keysFrom(flip(records, at), meta));
        assert.throws(() => keysFrom(records, { ...meta, check: newVault(keysFrom(flip(records, at))).check }), /does not open/);
        assert.throws(() => keysFrom(records, { ...meta, publicKey: b64(flip(unb64(meta.publicKey), at)) }));
      }),
      slow,
    );
  });
  test("a wrapped key opens only with its secret and purpose", () => {
    fc.assert(
      fc.property(secret, secret, purpose, purpose, fc.nat(), (own, records, made, asked, at) => {
        const wrapped = wrapKey(own, records, made);
        if (asked === made) same(unwrapKey(own, wrapped, asked), records);
        else assert.throws(() => unwrapKey(own, wrapped, asked));
        assert.throws(() => unwrapKey(flip(own, at), wrapped, made));
      }),
    );
  });
  test("a seal opens only for its person and purpose, and refuses one changed bit", () => {
    fc.assert(
      fc.property(secret, secret, bytes(), place, place, fc.nat(), (records, other, plain, made, asked, at) => {
        const keys = keysFrom(records);
        const sealed = seal(keys.exchange.publicKey, plain, made);
        same(openSealed(keys, sealed, made), plain);
        assert.throws(() => openSealed(keys, `s1.${b64(flip(unb64(sealed.slice(3)), at))}`, made));
        if (b64(other) !== b64(records)) assert.throws(() => openSealed(keysFrom(other), sealed, made));
        if (asked !== made) assert.throws(() => openSealed(keys, sealed, asked));
      }),
      slow,
    );
  });
  test("public keys that give everyone the same secret are refused", () => {
    const top = (first: string, last: string) => first + "ff".repeat(30) + last;
    const weak = [
      "00".repeat(32),
      "01" + "00".repeat(31),
      "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
      "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
      top("ec", "7f"),
      top("ed", "7f"),
      top("ee", "7f"),
    ];
    const keys = keysFrom(newRecoverySecret());
    for (const hex of weak) {
      const point = new Uint8Array(Buffer.from(hex, "hex"));
      assert.throws(() => seal(point, new Uint8Array(1), "inbox"));
      assert.throws(() => openSealed(keys, `s1.${b64(new Uint8Array([...point, ...new Uint8Array(40)]))}`, "inbox"));
    }
  });
});

describe("the recovery key", () => {
  test("reads back however a person types it", () => {
    const typed = (text: string, styles: number[]) =>
      [...text]
        .map((c, i) => {
          const style = styles[i % styles.length];
          if (c === "-") return ["-", " ", "", "\n"][style];
          if (c === "0") return ["0", "O", "o", "0"][style];
          if (c === "1") return ["1", "I", "l", "i"][style];
          return style % 2 ? c.toLowerCase() : c;
        })
        .join("");
    fc.assert(fc.property(secret, fc.array(fc.nat(3), { minLength: 1, maxLength: 54 }), (own, styles) => same(recoverySecret(typed(recoveryText(own), styles)), own)));
  });
  test("a typo is caught nearly always and never opens the records as another key", () => {
    const symbols = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    const own = new Uint8Array(32).map((_, i) => i * 7 + 3);
    const records = new Uint8Array(32).fill(9);
    const meta = { ...newVault(keysFrom(records)), wraps: [{ kind: "recovery" as const, wrapped: wrapKey(own, records, "recovery"), created: "2026-12-24" }] };
    const text = recoveryText(own).replaceAll("-", "");
    let tried = 0;
    let missed = 0;
    for (let i = 0; i < text.length; i++)
      for (const c of symbols)
        if (c !== text[i]) {
          tried++;
          const wrong = text.slice(0, i) + c + text.slice(i + 1);
          if (attempt(() => recoverySecret(wrong)).error) continue;
          missed++;
          assert.throws(() => recordsKeyFromRecovery(meta, wrong), /does not open/);
        }
    assert.strictEqual(tried, 54 * 31);
    assert.isAtMost(missed, 8);
  });
});

describe("rows", () => {
  type Item = { id: string; at: string; text: string };
  const item = fc.record({ at: fc.constantFrom("a", "b", "a#1", "a#2", "__proto__", ""), text: fc.string({ unit: "grapheme", maxLength: 20 }) });
  const items = fc.uniqueArray(fc.tuple(fc.string({ maxLength: 6 }), item), { selector: ([id]) => id, maxLength: 24 }).map((all) => all.map(([id, rest]): Item => ({ id, ...rest })));
  const max = fc.integer({ min: 40, max: 400 });
  const split = (records: Item[], limit: number) => bucketsOf("payments", records, (r) => r.at, (r) => r.id, limit);
  const sorted = (records: Item[]) => [...records].sort((a, b) => (a.id < b.id ? -1 : 1));

  test("buckets keep every record once, under names of their own, in any order given", () => {
    fc.assert(
      fc.property(items, max, (records, limit) => {
        const buckets = split(records, limit);
        const kept = buckets.map((b) => JSON.parse(b.plain) as Item[]);
        assert.deepEqual(sorted(kept.flat()), sorted(records));
        assert.strictEqual(new Set(buckets.map((b) => b.bucket)).size, buckets.length);
        for (const part of kept) assert.strictEqual(new Set(part.map((r) => r.at)).size, 1);
        assert.deepEqual(split([...records].reverse(), limit), buckets);
      }),
    );
  });
  test("a bucket stays within its size in bytes unless it holds one record", () => {
    fc.assert(
      fc.property(items, max, (records, limit) => {
        for (const b of split(records, limit)) if ((JSON.parse(b.plain) as Item[]).length > 1) assert.isAtMost(utf8(b.plain).length, limit);
      }),
    );
  });
  test("saving the changes to a store and opening it gives the new records", () => {
    fc.assert(
      fc.property(secret, items, items, max, (records, before, after, limit) => {
        const keys = keysFrom(records);
        const first = changedRows(split(before, limit), keys, {});
        const second = changedRows(split(after, limit), keys, first.cache);
        const store = new Map(first.put.map((r) => [r.key, r]));
        for (const key of second.del) store.delete(key);
        for (const row of second.put) store.set(row.key, row);
        const opened = openedRows([...store.values()], keys, ["payments"]);
        assert.deepEqual(sorted(opened.plain.flatMap((p) => JSON.parse(p.plain) as Item[])), sorted(after));
        assert.deepEqual(opened.cache, second.cache);
        const third = changedRows(split(after, limit), keys, opened.cache);
        assert.deepEqual([third.put, third.del], [[], []]);
      }),
      slow,
    );
  });
  test("a row that is moved, renamed, relabelled or repeated is refused", () => {
    fc.assert(
      fc.property(secret, fc.nat(3), (records, change) => {
        const keys = keysFrom(records);
        const [a, b] = changedRows([{ section: "payments", bucket: "a", plain: "[1]" }, { section: "payments", bucket: "b", plain: "[2]" }], keys, {}).put;
        const served = [[{ ...a, value: b.value }, b], [{ ...a, key: b.key }], [{ ...a, section: "accounts" }, b], [a, b, a]][change];
        assert.throws(() => openedRows(served, keys, ["payments", "accounts"]));
      }),
      slow,
    );
  });
  test("two buckets with one name are refused rather than one lost", () => {
    const bucket = { section: "payments", bucket: "a", plain: "[]" };
    assert.throws(() => changedRows([bucket, { ...bucket, plain: "[1]" }], keysFrom(newRecoverySecret()), {}));
  });
  test("a row key tells sections and ids apart", () => {
    const name = fc.string({ unit: "binary", maxLength: 12 });
    const section = name.filter((s) => !s.includes("\x00"));
    fc.assert(
      fc.property(secret, section, name, section, name, (records, s1, id1, s2, id2) => {
        const keys = keysFrom(records);
        assert.strictEqual(rowKey(keys, s1, id1) === rowKey(keys, s2, id2), s1 === s2 && id1 === id2);
        assert.match(rowKey(keys, s1, id1), /^[A-Za-z0-9_-]{32}$/);
      }),
    );
  });
});
