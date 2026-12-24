import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import fc from "fast-check";
import { afterEach, assert, describe, test, vi } from "vitest";
import * as library from "../src/private.ts";
import { bytes, place, purpose, secret, slow, words } from "./given.ts";
import * as reference from "./reference.ts";
import vectors from "./vectors.json" with { type: "json" };

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const raw = (text: string) => new Uint8Array(Buffer.from(text, "hex"));
const nonce = bytes(12, 12);

afterEach(() => {
  library.useTextCipher(null);
  vi.unstubAllGlobals();
  vi.resetModules();
});

describe("OpenSSL, given only the written format", () => {
  test("derives the same keys, row keys, fingerprints and recovery text", () => {
    fc.assert(
      fc.property(secret, place, place, (records, section, id) => {
        const ours = library.keysFrom(records);
        const theirs = reference.keys(records);
        assert.deepEqual([ours.rows, ours.index, ours.exchange.privateKey, ours.exchange.publicKey].map(hex), [theirs.rows, theirs.index, theirs.exchange, theirs.publicKey].map(hex));
        assert.strictEqual(library.rowKey(ours, section, id), reference.rowKey(theirs.index, section, id));
        const publicKey = library.b64(ours.exchange.publicKey);
        assert.strictEqual(library.fingerprint(publicKey), reference.fingerprint(publicKey));
        assert.strictEqual(library.recoveryText(records), reference.recoveryText(records));
      }),
      slow,
    );
  });
  test("opens what Private locks, and Private opens what it locks", () => {
    fc.assert(
      fc.property(secret, nonce, bytes(), words, place, (key, once, body, text, aad) => {
        assert.strictEqual(hex(reference.unlock(key, library.lock(key, body, aad), aad)), hex(body));
        assert.strictEqual(hex(library.unlock(key, reference.lock(key, once, body, aad), aad)), hex(body));
        assert.strictEqual(reference.unlockText(key, library.lockText(key, text, aad), aad), text);
        assert.strictEqual(library.unlockText(key, reference.lockText(key, once, text, aad), aad), text);
      }),
    );
  });
  test("unwraps and unseals in both directions", () => {
    fc.assert(
      fc.property(secret, secret, secret, nonce, purpose, bytes(), place, (records, own, ephemeral, once, why, body, about) => {
        assert.strictEqual(hex(reference.unwrap(own, library.wrapKey(own, records, why), why)), hex(records));
        assert.strictEqual(hex(library.unwrapKey(own, reference.wrap(own, once, records, why), why)), hex(records));
        const keys = library.keysFrom(records);
        assert.strictEqual(hex(reference.openSealed(keys.exchange.privateKey, library.seal(keys.exchange.publicKey, body, about), about)), hex(body));
        assert.strictEqual(hex(library.openSealed(keys, reference.seal(keys.exchange.publicKey, ephemeral, once, body, about), about)), hex(body));
      }),
      slow,
    );
  });
});

describe("the first version of the format", () => {
  for (const v of vectors)
    test(`${v.name} still opens`, () => {
      const records = raw(v.records);
      const own = raw(v.secret);
      const keys = library.keysFrom(records, v.meta as library.VaultMeta);
      assert.strictEqual(library.recoveryText(own), v.recovery);
      assert.strictEqual(hex(library.recordsKeyFromRecovery(v.meta as library.VaultMeta, v.recovery)), v.records);
      assert.strictEqual(hex(library.unwrapKey(own, v.passkey, "passkey")), v.records);
      assert.strictEqual(hex(library.unwrapKey(own, v.device, "device")), v.records);
      assert.strictEqual(library.rowKey(keys, v.row.section, v.bucket), v.row.key);
      assert.strictEqual(library.unlockRow(keys, v.row.section, v.row.key, v.row.value), v.text);
      assert.strictEqual(library.fromUtf8(library.openSealed(keys, v.sealed, "inbox")), v.text);
      assert.strictEqual(library.fingerprint(v.meta.publicKey), v.fingerprint);
    });
});

test("the portable UTF-8 path agrees with the platform's, broken text included", async () => {
  vi.stubGlobal("TextEncoder", undefined);
  vi.stubGlobal("TextDecoder", undefined);
  vi.resetModules();
  const portable = await import("../src/private.ts");
  vi.unstubAllGlobals();
  assert.notStrictEqual(portable.utf8, library.utf8);
  fc.assert(
    fc.property(fc.oneof(words, fc.string({ unit: fc.nat(0xffff).map((c) => String.fromCharCode(c)) })), bytes(), (text, noise) => {
      const written = new TextEncoder().encode(text);
      assert.strictEqual(hex(portable.utf8(text)), hex(written));
      assert.strictEqual(hex(library.utf8(text)), hex(written));
      assert.strictEqual(portable.fromUtf8(written), new TextDecoder("utf-8", { ignoreBOM: true }).decode(written));
      assert.isString(portable.fromUtf8(noise));
    }),
  );
});

const swift = spawnSync("swiftc", ["--version"]).status === 0;

test.skipIf(!swift)("the iPhone example's CryptoKit cipher reads and writes the same locked text", () => {
  const folder = mkdtempSync(join(tmpdir(), "private-swift-"));
  try {
    const example = readFileSync(new URL("../examples/money/ios/VaultCipher.swift", import.meta.url), "utf8");
    const main = `
struct Case: Codable { var key: String; var text: String; var aad: String; var locked: String }
let cases = try JSONDecoder().decode([Case].self, from: FileHandle.standardInput.readDataToEndOfFile())
let answers = try cases.map { c in
    Case(key: c.key, text: try VaultCipher.unlock(key: c.key, locked: c.locked, aad: c.aad), aad: c.aad, locked: try VaultCipher.lock(key: c.key, text: c.text, aad: c.aad))
}
FileHandle.standardOutput.write(try JSONEncoder().encode(answers))
`;
    writeFileSync(join(folder, "main.swift"), `import CryptoKit\nimport Foundation\n${example}${main}`);
    const built = spawnSync("swiftc", ["main.swift", "-o", "cipher"], { cwd: folder, encoding: "utf8" });
    assert.strictEqual(built.status, 0, built.stderr);
    const cases = fc.sample(fc.tuple(secret, words, place)).map(([key, text, aad]) => ({ key, text, aad }));
    const input = JSON.stringify(cases.map(({ key, text, aad }) => ({ key: library.b64(key), text, aad, locked: library.lockText(key, text, aad) })));
    const ran = spawnSync(join(folder, "cipher"), { input, encoding: "utf8", maxBuffer: 1 << 28 });
    assert.strictEqual(ran.status, 0, ran.stderr);
    const answers = JSON.parse(ran.stdout) as { text: string; locked: string }[];
    assert.strictEqual(answers.length, cases.length);
    cases.forEach(({ key, text, aad }, i) => {
      assert.strictEqual(answers[i].text, text);
      assert.strictEqual(library.unlockText(key, answers[i].locked, aad), text);
    });
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
});
