import { createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman, hkdfSync } from "node:crypto";

const base64 = (b: Uint8Array) => Buffer.from(b).toString("base64url");
const bytes = (text: string, prefix: string) => {
  if (!text.startsWith(prefix)) throw Error(`Expected ${prefix}`);
  return Buffer.from(text.slice(prefix.length), "base64url");
};
const derive = (key: Uint8Array, info: string, salt: Uint8Array = Buffer.alloc(0)) => Buffer.from(hkdfSync("sha256", key, salt, `money/v1/${info}`, 32));

const secretKey = (raw: Uint8Array) => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b656e04220420", "hex"), raw]), format: "der", type: "pkcs8" });
const publicKey = (raw: Uint8Array) => createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b656e032100", "hex"), raw]), format: "der", type: "spki" });
export const publicOf = (raw: Uint8Array) => createPublicKey(secretKey(raw)).export({ format: "der", type: "spki" }).subarray(-32);
const agree = (own: Uint8Array, other: Uint8Array) => diffieHellman({ privateKey: secretKey(own), publicKey: publicKey(other) });

export function lock(key: Uint8Array, nonce: Uint8Array, plain: Uint8Array, aad: string) {
  const cipher = createCipheriv("aes-256-gcm", key, nonce).setAAD(Buffer.from(aad));
  return Buffer.concat([nonce, cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
}
export function unlock(key: Uint8Array, locked: Uint8Array, aad: string) {
  const decipher = createDecipheriv("aes-256-gcm", key, locked.subarray(0, 12), { authTagLength: 16 }).setAAD(Buffer.from(aad)).setAuthTag(locked.subarray(-16));
  return Buffer.concat([decipher.update(locked.subarray(12, -16)), decipher.final()]);
}
export const lockText = (key: Uint8Array, nonce: Uint8Array, text: string, aad: string) => `v1.${base64(lock(key, nonce, Buffer.from(text), aad))}`;
export const unlockText = (key: Uint8Array, locked: string, aad: string) => unlock(key, bytes(locked, "v1."), aad).toString();

export function keys(records: Uint8Array) {
  const exchange = derive(records, "exchange");
  return { rows: derive(records, "rows"), index: derive(records, "index"), exchange, publicKey: publicOf(exchange) };
}
export const wrap = (secret: Uint8Array, nonce: Uint8Array, records: Uint8Array, purpose: string) => `v1.${base64(lock(derive(secret, `wrap/${purpose}`), nonce, records, `wrap/${purpose}`))}`;
export const unwrap = (secret: Uint8Array, wrapped: string, purpose: string) => unlock(derive(secret, `wrap/${purpose}`), bytes(wrapped, "v1."), `wrap/${purpose}`);

export function seal(to: Uint8Array, ephemeral: Uint8Array, nonce: Uint8Array, plain: Uint8Array, purpose: string) {
  const from = publicOf(ephemeral);
  const key = derive(agree(ephemeral, to), `seal/${purpose}`, Buffer.concat([from, to]));
  return `s1.${base64(Buffer.concat([from, lock(key, nonce, plain, purpose)]))}`;
}
export function openSealed(own: Uint8Array, sealed: string, purpose: string) {
  const all = bytes(sealed, "s1.");
  const from = all.subarray(0, 32);
  return unlock(derive(agree(own, from), `seal/${purpose}`, Buffer.concat([from, publicOf(own)])), all.subarray(32), purpose);
}

export const rowKey = (index: Uint8Array, section: string, id: string) => createHmac("sha256", index).update(`${section}\x00${id}`).digest("base64url").slice(0, 32);
export const fingerprint = (key: string) => createHash("sha256").update(key).digest("hex").slice(0, 32).toUpperCase().replace(/(.{4})(?=.)/g, "$1 ");

const symbols = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export function recoveryText(secret: Uint8Array) {
  const number = BigInt(`0x${Buffer.from(secret).toString("hex")}`) << 4n;
  const body = Array.from({ length: 52 }, (_, i) => symbols[Number((number >> BigInt(5 * (51 - i))) & 31n)]);
  const check = createHash("sha256").update(secret).digest();
  return [...body, symbols[check[0] & 31], symbols[check[1] & 31]].join("").replace(/(.{6})(?=.)/g, "$1-");
}
