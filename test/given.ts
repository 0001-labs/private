import fc from "fast-check";
import { vi } from "vitest";

const runs = Number(process.env.RUNS ?? 200);
fc.configureGlobal({ numRuns: runs });
vi.setConfig({ testTimeout: 600_000 });
export const slow = { numRuns: Math.ceil(runs / 4) };

export const bytes = (minLength = 0, maxLength = 200) => fc.uint8Array({ minLength, maxLength });
export const secret = bytes(32, 32);
export const words = fc.string({ unit: "binary", maxLength: 200 });
export const place = fc.string({ unit: "grapheme", maxLength: 40 });
export const purpose = fc.constantFrom("recovery" as const, "passkey" as const, "device" as const);

export const flip = (source: Uint8Array, at: number) => {
  const out = new Uint8Array(source);
  out[Math.floor(at / 8) % out.length] ^= 1 << at % 8;
  return out;
};

export const attempt = <T>(run: () => T): { value?: T; error?: Error } => {
  try {
    return { value: run() };
  } catch (error) {
    if (!(error instanceof Error)) throw error;
    return { error };
  }
};
