import { describe, expect, test } from "bun:test";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  combineShares,
  PACKED_BYTES,
  packPassphrase,
  parseShare,
  recoverPassphrase,
  type Share,
  ShareError,
  splitSecret,
  unpackPassphrase,
} from "../../src/core/shamir.ts";

const passphrase = "able acid acorn actor adapt adult adverb afford";
const secret = packPassphrase(passphrase);
const setId = Uint8Array.from([1, 2, 3, 4]);

function subsets<T>(items: T[], size: number): T[][] {
  if (size === 0) return [[]];
  if (items.length < size) return [];
  const [head, ...rest] = items as [T, ...T[]];
  return [...subsets(rest, size - 1).map((s) => [head, ...s]), ...subsets(rest, size)];
}

describe("shamir", () => {
  test("every k-subset of n rebuilds the passphrase, for several (k, n)", () => {
    for (const [k, n] of [
      [2, 2],
      [2, 3],
      [3, 5],
      [4, 6],
      [5, 10],
    ] as const) {
      const shares = splitSecret(secret, k, n, setId).map(parseShare);
      for (const subset of subsets(shares, k)) {
        expect(unpackPassphrase(combineShares(subset))).toBe(passphrase);
      }
    }
  });

  test("extra shares are fine and order does not matter", () => {
    const shares = splitSecret(secret, 3, 5, setId).map(parseShare);
    const picked = [shares[4], shares[0], shares[2], shares[1]] as never;
    expect(unpackPassphrase(combineShares(picked))).toBe(passphrase);
  });

  test("too few shares is an error that says how many are needed", () => {
    const shares = splitSecret(secret, 3, 5, setId).map(parseShare);
    expect(() => combineShares(shares.slice(0, 2))).toThrow(/Need 3/);
    expect(() => combineShares([shares[0], shares[0], shares[0]] as never)).toThrow(/Need 3/);
  });

  test("shares from different sets are refused", () => {
    const a = splitSecret(secret, 2, 3, setId).map(parseShare);
    const b = splitSecret(secret, 2, 3, Uint8Array.from([9, 9, 9, 9])).map(parseShare);
    expect(() => combineShares([a[0], b[1]] as never)).toThrow(/different sets/);
  });

  test("a damaged share is caught by the check INSIDE the secret, after combining", () => {
    const shares = splitSecret(secret, 2, 3, setId).map(parseShare);
    const bad = { ...(shares[1] as never as object) } as ReturnType<typeof parseShare>;
    bad.data = bad.data.slice();
    bad.data[3] = (bad.data[3] ?? 0) ^ 1;
    const rebuilt = combineShares([shares[0] as never, bad]);
    expect(() => unpackPassphrase(rebuilt)).toThrow(/do not combine/);
  });

  test("rejects nonsense parameters", () => {
    expect(() => splitSecret(secret, 1, 3, setId)).toThrow(ShareError);
    expect(() => splitSecret(secret, 4, 3, setId)).toThrow(ShareError);
    expect(() => splitSecret(secret, 2, 11, setId)).toThrow(ShareError);
    expect(() => parseShare(Uint8Array.from([1, 2, 3]))).toThrow(ShareError);
  });
});

describe("what a single share reveals", () => {
  // The same randomness for the polynomial coefficients, two different passphrases: every byte
  // that is not a y value must be identical, so nothing outside the y values depends on the secret.
  const fixed = (n: number) => Uint8Array.from({ length: n }, (_, i) => (i * 37 + 11) & 255);

  test("share headers are independent of the passphrase", () => {
    const a = splitSecret(packPassphrase("able acid acorn"), 2, 3, setId, fixed);
    const b = splitSecret(packPassphrase("zoom zebra yodel yellow"), 2, 3, setId, fixed);
    for (let i = 0; i < 3; i++) {
      expect(a[i]?.slice(0, 8)).toEqual(b[i]?.slice(0, 8));
      expect(a[i]?.length).toBe(b[i]?.length);
    }
  });

  test("the share length does not depend on the passphrase length", () => {
    const short = splitSecret(packPassphrase("able"), 2, 3, setId);
    const long = splitSecret(packPassphrase("able ".repeat(20).trim()), 2, 3, setId);
    expect(short[0]?.length).toBe(long[0]?.length);
    expect(short[0]?.length).toBe(8 + PACKED_BYTES);
  });

  test("one share's y bytes are uniform whatever the secret is (k=2)", () => {
    const counts = new Array(256).fill(0);
    for (let i = 0; i < 25600; i++) {
      const [first] = splitSecret(Uint8Array.from([0x42]), 2, 2, setId);
      counts[(first as Uint8Array)[8] as number]++;
    }
    expect(Math.max(...counts)).toBeLessThan(200); // expected 100 each
  });
});

describe("packing", () => {
  test("round-trips and has a fixed size", () => {
    expect(packPassphrase(passphrase).length).toBe(PACKED_BYTES);
    expect(unpackPassphrase(packPassphrase(passphrase))).toBe(passphrase);
  });
  test("any flipped bit is detected", () => {
    const packed = packPassphrase(passphrase);
    for (const position of [0, 1, 20, 100, 124, 127]) {
      const copy = packed.slice();
      copy[position] = (copy[position] ?? 0) ^ 1;
      expect(() => unpackPassphrase(copy)).toThrow(ShareError);
    }
  });
  test("an over-long passphrase is refused", () => {
    expect(() => packPassphrase("x".repeat(124))).toThrow(ShareError);
    expect(() => packPassphrase("")).toThrow(ShareError);
  });
});

describe("recovering with more shares than needed", () => {
  const sets = () => {
    const shares = splitSecret(packPassphrase(passphrase), 3, 5, new Uint8Array([1, 2, 3, 4]));
    return shares.map((bytes) => parseShare(bytes));
  };
  test("uses a good subset when one loaded share is bad, and names the bad one", () => {
    const all = sets();
    const bad = { ...(all[0] as Share), data: (all[0] as Share).data.slice() };
    bad.data[7] = (bad.data[7] ?? 0) ^ 0x55;
    // The bad share comes first, so a naive "first k" would fail.
    const loaded = [bad, all[1] as Share, all[2] as Share, all[3] as Share];
    const result = recoverPassphrase(loaded);
    expect(result.passphrase).toBe(passphrase);
    expect(result.inconsistent).toEqual([1]);
  });
  test("reports a bad extra share even when the first k are fine", () => {
    const all = sets();
    const bad = { ...(all[4] as Share), data: (all[4] as Share).data.slice() };
    bad.data[0] = (bad.data[0] ?? 0) ^ 1;
    const result = recoverPassphrase([all[0] as Share, all[1] as Share, all[2] as Share, bad]);
    expect(result.passphrase).toBe(passphrase);
    expect(result.inconsistent).toEqual([5]);
  });
  test("fails clearly when too few good shares remain", () => {
    const all = sets();
    const bad = { ...(all[0] as Share), data: (all[0] as Share).data.slice() };
    bad.data[3] = (bad.data[3] ?? 0) ^ 9;
    expect(() => recoverPassphrase([bad, all[1] as Share, all[2] as Share])).toThrow(ShareError);
    expect(() => recoverPassphrase([all[0] as Share, all[1] as Share])).toThrow(/Need 3/);
  });
  test("a packed container with a stray non-zero padding byte is refused", () => {
    const packed = packPassphrase(passphrase);
    packed[100] = 1;
    // Re-seal the check so only the padding rule can catch it.
    packed.set(sha256(packed.subarray(0, 124)).subarray(0, 4), 124);
    expect(() => unpackPassphrase(packed)).toThrow(ShareError);
  });
});
