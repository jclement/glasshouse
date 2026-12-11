import { describe, expect, test } from "bun:test";
import { combineShares, parseShare, ShareError, splitSecret } from "../../src/core/shamir.ts";

const secret = new TextEncoder().encode("able acid acorn actor adapt adult adverb afford");
const setId = Uint8Array.from([1, 2, 3, 4]);

function subsets<T>(items: T[], size: number): T[][] {
  if (size === 0) return [[]];
  if (items.length < size) return [];
  const [head, ...rest] = items as [T, ...T[]];
  return [...subsets(rest, size - 1).map((s) => [head, ...s]), ...subsets(rest, size)];
}

describe("shamir", () => {
  test("every k-subset of n rebuilds the secret, for several (k, n)", () => {
    for (const [k, n] of [
      [2, 2],
      [2, 3],
      [3, 5],
      [4, 6],
      [5, 10],
    ] as const) {
      const shares = splitSecret(secret, k, n, setId).map(parseShare);
      for (const subset of subsets(shares, k)) {
        expect(combineShares(subset)).toEqual(secret);
      }
    }
  });

  test("extra shares are fine and order does not matter", () => {
    const shares = splitSecret(secret, 3, 5, setId).map(parseShare);
    expect(combineShares([shares[4], shares[0], shares[2], shares[1]] as never)).toEqual(secret);
  });

  test("too few shares is an error that says how many are needed", () => {
    const shares = splitSecret(secret, 3, 5, setId).map(parseShare);
    expect(() => combineShares(shares.slice(0, 2))).toThrow(/Need 3/);
    expect(() => combineShares([shares[0], shares[0], shares[0]] as never)).toThrow(/Need 3/);
  });

  test("k-1 shares do not reveal the secret: every byte value is equally consistent", () => {
    // With one byte secret and k=2, a single share's y is uniform regardless of the secret.
    const counts = new Array(256).fill(0);
    for (let i = 0; i < 25600; i++) {
      const [first] = splitSecret(Uint8Array.from([0x42]), 2, 2, setId);
      counts[(first as Uint8Array)[8 + 4] as number]++;
    }
    expect(Math.max(...counts)).toBeLessThan(200); // expected 100 each
  });

  test("a damaged share or a share from another set is rejected", () => {
    const shares = splitSecret(secret, 2, 3, setId).map(parseShare);
    const other = splitSecret(secret, 2, 3, Uint8Array.from([9, 9, 9, 9])).map(parseShare);
    expect(() => combineShares([shares[0], other[1]] as never)).toThrow(ShareError);
    const bad = { ...(shares[1] as never as object) } as ReturnType<typeof parseShare>;
    bad.data = bad.data.slice();
    bad.data[3] = (bad.data[3] ?? 0) ^ 1;
    expect(() => combineShares([shares[0] as never, bad])).toThrow(/do not combine/);
  });

  test("rejects nonsense parameters", () => {
    expect(() => splitSecret(secret, 1, 3, setId)).toThrow(ShareError);
    expect(() => splitSecret(secret, 4, 3, setId)).toThrow(ShareError);
    expect(() => splitSecret(secret, 2, 11, setId)).toThrow(ShareError);
    expect(() => parseShare(Uint8Array.from([1, 2, 3]))).toThrow(ShareError);
  });
});
