// What a person can paste, type or scan: links, bare codes, printed lines with and without the
// labels getting mangled. Wrong input must be named as what it is, never loaded as a different sheet.

import { describe, expect, test } from "bun:test";
import { encodeBase32, formatLines, parseLabel, parseLines } from "../../src/core/base32.ts";
import { encrypt } from "../../src/core/format.ts";
import { InputError, parseInput } from "../../src/core/input.ts";
import { packPassphrase, splitSecret } from "../../src/core/shamir.ts";

const FAST = { logN: 10, r: 8, p: 1 };
const PASSPHRASE = "abacus abdomen zoom able acid acorn actor adapt";

async function linesFor(size: number): Promise<string[]> {
  const payload = await encrypt("x".repeat(size), PASSPHRASE, { kdf: FAST });
  return formatLines(encodeBase32(payload));
}

describe("line labels", () => {
  test("are forgiven: no leading zero, letters that look like digits", () => {
    expect(parseLabel("03/14")).toEqual({ number: 3, total: 14 });
    expect(parseLabel("3/14")).toEqual({ number: 3, total: 14 });
    expect(parseLabel("O3/I4")).toEqual({ number: 3, total: 14 });
    expect(parseLabel("l/l")).toEqual({ number: 1, total: 1 });
    expect(parseLabel("hello")).toBeNull();
    expect(parseLabel("01/14x")).toBeNull();
  });

  test("a first line typed as 1/NN still loads", async () => {
    const lines = await linesFor(300);
    expect(lines.length).toBeGreaterThan(2);
    const typed = [lines[0]?.replace(/^0(\d)/, "$1"), ...lines.slice(1)].join("\n");
    expect(() => parseInput(typed)).not.toThrow();
  });

  test("impossible labels and conflicting duplicates are refused", async () => {
    const lines = await linesFor(300);
    const body = lines[0]?.slice(lines[0].indexOf(" ")) ?? "";
    for (const label of ["00/00", "00/05", "07/05"]) {
      expect(parseLines(`${label}${body}`).problems.length).toBeGreaterThan(0);
    }
    // Line 1 of another sheet of the same length: valid check characters, different text.
    const other = await linesFor(300);
    const dupe = [...lines, other[0] ?? ""].join("\n");
    expect(parseLines(dupe).problems).toEqual(["Line 01 appears twice with different text."]);
  });

  test("a heading pasted along with the lines is named, not misread", async () => {
    const lines = await linesFor(300);
    expect(() => parseInput(`CIPHERTEXT (code)\n${lines.join("\n")}`)).toThrow(InputError);
  });
});

describe("printed lines typed WITHOUT their labels", () => {
  test("are never loaded as some other sheet, for any payload size", async () => {
    // Without the labels the two check characters at the end of each line would be read as data,
    // which used to give a different, valid-looking ciphertext about one time in four.
    for (let size = 200; size < 320; size += 3) {
      const unlabelled = (await linesFor(size)).map((line) => line.replace(/^\S+\s+/, ""));
      if (unlabelled.length < 2) continue;
      expect(() => parseInput(unlabelled.join("\n"))).toThrow(/number/);
    }
  });

  test("a single wrapped bare code is still a bare code", async () => {
    const payload = await encrypt("short", PASSPHRASE, { kdf: FAST });
    const code = encodeBase32(payload);
    const wrapped = `${code.slice(0, 40)}\n${code.slice(40)}`;
    expect(parseInput(wrapped).bytes).toEqual(payload);
  });
});

describe("a share that lost or gained characters", () => {
  test("is refused on its own, so it cannot make the whole cards look like strangers", () => {
    const shares = splitSecret(packPassphrase(PASSPHRASE), 2, 3, new Uint8Array([1, 2, 3, 4]));
    const code = encodeBase32(shares[0] as Uint8Array);
    expect(parseInput(code).kind).toBe("share");
    for (const wrong of [code.slice(0, -2), `${code}00`]) {
      expect(() => parseInput(wrong)).toThrow(/incomplete or has extra text/);
    }
  });
});
