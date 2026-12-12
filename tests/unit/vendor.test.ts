// The vendor README says how to check each vendored file against upstream. Run that recipe.

import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";

const VENDOR = resolve(import.meta.dir, "../../src/vendor");
const read = (name: string) => readFileSync(join(VENDOR, name), "utf8");
const sha256 = (text: string) => createHash("sha256").update(text).digest("hex");
/** The hash the README pins for a file: the last backticked 64-digit string on its table row. */
const pinned = (name: string) =>
  read("README.md")
    .split("\n")
    .find((row) => row.startsWith(`| \`${name}\``))
    ?.match(/[0-9a-f]{64}/g)
    ?.at(-1);

describe("vendored files", () => {
  test("the word list is byte for byte what was downloaded", () => {
    expect(sha256(read("eff_large_wordlist.txt"))).toBe(pinned("eff_large_wordlist.txt") as string);
  });
  test("the QR code generator is upstream plus exactly the two documented lines", () => {
    const lines = read("qrcodegen.ts").split("\n");
    expect(lines.pop()).toBe("");
    // The two local lines are pinned too: they are cut off before hashing.
    expect(lines[0]).toStartWith("// @ts-nocheck");
    expect(lines.at(-1)).toBe("export { qrcodegen };");
    const upstream = `${lines.slice(1, -1).join("\n")}\n`;
    expect(sha256(upstream)).toBe(pinned("qrcodegen.ts") as string);
  });
});
