import { describe, expect, test } from "bun:test";
import {
  Base32Error,
  decodeBase32,
  encodeBase32,
  formatLines,
  lineChecksum,
  parseLines,
} from "../../src/core/base32.ts";

describe("base32", () => {
  test("round-trips arbitrary lengths", () => {
    for (let length = 0; length < 70; length++) {
      const bytes = crypto.getRandomValues(new Uint8Array(length));
      expect(decodeBase32(encodeBase32(bytes))).toEqual(bytes);
    }
  });

  test("matches the Crockford known answer", () => {
    // "foobar" in Crockford base32 is CSQPYRK1E8 (RFC 4648 would be MZXW6YTBOI======).
    expect(encodeBase32(new TextEncoder().encode("foobar"))).toBe("CSQPYRK1E8");
  });

  test("folds look-alike letters and ignores case and spacing", () => {
    expect(decodeBase32("csqp yrkl e8")).toEqual(new TextEncoder().encode("foobar"));
    expect(decodeBase32("CSQPYRKIE8")).toEqual(new TextEncoder().encode("foobar"));
  });

  test("rejects characters outside the alphabet and non-canonical tails", () => {
    expect(() => decodeBase32("CSQPU")).toThrow(Base32Error);
    expect(() => decodeBase32("ZZ")).toThrow(Base32Error);
  });

  test("rejects an extra trailing character even when it is a zero", () => {
    expect(() => decodeBase32("CSQPYRK1E80")).toThrow(Base32Error);
    expect(() => decodeBase32("0")).toThrow(Base32Error);
    // The canonical forms for every length still decode.
    for (let length = 1; length < 12; length++) {
      const bytes = new Uint8Array(length);
      expect(decodeBase32(encodeBase32(bytes))).toEqual(bytes);
    }
  });
});

describe("printed lines", () => {
  const code = encodeBase32(crypto.getRandomValues(new Uint8Array(100)));

  test("format then parse restores the code", () => {
    const lines = formatLines(code);
    expect(lines[0]).toMatch(/^01\/\d{2} {2}\S{4}( \S{1,4})* {2}\S{2}$/);
    const parsed = parseLines(lines.join("\n"));
    expect(parsed.problems).toEqual([]);
    expect(parsed.code).toBe(code);
  });

  test("every line states the total", () => {
    const lines = formatLines(code);
    const total = String(lines.length).padStart(2, "0");
    for (const line of lines) expect(line).toContain(`/${total} `);
  });

  test("tolerates a person's retyping: lowercase, ragged spacing, CRLF, any order", () => {
    const text = formatLines(code).reverse().join("\r\n").toLowerCase().replace(/ {2}/g, "   ");
    expect(parseLines(text).code).toBe(code);
  });

  test("names the line with a typo", () => {
    const lines = formatLines(code);
    lines[2] = (lines[2] ?? "").replace(/.$/, (c) => (c === "A" ? "B" : "A"));
    expect(parseLines(lines.join("\n")).problems).toEqual([
      "Line 03 has a typo: its check characters do not match.",
    ]);
  });

  test("reports a missing middle line", () => {
    const lines = formatLines(code);
    lines.splice(1, 1);
    expect(parseLines(lines.join("\n")).problems.join(" ")).toContain("Line 02 is missing");
  });

  test("reports lost TRAILING lines, which a per-line check alone cannot see", () => {
    const lines = formatLines(code);
    expect(lines.length).toBeGreaterThan(3);
    const parsed = parseLines(lines.slice(0, -2).join("\n"));
    expect(parsed.code).toBe("");
    expect(parsed.problems.join(" ")).toMatch(/Lines \d{2}-\d{2} are missing/);
  });

  test("lines from codes of different lengths are not mixed", () => {
    const other = formatLines(encodeBase32(crypto.getRandomValues(new Uint8Array(40))));
    const mine = formatLines(code);
    // Every line number appears once, so only the differing total can give the stranger away.
    const mixed = [other[0] ?? "", ...mine.slice(1)];
    expect(parseLines(mixed.join("\n")).problems.join(" ")).toContain(
      "belongs to a different code",
    );
  });

  test("the check binds the line number and the total", () => {
    expect(lineChecksum(1, 5, "ABCD")).not.toBe(lineChecksum(2, 5, "ABCD"));
    expect(lineChecksum(1, 5, "ABCD")).not.toBe(lineChecksum(1, 6, "ABCD"));
  });
});
