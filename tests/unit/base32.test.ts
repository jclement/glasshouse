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
});

describe("printed lines", () => {
  const code = encodeBase32(crypto.getRandomValues(new Uint8Array(100)));

  test("format then parse restores the code", () => {
    const lines = formatLines(code);
    expect(lines[0]).toMatch(/^01 {2}\S{4}( \S{1,4})* {2}\S{2}$/);
    const parsed = parseLines(lines.join("\n"));
    expect(parsed.problems).toEqual([]);
    expect(parsed.code).toBe(code);
  });

  test("tolerates a person's retyping: lowercase, ragged spacing, CRLF", () => {
    const text = formatLines(code).join("\r\n").toLowerCase().replace(/ {2}/g, "   ");
    expect(parseLines(text).code).toBe(code);
  });

  test("names the line with a typo", () => {
    const lines = formatLines(code);
    const damaged = (lines[2] ?? "").replace(
      /(\d{2} {2})(.)/,
      (_m, a: string, c: string) => a + (c === "A" ? "B" : "A"),
    );
    lines[2] = damaged;
    const parsed = parseLines(lines.join("\n"));
    expect(parsed.problems.join(" ")).toContain("Line 03");
  });

  test("reports a missing line", () => {
    const lines = formatLines(code);
    lines.splice(1, 1);
    expect(parseLines(lines.join("\n")).problems.join(" ")).toContain("Line 02");
  });

  test("the check binds the line number", () => {
    expect(lineChecksum(1, "ABCD")).not.toBe(lineChecksum(2, "ABCD"));
  });
});
