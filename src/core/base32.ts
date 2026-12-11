// Crockford base32 and the checksummed line format printed on sheets.
//
// Why base32 and not base64: a person has to be able to type this back in from paper, possibly
// years later. Crockford's alphabet drops I, L, O and U, and a reader's I/L/O are folded to
// 1/1/0, so the usual misreads still decode. It is also entirely inside the QR "alphanumeric"
// set, which packs 5.5 bits per character, so the same text is the densest thing we can put in
// a QR code and the thing we print underneath it.
//
// Every printed line carries its own two-character check, so a typo is reported as "line 7"
// instead of the vague "wrong passphrase" that the final authenticated decryption would give.

import { sha256 } from "@noble/hashes/sha2.js";

export const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const GROUP_SIZE = 4;
const GROUPS_PER_LINE = 6;
const CHECK_BITS = 10;

export class Base32Error extends Error {}

/** Encodes bytes as unpadded Crockford base32. */
export function encodeBase32(bytes: Uint8Array): string {
  let out = "";
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(buffer >>> (bits - 5)) & 31];
      bits -= 5;
    }
    buffer &= (1 << bits) - 1;
  }
  if (bits > 0) out += ALPHABET[(buffer << (5 - bits)) & 31];
  return out;
}

/** Uppercases, folds the look-alike letters, and drops whitespace. */
export function normalizeBase32(text: string): string {
  return text.toUpperCase().replace(/[IL]/g, "1").replace(/O/g, "0").replace(/\s+/g, "");
}

/** Decodes Crockford base32. Rejects characters outside the alphabet and non-canonical tails. */
export function decodeBase32(text: string): Uint8Array {
  const clean = normalizeBase32(text);
  const out: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const char of clean) {
    const value = ALPHABET.indexOf(char);
    if (value < 0) throw new Base32Error(`"${char}" is not a valid character in this code.`);
    buffer = (buffer << 5) | value;
    bits += 5;
    if (bits >= 8) {
      out.push((buffer >>> (bits - 8)) & 255);
      bits -= 8;
      buffer &= (1 << bits) - 1;
    }
  }
  // Leftover bits must be zero padding; anything else means a character was damaged or dropped.
  if (buffer !== 0) throw new Base32Error("The end of this code is damaged or incomplete.");
  return Uint8Array.from(out);
}

/** Two-character check for one printed line. Binds the line number so swapped lines are caught. */
export function lineChecksum(lineNumber: number, data: string): string {
  const digest = sha256(new TextEncoder().encode(`${lineNumber}:${data}`));
  const value = ((digest[0] ?? 0) << 8) | (digest[1] ?? 0);
  const top = value >>> (16 - CHECK_BITS);
  return ALPHABET[top >>> 5] + (ALPHABET[top & 31] ?? "");
}

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

/**
 * Splits base32 text into the printed lines: `01  ABCD EFGH ... XY`, six groups of four, then
 * the check. Lines are numbered from 01.
 */
export function formatLines(code: string): string[] {
  const lines: string[] = [];
  const perLine = GROUP_SIZE * GROUPS_PER_LINE;
  for (let start = 0, number = 1; start < code.length; start += perLine, number++) {
    const data = code.slice(start, start + perLine);
    const groups = data.match(new RegExp(`.{1,${GROUP_SIZE}}`, "g")) ?? [];
    lines.push(`${pad2(number)}  ${groups.join(" ")}  ${lineChecksum(number, data)}`);
  }
  return lines;
}

export interface ParsedLines {
  /** The data characters of every line that passed its check, joined in order. */
  code: string;
  /** Human-readable problems, one per bad or missing line. Empty when the text is clean. */
  problems: string[];
}

/** Parses text in the printed line format, verifying every line's number and check. */
export function parseLines(text: string): ParsedLines {
  const problems: string[] = [];
  let code = "";
  let expected = 1;
  const rows = text
    .split(/\r?\n/)
    .map((row) => row.trim())
    .filter((row) => row.length > 0);
  for (const row of rows) {
    const tokens = row.split(/\s+/);
    const first = tokens[0] ?? "";
    if (tokens.length < 3 || !/^\d{2,3}$/.test(first)) {
      problems.push(
        `"${row.slice(0, 24)}" is not a line of the code (expected "01  ABCD EFGH … XY").`,
      );
      continue;
    }
    const number = Number.parseInt(first, 10);
    const check = normalizeBase32(tokens[tokens.length - 1] ?? "");
    const data = normalizeBase32(tokens.slice(1, -1).join(""));
    if (number !== expected) {
      problems.push(`Line ${pad2(expected)} is missing or out of order (found ${first}).`);
    }
    expected = number + 1;
    if (lineChecksum(number, data) !== check) {
      problems.push(`Line ${first} has a typo: its check characters do not match.`);
      continue;
    }
    code += data;
  }
  return { code, problems };
}
