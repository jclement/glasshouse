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
  // A canonical code leaves fewer than 5 padding bits, all zero. Five or more means an extra
  // character; non-zero means a damaged one.
  if (bits >= 5 || buffer !== 0) {
    throw new Base32Error("The end of this code is damaged or incomplete.");
  }
  return Uint8Array.from(out);
}

/**
 * Two-character check for one printed line. It binds the line number and the total line count, so
 * swapped lines are caught and so is a code that has lost its last lines.
 */
export function lineChecksum(lineNumber: number, total: number, data: string): string {
  const digest = sha256(new TextEncoder().encode(`${lineNumber}/${total}:${data}`));
  const value = ((digest[0] ?? 0) << 8) | (digest[1] ?? 0);
  const top = value >>> (16 - CHECK_BITS);
  return ALPHABET[top >>> 5] + (ALPHABET[top & 31] ?? "");
}

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

/**
 * Reads the first token of a printed line, "03/14". Typed labels are forgiven: "3/14", and the
 * letters O, I and L for the digits they look like. Returns null if the token is not a label.
 */
export function parseLabel(token: string): { number: number; total: number } | null {
  const match = /^([0-9OIL]{1,3})\/([0-9OIL]{1,3})$/i.exec(token);
  if (!match) return null;
  const fold = (text: string) =>
    Number.parseInt(text.toUpperCase().replace(/O/g, "0").replace(/[IL]/g, "1"), 10);
  return { number: fold(match[1] ?? ""), total: fold(match[2] ?? "") };
}

/**
 * Splits base32 text into the printed lines: `01/14  ABCD EFGH ... XY`, six groups of four, then
 * the check. Every line carries its number and the total, so a missing line is reported as such.
 */
export function formatLines(code: string): string[] {
  const perLine = GROUP_SIZE * GROUPS_PER_LINE;
  const total = Math.ceil(code.length / perLine);
  const lines: string[] = [];
  for (let start = 0, number = 1; start < code.length; start += perLine, number++) {
    const data = code.slice(start, start + perLine);
    const groups = data.match(new RegExp(`.{1,${GROUP_SIZE}}`, "g")) ?? [];
    const label = `${pad2(number)}/${pad2(total)}`;
    lines.push(`${label}  ${groups.join(" ")}  ${lineChecksum(number, total, data)}`);
  }
  return lines;
}

export interface ParsedLines {
  /** The data characters of every line, joined in order (empty if there were problems). */
  code: string;
  /** Human-readable problems, one per bad or missing line. Empty when the text is clean. */
  problems: string[];
}

/** "Lines 13 and 14", "Lines 3-5 and 9". */
function describeMissing(numbers: number[]): string {
  const ranges: string[] = [];
  for (let i = 0; i < numbers.length; ) {
    let j = i;
    while (numbers[j + 1] === (numbers[j] ?? 0) + 1) j++;
    ranges.push(
      j > i ? `${pad2(numbers[i] ?? 0)}-${pad2(numbers[j] ?? 0)}` : pad2(numbers[i] ?? 0),
    );
    i = j + 1;
  }
  return `Line${numbers.length > 1 ? "s" : ""} ${ranges.join(", ")} ${numbers.length > 1 ? "are" : "is"} missing.`;
}

/** Parses text in the printed line format, verifying every line's number, total and check. */
export function parseLines(text: string): ParsedLines {
  const problems: string[] = [];
  const byNumber = new Map<number, string>();
  let total = 0;
  const rows = text
    .split(/\r?\n/)
    .map((row) => row.trim())
    .filter((row) => row.length > 0);
  for (const row of rows) {
    const tokens = row.split(/\s+/);
    const label = parseLabel(tokens[0] ?? "");
    if (tokens.length < 3 || !label) {
      problems.push(
        `"${row.slice(0, 24)}" is not a line of the code (expected "01/14  ABCD … XY").`,
      );
      continue;
    }
    const { number, total: lineTotal } = label;
    if (lineTotal < 1 || number < 1 || number > lineTotal) {
      problems.push(
        `"${tokens[0]}" is not a possible line label (line ${number} of ${lineTotal}).`,
      );
      continue;
    }
    const check = normalizeBase32(tokens[tokens.length - 1] ?? "");
    const data = normalizeBase32(tokens.slice(1, -1).join(""));
    if (lineChecksum(number, lineTotal, data) !== check) {
      problems.push(`Line ${pad2(number)} has a typo: its check characters do not match.`);
      continue;
    }
    if (total !== 0 && lineTotal !== total) {
      problems.push(
        `Line ${pad2(number)} belongs to a different code (it says ${lineTotal} lines, not ${total}).`,
      );
      continue;
    }
    if (byNumber.has(number) && byNumber.get(number) !== data) {
      problems.push(`Line ${pad2(number)} appears twice with different text.`);
      continue;
    }
    total = lineTotal;
    byNumber.set(number, data);
  }
  if (total > 0) {
    const missing: number[] = [];
    for (let n = 1; n <= total; n++) if (!byNumber.has(n)) missing.push(n);
    if (missing.length > 0 && problems.length === 0) problems.push(describeMissing(missing));
  }
  if (problems.length > 0) return { code: "", problems };
  const code = [...byNumber.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([, data]) => data)
    .join("");
  return { code, problems };
}
