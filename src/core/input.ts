// Turns whatever a person pastes, types or scans into a typed object: a ciphertext payload or a
// passphrase share.
//
// Three shapes are accepted, because the three ways of getting data back are all real:
//   1. a full link (the QR code's content), whose fragment holds the base32;
//   2. bare base32, e.g. copied out of a link;
//   3. the numbered, checksummed lines printed under the QR code.

import { Base32Error, decodeBase32, normalizeBase32, parseLabel, parseLines } from "./base32.ts";
import { CryptError, FORMAT_VERSION, fingerprint, parseHeader } from "./format.ts";
import { parseShare, SHARE_BYTES, SHARE_VERSION, type Share, ShareError } from "./shamir.ts";

export type ParsedInput =
  | { kind: "ciphertext"; bytes: Uint8Array; fingerprint: string }
  | { kind: "share"; share: Share; bytes: Uint8Array; fingerprint: string };

/** Everything wrong with an input, as sentences a person can act on. */
export class InputError extends Error {
  readonly problems: string[];
  constructor(problems: string[]) {
    super(problems.join(" "));
    this.problems = problems;
  }
}

// Generous ceilings, far above what a QR code can hold (about 4,300 characters), so a hostile
// link with megabytes after the # is refused before anything is split, decoded or hashed.
const MAX_INPUT_CHARS = 32_768;
const MAX_PAYLOAD_BYTES = 8_192;

/** Extracts the base32 code from a link, bare code or printed lines. */
function extractCode(text: string): string {
  if (text.length > MAX_INPUT_CHARS) {
    throw new InputError(["That is far too long to be a Glasshouse sheet or share."]);
  }
  let body = text.trim();
  const hash = body.lastIndexOf("#");
  if (hash >= 0) body = body.slice(hash + 1);
  const rows = body
    .split(/\r?\n/)
    .map((row) => row.trim().split(/\s+/))
    .filter((tokens) => tokens[0] !== "");
  // Printed lines: any row that starts with a label like "03/14" puts the whole text in line mode,
  // so a typo in the first label, or a heading pasted along with the lines, is named as such.
  const hasLabel = rows.some(
    (tokens) => tokens.length >= 3 && parseLabel(tokens[0] ?? "") !== null,
  );
  if (hasLabel) {
    const { code, problems } = parseLines(body);
    if (problems.length > 0) throw new InputError(problems);
    return code;
  }
  // Several rows that each end in a two-character check but carry no label: the labels were left
  // off. Read as a bare code they would look like data and fail later as a "wrong passphrase".
  // (The last line can be short: just a group and the check.)
  if (
    rows.length >= 2 &&
    rows.every(
      (tokens, i) =>
        tokens.length >= (i === rows.length - 1 ? 2 : 3) && tokens.at(-1)?.length === 2,
    )
  ) {
    throw new InputError([
      'These look like the printed lines, but each line needs its number at the start, like "01/14". Type the number of every line.',
    ]);
  }
  return normalizeBase32(body);
}

/** Parses pasted, typed or scanned input. Throws InputError with readable problems. */
export function parseInput(text: string): ParsedInput {
  const code = extractCode(text);
  if (code === "") throw new InputError(["Nothing to read yet."]);
  let bytes: Uint8Array;
  try {
    bytes = decodeBase32(code);
    if (bytes.length > MAX_PAYLOAD_BYTES)
      throw new InputError(["That code is too long to be real."]);
  } catch (error) {
    if (error instanceof Base32Error) throw new InputError([error.message]);
    throw error;
  }
  try {
    if (bytes[0] === FORMAT_VERSION) {
      parseHeader(bytes);
      return { kind: "ciphertext", bytes, fingerprint: fingerprint(bytes) };
    }
    if (bytes[0] === SHARE_VERSION) {
      if (bytes.length !== SHARE_BYTES) {
        throw new InputError([
          `This share is incomplete or has extra text: ${bytes.length} of ${SHARE_BYTES} bytes. Enter the whole card, and only one card at a time.`,
        ]);
      }
      return { kind: "share", share: parseShare(bytes), bytes, fingerprint: fingerprint(bytes) };
    }
  } catch (error) {
    if (error instanceof CryptError || error instanceof ShareError) {
      throw new InputError([error.message]);
    }
    throw error;
  }
  throw new InputError(["This does not look like a crypt sheet or share."]);
}
