// Shamir secret sharing over GF(256), and the share container format.
//
// Used to split the passphrase, never the secret itself: the sheet carries the ciphertext, and
// the shares carry the key to it. Any k of n shares rebuild the passphrase; k-1 reveal nothing
// about it (information-theoretically), which is the point of using Shamir rather than just
// cutting the words into groups.
//
// "Nothing" has to include everything on the card. So a share carries no hash of the passphrase and
// no length that depends on it: the passphrase is first packed into a fixed 128-byte container
// (length, words, zero padding, and an integrity check INSIDE the container), and it is the
// container that is split. A wrong or mistyped share is still detected, but only once k shares have
// been combined and the check inside the container fails.
//
// Field: GF(2^8) with the AES polynomial 0x11b, using log/exp tables built from generator 3.
// Each byte of the secret is the constant term of its own random degree k-1 polynomial.

import { sha256 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";

export const SHARE_VERSION = 0x81;
const HEADER_BYTES = 1 + 1 + 1 + 1 + 4;
export const MAX_SHARES = 10;

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
(() => {
  let value = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = value;
    LOG[value] = i;
    // multiply by the generator 3: value * 2 xor value, reduced by 0x11b
    let doubled = value << 1;
    if (doubled & 0x100) doubled ^= 0x11b;
    value = doubled ^ value;
  }
  // Duplicate the table so products of two logs need no modulo.
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255] ?? 0;
})();

function multiply(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return EXP[(LOG[a] ?? 0) + (LOG[b] ?? 0)] ?? 0;
}

function divide(a: number, b: number): number {
  if (b === 0) throw new Error("division by zero in GF(256)");
  if (a === 0) return 0;
  return EXP[(LOG[a] ?? 0) + 255 - (LOG[b] ?? 0)] ?? 0;
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((value, i) => value === b[i]);
}

/** One decoded share. */
export interface Share {
  /** Shares needed to rebuild the secret. */
  threshold: number;
  /** Shares in the set. */
  total: number;
  /** This share's x coordinate, 1..total. */
  index: number;
  /** Identifies the set (and the sheet it belongs to) so strangers' shares are not mixed. */
  setId: Uint8Array;
  /** The y values, one per secret byte. */
  data: Uint8Array;
}

export class ShareError extends Error {}

// ---- the fixed-size container that is actually split ----

/** Bytes of the packed container: length, passphrase, zero padding, 4-byte check. */
export const PACKED_BYTES = 128;
const CHECK_BYTES = 4;
/** The exact size of every share this tool makes. */
export const SHARE_BYTES = HEADER_BYTES + PACKED_BYTES;
/** The longest passphrase that fits: 128 minus the length byte and the check. */
export const MAX_PACKED_PASSPHRASE_BYTES = PACKED_BYTES - 1 - CHECK_BYTES;

/**
 * Packs a normalized passphrase into the fixed container that gets split: `len | passphrase |
 * zeros | check`, where check is the first four bytes of the SHA-256 of everything before it.
 */
export function packPassphrase(passphrase: string): Uint8Array {
  const bytes = new TextEncoder().encode(passphrase);
  if (bytes.length === 0 || bytes.length > MAX_PACKED_PASSPHRASE_BYTES) {
    throw new ShareError("That passphrase is too long to split into shares.");
  }
  const packed = new Uint8Array(PACKED_BYTES);
  packed[0] = bytes.length;
  packed.set(bytes, 1);
  packed.set(
    sha256(packed.subarray(0, PACKED_BYTES - CHECK_BYTES)).subarray(0, CHECK_BYTES),
    PACKED_BYTES - CHECK_BYTES,
  );
  return packed;
}

/** Reverses packPassphrase, verifying the check, so a wrong or mistyped share is reported. */
export function unpackPassphrase(packed: Uint8Array): string {
  const body = packed.subarray(0, PACKED_BYTES - CHECK_BYTES);
  const expected = sha256(body).subarray(0, CHECK_BYTES);
  const length = packed[0] ?? 0;
  if (
    packed.length !== PACKED_BYTES ||
    !sameBytes(expected, packed.subarray(PACKED_BYTES - CHECK_BYTES)) ||
    length === 0 ||
    length > MAX_PACKED_PASSPHRASE_BYTES ||
    packed.subarray(1 + length, PACKED_BYTES - CHECK_BYTES).some((byte) => byte !== 0)
  ) {
    throw new ShareError(
      "These shares do not combine: one of them has a typo or is from another set.",
    );
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(packed.subarray(1, 1 + length));
  } catch {
    throw new ShareError(
      "These shares do not combine: one of them has a typo or is from another set.",
    );
  }
}

/** Evaluates a polynomial (constant term first) at x, by Horner's rule. */
function evaluate(coefficients: Uint8Array, x: number): number {
  let result = 0;
  for (let i = coefficients.length - 1; i >= 0; i--) {
    result = multiply(result, x) ^ (coefficients[i] ?? 0);
  }
  return result;
}

/**
 * Splits `secret` into `total` shares, any `threshold` of which rebuild it.
 * `setId` is four bytes that tag every share of this set.
 */
export function splitSecret(
  secret: Uint8Array,
  threshold: number,
  total: number,
  setId: Uint8Array,
  random: (length: number) => Uint8Array = randomBytes,
): Uint8Array[] {
  if (!Number.isInteger(threshold) || !Number.isInteger(total)) {
    throw new ShareError("Share counts must be whole numbers.");
  }
  if (threshold < 2 || threshold > total || total > MAX_SHARES) {
    throw new ShareError(`Choose 2 ≤ needed ≤ total ≤ ${MAX_SHARES}.`);
  }
  if (secret.length === 0) throw new ShareError("Nothing to split.");
  if (setId.length !== 4) throw new ShareError("The set id must be four bytes.");

  const outputs: Uint8Array[] = [];
  for (let index = 1; index <= total; index++) {
    const out = new Uint8Array(HEADER_BYTES + secret.length);
    out.set([SHARE_VERSION, threshold, total, index]);
    out.set(setId, 4);
    outputs.push(out);
  }
  for (let position = 0; position < secret.length; position++) {
    const coefficients = random(threshold);
    coefficients[0] = secret[position] ?? 0;
    for (let index = 1; index <= total; index++) {
      const out = outputs[index - 1];
      if (out) out[HEADER_BYTES + position] = evaluate(coefficients, index);
    }
  }
  return outputs;
}

/** Decodes the binary form of a share. */
export function parseShare(bytes: Uint8Array): Share {
  if (bytes.length <= HEADER_BYTES || bytes[0] !== SHARE_VERSION) {
    throw new ShareError("This is not a share from this tool (wrong type or version).");
  }
  const [, threshold = 0, total = 0, index = 0] = bytes;
  if (threshold < 2 || threshold > total || total > MAX_SHARES || index < 1 || index > total) {
    throw new ShareError("This share's header is damaged.");
  }
  return {
    threshold,
    total,
    index,
    setId: bytes.slice(4, 8),
    data: bytes.slice(HEADER_BYTES),
  };
}

/**
 * Rebuilds the split bytes from at least `threshold` shares of one set. The result is the packed
 * container; run it through unpackPassphrase to verify it and read the passphrase.
 */
export function combineShares(shares: Share[]): Uint8Array {
  const first = shares[0];
  if (!first) throw new ShareError("No shares given.");
  for (const share of shares) {
    const sameSet =
      sameBytes(share.setId, first.setId) &&
      share.threshold === first.threshold &&
      share.total === first.total &&
      share.data.length === first.data.length;
    if (!sameSet) throw new ShareError("These shares are from different sets.");
  }
  const distinct = new Map(shares.map((share) => [share.index, share]));
  if (distinct.size < first.threshold) {
    throw new ShareError(`Need ${first.threshold} different shares, have ${distinct.size}.`);
  }
  // Any `threshold` shares suffice; using exactly that many keeps the interpolation exact.
  const used = [...distinct.values()].slice(0, first.threshold);
  const secret = new Uint8Array(first.data.length);
  for (let position = 0; position < secret.length; position++) {
    let sum = 0;
    for (const share of used) {
      let basis = 1;
      for (const other of used) {
        if (other === share) continue;
        basis = multiply(basis, divide(other.index, share.index ^ other.index));
      }
      sum ^= multiply(share.data[position] ?? 0, basis);
    }
    secret[position] = sum;
  }
  return secret;
}

/** Every way to choose `size` items from `items`, in order. */
function* subsets<T>(items: T[], size: number, start = 0, chosen: T[] = []): Generator<T[]> {
  if (chosen.length === size) {
    yield [...chosen];
    return;
  }
  for (let i = start; i < items.length; i++) {
    chosen.push(items[i] as T);
    yield* subsets(items, size, i + 1, chosen);
    chosen.pop();
  }
}

export interface Recovered {
  passphrase: string;
  /** Shares beyond the ones used that disagree with the rebuilt passphrase (a typo or a stranger). */
  inconsistent: number[];
}

/**
 * Rebuilds the passphrase from the loaded shares. With exactly k shares this is combineShares plus
 * the container check. With more than k it tries k-subsets until one passes the check, so one bad
 * share among several does not block recovery, and it names any share that does not fit.
 */
export function recoverPassphrase(shares: Share[]): Recovered {
  const first = shares[0];
  if (!first) throw new ShareError("No shares given.");
  const distinct = [...new Map(shares.map((share) => [share.index, share])).values()];
  if (distinct.length < first.threshold) {
    throw new ShareError(`Need ${first.threshold} different shares, have ${distinct.length}.`);
  }
  for (const used of subsets(distinct, first.threshold)) {
    let passphrase: string;
    try {
      passphrase = unpackPassphrase(combineShares(used));
    } catch (error) {
      if (error instanceof ShareError && error.message.startsWith("These shares do not combine"))
        continue;
      throw error;
    }
    // A good extra share, swapped in for one of the used ones, must give the same passphrase.
    const inconsistent = distinct
      .filter((share) => !used.includes(share))
      .filter((extra) => {
        try {
          return unpackPassphrase(combineShares([extra, ...used.slice(1)])) !== passphrase;
        } catch {
          return true;
        }
      })
      .map((share) => share.index);
    return { passphrase, inconsistent };
  }
  throw new ShareError(
    "These shares do not combine: one of them has a typo or is from another set.",
  );
}
