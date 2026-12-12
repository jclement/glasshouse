// The encrypted payload: what is actually encoded into the QR code and the printed text.
//
// Layout (version 1), all bytes:
//
//   0       format version (0x01)
//   1       kdf id (0x01 = scrypt)
//   2       log2(N)        scrypt cost
//   3       r              scrypt block size
//   4       p              scrypt parallelism
//   5..21   salt           16 random bytes
//   21..45  nonce          24 random bytes (XChaCha20 takes a 192-bit nonce, so random is safe)
//   45..    ciphertext, then the 16-byte Poly1305 tag
//
// The 45 header bytes are also the cipher's associated data, so the KDF parameters are
// authenticated: nobody can downgrade a sheet to cheaper settings without breaking the tag.
// The parameters travel inside the file so the defaults can change without orphaning old sheets.

import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { scryptAsync } from "@noble/hashes/scrypt.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { normalizePassphrase } from "./words.ts";

export const FORMAT_VERSION = 0x01;
export const KDF_SCRYPT = 0x01;
export const HEADER_BYTES = 45;
const SALT_BYTES = 16;
const NONCE_BYTES = 24;
const TAG_BYTES = 16;
const KEY_BYTES = 32;

export interface KdfParams {
  logN: number;
  r: number;
  p: number;
}

/** OWASP's recommended scrypt floor for interactive use: 128 MiB, about a second on a laptop. */
export const DEFAULT_KDF: KdfParams = { logN: 17, r: 8, p: 1 };

// A payload comes from a URL or from typed text, so its KDF parameters are attacker-controlled.
// Without a ceiling, a crafted link could ask for terabytes of memory and hang the tab. These
// bounds comfortably contain everything this tool ever writes.
const MIN_LOG_N = 10;
const MAX_LOG_N = 18;
const MAX_R = 8;
const MAX_P = 1;

export type FailureKind = "format" | "params" | "auth";

export class CryptError extends Error {
  readonly kind: FailureKind;
  constructor(kind: FailureKind, message: string) {
    super(message);
    this.kind = kind;
  }
}

export interface Header {
  kdf: KdfParams;
  salt: Uint8Array;
  nonce: Uint8Array;
}

export type Progress = (fraction: number) => void;

/** Throws unless the scrypt settings are inside the range this tool will ever run. */
export function assertSafeKdf(kdf: KdfParams): void {
  const sane =
    Number.isInteger(kdf.r) &&
    Number.isInteger(kdf.p) &&
    Number.isInteger(kdf.logN) &&
    kdf.logN >= MIN_LOG_N &&
    kdf.logN <= MAX_LOG_N &&
    // scrypt itself requires N < 2^(128 r / 8); other implementations refuse what breaks it.
    kdf.logN < 16 * kdf.r &&
    kdf.r >= 1 &&
    kdf.r <= MAX_R &&
    kdf.p >= 1 &&
    kdf.p <= MAX_P;
  if (!sane) {
    throw new CryptError("params", "Key-derivation settings are outside the safe range.");
  }
}

/** Validates and reads the header of a payload. */
export function parseHeader(payload: Uint8Array): Header {
  if (payload.length < HEADER_BYTES + TAG_BYTES) {
    throw new CryptError("format", "This code is too short to be a crypt payload.");
  }
  if (payload[0] !== FORMAT_VERSION) {
    throw new CryptError("format", "This code is not a version 1 crypt payload.");
  }
  if (payload[1] !== KDF_SCRYPT) {
    throw new CryptError("params", "This payload uses a key derivation this build does not know.");
  }
  const kdf: KdfParams = { logN: payload[2] ?? 0, r: payload[3] ?? 0, p: payload[4] ?? 0 };
  assertSafeKdf(kdf);
  return {
    kdf,
    salt: payload.slice(5, 5 + SALT_BYTES),
    nonce: payload.slice(5 + SALT_BYTES, HEADER_BYTES),
  };
}

async function deriveKey(
  passphrase: string,
  salt: Uint8Array,
  kdf: KdfParams,
  onProgress?: Progress,
): Promise<Uint8Array> {
  const password = new TextEncoder().encode(normalizePassphrase(passphrase));
  return scryptAsync(password, salt, {
    N: 2 ** kdf.logN,
    r: kdf.r,
    p: kdf.p,
    dkLen: KEY_BYTES,
    // Yield to the event loop regularly so the progress bar paints and the tab stays alive.
    asyncTick: 10,
    onProgress,
  });
}

export interface EncryptOptions {
  kdf?: KdfParams;
  random?: (length: number) => Uint8Array;
  onProgress?: Progress;
}

/** Encrypts UTF-8 text under a passphrase and returns the complete payload. */
export async function encrypt(
  plaintext: string,
  passphrase: string,
  options: EncryptOptions = {},
): Promise<Uint8Array> {
  const kdf = options.kdf ?? DEFAULT_KDF;
  const random = options.random ?? randomBytes;
  if (normalizePassphrase(passphrase) === "") throw new CryptError("format", "Empty passphrase.");

  assertSafeKdf(kdf);
  const header = new Uint8Array(HEADER_BYTES);
  header.set([FORMAT_VERSION, KDF_SCRYPT, kdf.logN, kdf.r, kdf.p]);
  const salt = random(SALT_BYTES);
  const nonce = random(NONCE_BYTES);
  header.set(salt, 5);
  header.set(nonce, 5 + SALT_BYTES);

  const key = await deriveKey(passphrase, salt, kdf, options.onProgress);
  let body: Uint8Array;
  try {
    body = xchacha20poly1305(key, nonce, header).encrypt(new TextEncoder().encode(plaintext));
  } finally {
    key.fill(0);
  }

  const payload = new Uint8Array(HEADER_BYTES + body.length);
  payload.set(header);
  payload.set(body, HEADER_BYTES);
  return payload;
}

/** Decrypts a payload. Throws a CryptError whose kind says what went wrong. */
export async function decrypt(
  payload: Uint8Array,
  passphrase: string,
  onProgress?: Progress,
): Promise<string> {
  const { kdf, salt, nonce } = parseHeader(payload);
  const key = await deriveKey(passphrase, salt, kdf, onProgress);
  try {
    const plain = xchacha20poly1305(key, nonce, payload.slice(0, HEADER_BYTES)).decrypt(
      payload.slice(HEADER_BYTES),
    );
    // ignoreBOM keeps a leading U+FEFF: it is part of what was encrypted, not a byte-order mark.
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(plain);
  } catch {
    throw new CryptError("auth", "Wrong passphrase, or this code has been damaged.");
  } finally {
    key.fill(0);
  }
}

/**
 * Four bytes that identify a payload: the start of its SHA-256. The printed fingerprint is these
 * bytes in hex, and a passphrase-share set carries the same bytes so the decryptor can tell
 * whether shares belong to the sheet in front of it.
 */
export function payloadId(bytes: Uint8Array): Uint8Array {
  return sha256(bytes).slice(0, 4);
}

/** Short fingerprint printed on the sheet so a reader can confirm what they typed or scanned. */
export function fingerprint(bytes: Uint8Array): string {
  const hex = [...payloadId(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 4)}-${hex.slice(4)}`.toUpperCase();
}

/** Formats raw id bytes the same way as `fingerprint`. */
export function formatId(id: Uint8Array): string {
  const hex = [...id].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 4)}-${hex.slice(4)}`.toUpperCase();
}

/** Bytes of ciphertext overhead on top of the plaintext (header plus tag). */
export const OVERHEAD_BYTES = HEADER_BYTES + TAG_BYTES;
