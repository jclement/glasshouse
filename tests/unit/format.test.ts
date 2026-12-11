import { describe, expect, test } from "bun:test";
import { decodeBase32, encodeBase32 } from "../../src/core/base32.ts";
import {
  CryptError,
  DEFAULT_KDF,
  decrypt,
  encrypt,
  fingerprint,
  HEADER_BYTES,
  OVERHEAD_BYTES,
  parseHeader,
} from "../../src/core/format.ts";
import { parseInput } from "../../src/core/input.ts";

// Low cost for speed; the real default is exercised once below and in the browser tests.
const FAST = { logN: 10, r: 8, p: 1 };
const PASSPHRASE = "abacus abdomen zoom able acid acorn actor adapt";

describe("payload format", () => {
  test("round-trips text, including non-ASCII and empty lines", async () => {
    const secret = "recovery code: 4F7A-99\n\nπ ≈ 3.14159 🔑";
    const payload = await encrypt(secret, PASSPHRASE, { kdf: FAST });
    expect(payload.length).toBe(OVERHEAD_BYTES + new TextEncoder().encode(secret).length);
    expect(await decrypt(payload, PASSPHRASE)).toBe(secret);
  });

  test("the passphrase is normalized the same way both ways", async () => {
    const payload = await encrypt("s3cret", PASSPHRASE, { kdf: FAST });
    expect(await decrypt(payload, "Abacus-Abdomen-ZOOM able_acid, acorn actor adapt")).toBe(
      "s3cret",
    );
  });

  test("a wrong passphrase fails with an auth error", async () => {
    const payload = await encrypt("s3cret", PASSPHRASE, { kdf: FAST });
    const error = await decrypt(payload, "abacus abdomen zoom able acid acorn actor adopt").catch(
      (e) => e,
    );
    expect(error).toBeInstanceOf(CryptError);
    expect(error.kind).toBe("auth");
  });

  test("flipping any single byte of the payload breaks authentication or parsing", async () => {
    const payload = await encrypt("tamper", PASSPHRASE, { kdf: FAST });
    // Spot-check the header fields that matter and a few ciphertext/tag positions.
    for (const position of [0, 1, 2, 3, 4, 5, 20, 21, 44, 45, 50, payload.length - 1]) {
      const copy = payload.slice();
      copy[position] = (copy[position] ?? 0) ^ 0x01;
      const outcome = await decrypt(copy, PASSPHRASE).then(
        () => "decrypted",
        (e: CryptError) => e.kind,
      );
      expect(outcome).not.toBe("decrypted");
    }
  });

  test("two encryptions of the same text differ (fresh salt and nonce)", async () => {
    const a = await encrypt("same", PASSPHRASE, { kdf: FAST });
    const b = await encrypt("same", PASSPHRASE, { kdf: FAST });
    expect(a).not.toEqual(b);
  });

  test("deterministic with injected randomness, which pins the wire format", async () => {
    let counter = 0;
    const random = (n: number) => Uint8Array.from({ length: n }, () => counter++ & 255);
    const payload = await encrypt("pin", PASSPHRASE, { kdf: FAST, random });
    expect([...payload.slice(0, HEADER_BYTES)]).toEqual([
      1,
      1,
      10,
      8,
      1,
      ...Array.from({ length: 16 }, (_, i) => i),
      ...Array.from({ length: 24 }, (_, i) => 16 + i),
    ]);
    // Regression pin of the wire format. The value was recorded only after tests/unit/reference.test.ts
    // showed the independent Python decryptor opens these payloads, so it pins agreed behaviour.
    expect(fingerprint(payload)).toBe("2241-D117");
  });

  test("refuses key-derivation parameters outside the safe range", async () => {
    const payload = await encrypt("x", PASSPHRASE, { kdf: FAST });
    for (const [index, value] of [
      [2, 25],
      [2, 3],
      [3, 200],
      [4, 99],
      [4, 2],
      [1, 9],
      [0, 2],
    ] as const) {
      const copy = payload.slice();
      copy[index] = value;
      expect(() => parseHeader(copy)).toThrow(CryptError);
    }
    await expect(encrypt("x", PASSPHRASE, { kdf: { logN: 30, r: 8, p: 1 } })).rejects.toThrow(
      CryptError,
    );
  });

  test("the real default parameters work end to end", async () => {
    const payload = await encrypt("default cost", PASSPHRASE, { kdf: DEFAULT_KDF });
    expect(payload[2]).toBe(17);
    expect(await decrypt(payload, PASSPHRASE)).toBe("default cost");
  }, 60_000);
});

describe("input parsing", () => {
  test("link, bare code and printed lines all give the same payload", async () => {
    const payload = await encrypt("input", PASSPHRASE, { kdf: FAST });
    const code = encodeBase32(payload);
    const { formatLines } = await import("../../src/core/base32.ts");
    for (const text of [
      `https://crypt.owg.me/#${code}`,
      code,
      code.toLowerCase().replace(/(.{4})/g, "$1 "),
      formatLines(code).join("\n"),
    ]) {
      const parsed = parseInput(text);
      expect(parsed.kind).toBe("ciphertext");
      expect(parsed.bytes).toEqual(payload);
    }
  });

  test("errors are sentences, not stack traces", () => {
    expect(() => parseInput("")).toThrow(/Nothing to read/);
    expect(() => parseInput("A".repeat(40_000))).toThrow(/far too long/);
    expect(() => parseInput(`https://crypt.owg.me/#${"0".repeat(30_000)}`)).toThrow(/too long/);
    expect(() => parseInput("HELLO WORLD")).toThrow();
    expect(() => parseInput(encodeBase32(Uint8Array.from([7, 7, 7, 7, 7, 7])))).toThrow(
      /does not look like/,
    );
    expect(decodeBase32("00")).toEqual(new Uint8Array([0]));
  });
});
