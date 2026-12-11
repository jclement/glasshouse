// Known-answer tests that run inside the user's own browser from the Verify tab.
//
// The point is not to replace the test suite but to let a person on a strange machine, years from
// now, confirm that this browser's JavaScript engine computes the primitives correctly before
// they trust it with a break-glass secret.

import { scrypt } from "@noble/hashes/scrypt.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { decodeBase32, encodeBase32 } from "./base32.ts";
import { decrypt, encrypt } from "./format.ts";
import { combineShares, parseShare, splitSecret } from "./shamir.ts";

export interface TestResult {
  name: string;
  passed: boolean;
  detail: string;
}

function hex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Runs every check and reports each result; never throws. */
export async function runSelfTests(): Promise<TestResult[]> {
  const encoder = new TextEncoder();
  const checks: Array<[string, () => Promise<string | true> | string | true]> = [
    [
      "SHA-256 of 'abc' (FIPS 180-4)",
      () =>
        hex(sha256(encoder.encode("abc"))) ===
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" || "wrong digest",
    ],
    [
      "scrypt test vector (RFC 7914 section 12)",
      () =>
        hex(scrypt(new Uint8Array(0), new Uint8Array(0), { N: 16, r: 1, p: 1, dkLen: 64 })) ===
          "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906" ||
        "wrong key",
    ],
    [
      "base32 'foobar' (Crockford)",
      () => encodeBase32(encoder.encode("foobar")) === "CSQPYRK1E8" || "wrong encoding",
    ],
    [
      "base32 decode folds I, L, O",
      () => new TextDecoder().decode(decodeBase32("csqpyrkie8")) === "foobar" || "wrong decoding",
    ],
    [
      "Shamir 2-of-3 over GF(256)",
      () => {
        const secret = encoder.encode("break glass");
        const shares = splitSecret(secret, 2, 3, Uint8Array.from([1, 2, 3, 4])).map(parseShare);
        const rebuilt = combineShares([shares[2], shares[0]] as never);
        return new TextDecoder().decode(rebuilt) === "break glass" || "wrong secret";
      },
    ],
    [
      "XChaCha20-Poly1305 + scrypt round trip, and tamper detection",
      async () => {
        const kdf = { logN: 10, r: 8, p: 1 };
        const payload = await encrypt("self-test", "abacus abdomen zoom", { kdf });
        if ((await decrypt(payload, "abacus abdomen zoom")) !== "self-test")
          return "round trip failed";
        payload[payload.length - 1] = (payload[payload.length - 1] ?? 0) ^ 1;
        try {
          await decrypt(payload, "abacus abdomen zoom");
          return "tampering was not detected";
        } catch {
          return true;
        }
      },
    ],
  ];

  const results: TestResult[] = [];
  for (const [name, run] of checks) {
    try {
      const outcome = await run();
      results.push({ name, passed: outcome === true, detail: outcome === true ? "ok" : outcome });
    } catch (error) {
      results.push({
        name,
        passed: false,
        detail: error instanceof Error ? error.message : String(error),
      });
    }
  }
  return results;
}
