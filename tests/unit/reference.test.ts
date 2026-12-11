// Cross-implementation test: payloads made by the TypeScript code must open with the independent
// Python reference, which was written from the printed spec and shares no code with the app.
// If this passes, the spec on the sheet is complete enough to rebuild a decryptor from.

import { describe, expect, test } from "bun:test";
import { encodeBase32, formatLines } from "../../src/core/base32.ts";
import { encrypt } from "../../src/core/format.ts";

const FAST = { logN: 10, r: 8, p: 1 };
const PASSPHRASE = "abacus abdomen zoom able acid acorn actor adapt";

async function runReference(input: string, passphrase: string) {
  const proc = Bun.spawn(["python3", "-I", "tools/reference-decrypt.py"], {
    stdin: new TextEncoder().encode(input),
    stdout: "pipe",
    stderr: "pipe",
    env: { PATH: process.env.PATH ?? "", CRYPT_PASSPHRASE: passphrase },
  });
  const [out, err] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
  ]);
  return { code: await proc.exited, out, err };
}

describe("python reference decryptor", () => {
  test("opens payloads of many sizes, from the printed line format", async () => {
    for (const size of [0, 1, 15, 16, 17, 63, 64, 65, 300, 1000]) {
      const secret = "x".repeat(size) + (size % 2 ? "é" : "");
      const payload = await encrypt(secret, PASSPHRASE, { kdf: FAST });
      const { code, out, err } = await runReference(
        formatLines(encodeBase32(payload)).join("\n"),
        PASSPHRASE,
      );
      expect(err).toBe("");
      expect(code).toBe(0);
      expect(out).toBe(`${secret}\n`);
    }
  });

  test("agrees with the app at the real default cost, from a link, with a differently written passphrase", async () => {
    const payload = await encrypt("default cost secret", PASSPHRASE);
    const link = `https://crypt.owg.me/#${encodeBase32(payload)}`;
    const { code, out } = await runReference(
      link,
      "ABACUS-abdomen,zoom able_acid acorn actor adapt",
    );
    expect(code).toBe(0);
    expect(out).toBe("default cost secret\n");
  }, 60_000);

  test("rejects a wrong passphrase", async () => {
    const payload = await encrypt("nope", PASSPHRASE, { kdf: FAST });
    const { code, err } = await runReference(
      encodeBase32(payload),
      "abacus abdomen zoom able acid acorn actor adopt",
    );
    expect(code).not.toBe(0);
    expect(err).toContain("wrong passphrase");
  });
});
