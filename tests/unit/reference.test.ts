// Cross-implementation test: payloads made by the TypeScript code must open with the independent
// Python reference, which was written from the printed spec and shares no code with the app.
// If this passes, the spec on the sheet is complete enough to rebuild a decryptor from.

import { describe, expect, test } from "bun:test";
import { encodeBase32, formatLines } from "../../src/core/base32.ts";
import { encrypt, payloadId } from "../../src/core/format.ts";
import { packPassphrase, splitSecret } from "../../src/core/shamir.ts";

const FAST = { logN: 10, r: 8, p: 1 };
const PASSPHRASE = "abacus abdomen zoom able acid acorn actor adapt";

async function runReference(input: string, passphrase: string, args: string[] = []) {
  const proc = Bun.spawn(["python3", "-I", "tools/reference-decrypt.py", ...args], {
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

  test("opens a sheet whose passphrase contains hyphenated list words, typed either way", async () => {
    const hyphenated = "yo-yo abacus t-shirt able drop-down acid felt-tip acorn";
    const payload = await encrypt("hyphens", hyphenated, { kdf: FAST });
    const code = encodeBase32(payload);
    for (const typed of [
      hyphenated,
      "YO-YO abacus T-SHIRT able DROP-DOWN acid FELT-TIP acorn",
      hyphenated.replace(/ /g, "-"),
    ]) {
      const { code: exit, out } = await runReference(code, typed);
      expect(exit).toBe(0);
      expect(out).toBe("hyphens\n");
    }
  });

  test("rebuilds a split passphrase from share lines, then opens the sheet with it", async () => {
    const payload = await encrypt("split secret", PASSPHRASE, { kdf: FAST });
    const shares = splitSecret(packPassphrase(PASSPHRASE), 3, 5, payloadId(payload));
    const lines = shares.map((share) => formatLines(encodeBase32(share)).join("\n"));
    const combined = await runReference("", "", [
      "shares",
      lines[4] as string,
      lines[0] as string,
      lines[2] as string,
    ]);
    expect(combined.code).toBe(0);
    expect(combined.out.trim()).toBe(PASSPHRASE);
    const opened = await runReference(encodeBase32(payload), combined.out.trim());
    expect(opened.out).toBe("split secret\n");
    const few = await runReference("", "", ["shares", lines[0] as string, lines[1] as string]);
    expect(few.code).not.toBe(0);
    expect(few.err).toContain("need 3");
  });

  test("reports a missing trailing line and refuses out-of-range key settings", async () => {
    const payload = await encrypt("lines", PASSPHRASE, { kdf: FAST });
    const lines = formatLines(encodeBase32(payload));
    expect(lines.length).toBeGreaterThan(2);
    const cut = await runReference(lines.slice(0, -1).join("\n"), PASSPHRASE);
    expect(cut.code).not.toBe(0);
    expect(cut.err).toContain("lines missing");
    const hostile = payload.slice();
    hostile[4] = 4; // p = 4
    const refused = await runReference(encodeBase32(hostile), PASSPHRASE);
    expect(refused.code).not.toBe(0);
    expect(refused.err).toContain("outside the range");
  });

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
