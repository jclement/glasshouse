// Cross-implementation test: payloads made by the TypeScript code must open with the independent
// Python reference, which was written from the printed spec and shares no code with the app.
// If this passes, the spec on the sheet is complete enough to rebuild a decryptor from.

import { describe, expect, test } from "bun:test";
import { encodeBase32, formatLines } from "../../src/core/base32.ts";
import { decrypt, encrypt, payloadId } from "../../src/core/format.ts";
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
    // Not .text(): that strips a leading U+FEFF, which is one of the things being checked.
    new Response(proc.stdout)
      .arrayBuffer()
      .then((bytes) => new TextDecoder("utf-8", { ignoreBOM: true }).decode(bytes)),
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
      expect(out).toBe(secret);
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
    expect(out).toBe("default cost secret");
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
      expect(out).toBe("hyphens");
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
    expect(opened.out).toBe("split secret");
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

  test("reads the other ways of typing a hyphenated word, and a first label without its zero", async () => {
    const hyphenated = "yo-yo abacus t-shirt able drop-down acid felt-tip acorn";
    const payload = await encrypt("forgiving", hyphenated, { kdf: FAST });
    const lines = formatLines(encodeBase32(payload));
    const typedLines = [lines[0]?.replace(/^0(\d)/, "$1"), ...lines.slice(1)].join("\n");
    for (const typed of [
      "yo yo abacus t shirt able drop down acid felt tip acorn",
      "yo-yo abacus tshirt able dropdown acid felttip acorn",
      "yo\u2013yo abacus t\u2014shirt able drop\u2010down acid felt\u2212tip acorn",
    ]) {
      const { code, out } = await runReference(typedLines, typed);
      expect(code).toBe(0);
      expect(out).toBe("forgiving");
    }
  });

  test("refuses printed lines whose labels were left off, and impossible labels", async () => {
    const payload = await encrypt("y".repeat(300), PASSPHRASE, { kdf: FAST });
    const lines = formatLines(encodeBase32(payload));
    const bare = lines.map((line) => line.replace(/^\S+\s+/, "")).join("\n");
    const unlabelled = await runReference(bare, PASSPHRASE);
    expect(unlabelled.code).not.toBe(0);
    expect(unlabelled.err).toContain("number");
    const impossible = await runReference(`00/00${lines[0]?.slice(5)}`, PASSPHRASE);
    expect(impossible.code).not.toBe(0);
    expect(impossible.err).toContain("not a possible line label");
  });

  test("shares come from standard input, blank line between shares, with no argv warning", async () => {
    const payload = await encrypt("stdin", PASSPHRASE, { kdf: FAST });
    const shares = splitSecret(packPassphrase(PASSPHRASE), 2, 3, payloadId(payload));
    const blocks = shares.map((share) => formatLines(encodeBase32(share)).join("\n"));
    const result = await runReference(`${blocks[2]}\n\n${blocks[0]}\n`, "", ["shares"]);
    expect(result.code).toBe(0);
    expect(result.out.trim()).toBe(PASSPHRASE);
    expect(result.err).not.toContain("shell history");
    const viaArgs = await runReference("", "", [
      "shares",
      blocks[0] as string,
      blocks[1] as string,
    ]);
    expect(viaArgs.code).toBe(0);
    expect(viaArgs.err).toContain("shell history");
  });

  test("refuses a forged share header (x = 0, or n below k) instead of combining it", async () => {
    const payload = await encrypt("forged", PASSPHRASE, { kdf: FAST });
    const shares = splitSecret(packPassphrase(PASSPHRASE), 2, 3, payloadId(payload));
    const forged = (patch: (bytes: Uint8Array) => void) => {
      const copy = (shares[1] as Uint8Array).slice();
      patch(copy);
      return encodeBase32(copy);
    };
    for (const bad of [
      forged((b) => (b[3] = 0)),
      forged((b) => (b[2] = 1)),
      forged((b) => (b[3] = 9)),
    ]) {
      const result = await runReference("", "", [
        "shares",
        encodeBase32(shares[0] as Uint8Array),
        bad,
      ]);
      expect(result.code).not.toBe(0);
    }
  });

  test("keeps a leading U+FEFF, the same as the app", async () => {
    const secret = "\uFEFFabc\uFEFFdef";
    const payload = await encrypt(secret, PASSPHRASE, { kdf: FAST });
    expect(await decrypt(payload, PASSPHRASE)).toBe(secret);
    const { code, out } = await runReference(encodeBase32(payload), PASSPHRASE);
    expect(code).toBe(0);
    expect(out).toBe(secret);
  });

  test("uses a spare card when one of them is wrong, whichever it is", async () => {
    const shares = splitSecret(packPassphrase(PASSPHRASE), 2, 3, new Uint8Array([9, 9, 9, 9]));
    for (const wrong of [0, 1, 2]) {
      const cards = shares.map((share, i) => {
        const copy = share.slice();
        if (i === wrong) copy[20] = (copy[20] ?? 0) ^ 1;
        return encodeBase32(copy);
      });
      const result = await runReference(cards.join("\n\n"), "", ["shares"]);
      expect(result.code).toBe(0);
      expect(result.out.trim()).toBe(PASSPHRASE);
    }
  });

  test("writes the secret byte for byte to a pipe, with or without a final newline", async () => {
    for (const secret of ["abc", "abc\n", "two\r\nlines\r\n"]) {
      const payload = await encrypt(secret, PASSPHRASE, { kdf: FAST });
      const { out } = await runReference(encodeBase32(payload), PASSPHRASE);
      expect(out).toBe(secret);
    }
  });

  test("agrees with the app that r = 1 cannot go with log2N = 16", async () => {
    const payload = await encrypt("bounds", PASSPHRASE, { kdf: FAST });
    const forged = payload.slice();
    forged[2] = 16;
    forged[3] = 1;
    await expect(decrypt(forged, PASSPHRASE)).rejects.toThrow(/safe range/);
    const result = await runReference(encodeBase32(forged), PASSPHRASE);
    expect(result.code).not.toBe(0);
    expect(result.err).toContain("outside the range");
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
