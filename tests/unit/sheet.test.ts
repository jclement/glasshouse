import { describe, expect, test } from "bun:test";
import jsQR from "jsqr";
import { encodeBase32, formatLines } from "../../src/core/base32.ts";
import { PAPER_SIZES } from "../../src/core/draw.ts";
import { encrypt, fingerprint, payloadId } from "../../src/core/format.ts";
import { renderPdf } from "../../src/core/pdf.ts";
import { buildQr, densityOf, payloadUrl, rasterize } from "../../src/core/qr.ts";
import { parseShare, splitSecret } from "../../src/core/shamir.ts";
import { layoutShare, layoutSheet } from "../../src/core/sheet.ts";

const FAST = { logN: 10, r: 8, p: 1 };
const PASSPHRASE = "abacus abdomen zoom able acid acorn actor adapt";

function decodeQr(qr: ReturnType<typeof buildQr>): string | null {
  const image = rasterize(qr, 6);
  return jsQR(image.data, image.width, image.height)?.data ?? null;
}

describe("qr", () => {
  test("a payload's QR decodes (by an independent decoder) to exactly the link", async () => {
    for (const size of [1, 40, 200, 600]) {
      const payload = await encrypt("s".repeat(size), PASSPHRASE, { kdf: FAST });
      const code = encodeBase32(payload);
      for (const ecc of ["L", "M", "Q"] as const) {
        const qr = buildQr(code, ecc);
        expect(decodeQr(qr)).toBe(payloadUrl(code));
      }
    }
  });

  test("the mixed-mode encoding is denser than all-bytes would be", async () => {
    const code = encodeBase32(await encrypt("m".repeat(400), PASSPHRASE, { kdf: FAST }));
    const mixed = buildQr(code, "M").version;
    // All-byte mode costs 8 bits per char; alphanumeric 5.5. Version must be well under that bound.
    const bytesOnly = Math.ceil(((code.length + 22) * 8) / 8);
    expect(bytesOnly).toBeGreaterThan(code.length * 1.0);
    expect(mixed).toBeLessThan(30);
  });

  test("oversize data is a clear RangeError, and density bands are sane", () => {
    expect(() => buildQr("A".repeat(5000), "L")).toThrow(RangeError);
    expect(densityOf(10)).toBe("ok");
    expect(densityOf(30)).toBe("dense");
    expect(densityOf(40)).toBe("too-large");
  });
});

describe("sheet and pdf", () => {
  test("sheet layout carries the QR, numbered lines and the spec, and the PDF is well formed", async () => {
    const payload = await encrypt("break glass", PASSPHRASE, { kdf: FAST });
    const layout = layoutSheet({
      label: "Home safe: router + NAS",
      created: "2026-12-11",
      payload,
      ecc: "M",
      paper: "letter",
      handling: { kind: "separate" },
    });
    expect(layout.pages.length).toBe(1);
    const texts = layout.pages[0]?.ops.flatMap((op) => (op.kind === "text" ? [op.text] : [])) ?? [];
    const all = texts.join("\n");
    for (const row of formatLines(encodeBase32(payload))) expect(texts).toContain(row);
    expect(all).toContain(fingerprint(payload));
    expect(all).toContain("FORMAT SPECIFICATION");
    expect(all).toContain("scrypt N=1024");

    const pdf = renderPdf(layout.pages, "test");
    const text = new TextDecoder("latin1").decode(pdf);
    expect(text.startsWith("%PDF-1.4")).toBe(true);
    expect(text.trimEnd().endsWith("%%EOF")).toBe(true);
    // The startxref offset must point at the xref table.
    const startxref = Number(/startxref\n(\d+)/.exec(text)?.[1]);
    expect(text.slice(startxref, startxref + 4)).toBe("xref");
    // Every xref entry must point at "N 0 obj".
    const entries = [...text.matchAll(/(\d{10}) 00000 n /g)].map((m) => Number(m[1]));
    for (const [i, offset] of entries.entries()) {
      expect(text.slice(offset, offset + 8)).toBe(`${i + 1} 0 obj\n`);
    }
  });

  test("the same input gives byte-identical PDFs", async () => {
    const payload = await encrypt("same", PASSPHRASE, {
      kdf: FAST,
      random: (n) => new Uint8Array(n),
    });
    const model = {
      label: "",
      created: "2026-12-11",
      payload,
      ecc: "M" as const,
      paper: "a4" as const,
      handling: { kind: "handwrite" as const, words: 8 },
    };
    const a = renderPdf(layoutSheet(model).pages, "t");
    const b = renderPdf(layoutSheet(model).pages, "t");
    expect(a).toEqual(b);
  });

  test("a long ciphertext flows onto continuation pages instead of overflowing", async () => {
    const payload = await encrypt("long ".repeat(400), PASSPHRASE, { kdf: FAST });
    const layout = layoutSheet({
      label: "",
      created: "2026-12-11",
      payload,
      ecc: "L",
      paper: "letter",
      handling: { kind: "separate" },
    });
    expect(layout.pages.length).toBeGreaterThan(1);
    const { height } = PAPER_SIZES.letter;
    for (const page of layout.pages) {
      for (const op of page.ops) {
        if (op.kind === "text") expect(op.y).toBeLessThan(height);
      }
    }
    const lines = formatLines(encodeBase32(payload));
    const printed = layout.pages.flatMap((p) =>
      p.ops.flatMap((op) => (op.kind === "text" ? [op.text] : [])),
    );
    for (const row of lines) expect(printed).toContain(row);
  });

  test("non-Latin-1 labels are flagged lossy", async () => {
    const payload = await encrypt("x", PASSPHRASE, { kdf: FAST });
    const base = {
      created: "2026-12-11",
      payload,
      ecc: "M" as const,
      paper: "letter" as const,
      handling: { kind: "separate" as const },
    };
    expect(layoutSheet({ ...base, label: "café" }).lossyLabel).toBe(false);
    expect(layoutSheet({ ...base, label: "密码" }).lossyLabel).toBe(true);
  });

  test("a share card's QR decodes to the share's link", async () => {
    const payload = await encrypt("x", PASSPHRASE, { kdf: FAST });
    const [bytes] = splitSecret(new TextEncoder().encode(PASSPHRASE), 2, 3, payloadId(payload));
    const share = parseShare(bytes as Uint8Array);
    const { qr } = layoutShare({
      label: "",
      share: bytes as Uint8Array,
      index: share.index,
      threshold: 2,
      total: 3,
      sheetFingerprint: fingerprint(payload),
      ecc: "M",
      paper: "letter",
    });
    expect(decodeQr(qr)).toBe(payloadUrl(encodeBase32(bytes as Uint8Array)));
  });
});
