// Lays out the printable break-glass sheet and the passphrase share cards.
//
// The sheet is written for a stressed reader years from now who has forgotten this tool: it says
// what it is, how to restore, what to do if the website is gone, and prints the whole format
// specification at the bottom. Everything is a display list (draw.ts), so the same layout feeds
// the PDF and the on-screen preview.

import { encodeBase32, formatLines } from "./base32.ts";
import { COMMIT, REPO_URL, SITE_URL, VERSION } from "./constants.ts";
import {
  type Font,
  type Op,
  PAPER_SIZES,
  type Page,
  type Paper,
  textWidth,
  toLatin1,
  wrapText,
} from "./draw.ts";
import { fingerprint, formatId, parseHeader } from "./format.ts";
import { buildQr, type EccLevel, type QrMatrix } from "./qr.ts";

const MARGIN = 42;
const MUTED = 0.4;
const FAINT = 0.65;
const TEXT_ROW = 11.5;
const COLUMN_GAP = 24;
const BOTTOM_BLOCK = 172;

export type PassphraseHandling =
  | { kind: "separate" }
  | { kind: "handwrite"; words: number }
  | { kind: "shares"; threshold: number; total: number };

export interface SheetModel {
  label: string;
  /** ISO date printed on the sheet. */
  created: string;
  payload: Uint8Array;
  ecc: EccLevel;
  paper: Paper;
  handling: PassphraseHandling;
}

export interface ShareModel {
  label: string;
  /** Raw share bytes (see shamir.ts). */
  share: Uint8Array;
  index: number;
  threshold: number;
  total: number;
  /** Fingerprint of the sheet the shares belong to. */
  sheetFingerprint: string;
  ecc: EccLevel;
  paper: Paper;
}

export interface SheetLayout {
  pages: Page[];
  qr: QrMatrix;
  /** True when the label held characters the PDF fonts cannot print. */
  lossyLabel: boolean;
}

/** Collects drawing operations for one page. */
class PageBuilder {
  readonly ops: Op[] = [];
  constructor(
    readonly width: number,
    readonly height: number,
  ) {}

  text(x: number, y: number, size: number, font: Font, text: string, gray = 0): void {
    this.ops.push({ kind: "text", x, y, size, font, text: toLatin1(text).text, gray });
  }

  rightText(rightX: number, y: number, size: number, font: Font, text: string, gray = 0): void {
    this.text(rightX - textWidth(font, size, text), y, size, font, text, gray);
  }

  line(x1: number, y1: number, x2: number, y2: number, width = 0.5, gray = 0, dash = 0): void {
    this.ops.push({ kind: "line", x1, y1, x2, y2, width, gray, dash });
  }

  box(x: number, y: number, w: number, h: number, width = 0.6, gray = 0): void {
    this.ops.push({ kind: "box", x, y, w, h, width, gray });
  }

  paragraph(
    x: number,
    y: number,
    width: number,
    size: number,
    font: Font,
    text: string,
    gray = 0,
  ): number {
    let cursor = y;
    for (const row of wrapText(font, size, width, text)) {
      this.text(x, cursor, size, font, row, gray);
      cursor += size * 1.35;
    }
    return cursor;
  }

  page(): Page {
    return { width: this.width, height: this.height, ops: this.ops };
  }
}

function footer(page: PageBuilder, number: number, count: number): void {
  const commit = COMMIT.slice(0, 7);
  page.text(
    MARGIN,
    page.height - 16,
    6.5,
    "sans",
    `Glasshouse v${VERSION} (${commit})  ·  ${REPO_URL}  ·  page ${number} of ${count}`,
    MUTED,
  );
}

function header(page: PageBuilder, subtitle: string, right: string): void {
  const brand = "GLASSHOUSE";
  page.text(MARGIN, 62, 20, "bold", brand);
  page.text(MARGIN + textWidth("bold", 20, brand) + 14, 62, 10, "bold", subtitle, MUTED);
  page.rightText(page.width - MARGIN, 62, 8, "mono", right, MUTED);
  page.line(MARGIN, 72, page.width - MARGIN, 72, 1);
}

/** Places text lines into columns that run down a page region, then onto continuation pages. */
function flowLines(
  lines: string[],
  first: { page: PageBuilder; top: number; bottom: number },
  nextPage: () => { page: PageBuilder; top: number; bottom: number },
  columnWidth: number,
): void {
  let region = first;
  let column = 0;
  let row = 0;
  const capacity = () => Math.max(1, Math.floor((region.bottom - region.top) / TEXT_ROW));
  // When everything fits in two columns on this page, split it evenly instead of leaving a
  // long column and a stranded line.
  const fitsTwoColumns = lines.length <= capacity() * 2;
  const rowsPerColumn = () => (fitsTwoColumns ? Math.ceil(lines.length / 2) : capacity());
  for (const line of lines) {
    if (row >= rowsPerColumn()) {
      row = 0;
      column++;
      if ((column + 1) * (columnWidth + COLUMN_GAP) - COLUMN_GAP > region.page.width - MARGIN * 2) {
        region = nextPage();
        column = 0;
      }
    }
    const x = MARGIN + column * (columnWidth + COLUMN_GAP);
    region.page.text(x, region.top + row * TEXT_ROW, 9, "mono", line);
    row++;
  }
}

function specLines(payload: Uint8Array): string[] {
  const { kdf } = parseHeader(payload);
  return [
    "FORMAT   crypt/1 payload = 01 | 01 (scrypt) | log2N | r | p | salt[16] | nonce[24] | ciphertext | tag[16]; the first 45 bytes are the header",
    `KDF      scrypt N=${2 ** kdf.logN} (log2N=${kdf.logN}) r=${kdf.r} p=${kdf.p}, 32-byte key. Password = UTF-8 of the passphrase words, lowercase, joined by single spaces`,
    "CIPHER   XChaCha20-Poly1305 (RFC 8439 construction, 24-byte nonce); associated data = the 45 header bytes; plaintext = UTF-8 text",
    `CODE     Crockford base32 (0-9 A-Z without I L O U), 5 bits/char, no padding. QR = ${SITE_URL}#<code>. A typed I or L reads as 1, O as 0`,
    'LINES    "NN  groups  CC" - NN is the line number; CC = first 10 bits of SHA-256("<N>:" + that line\'s data, N in decimal) as 2 base32 characters',
    `SOURCE   ${REPO_URL}  -  tools/reference-decrypt.py is a standalone Python decryptor written from this spec`,
  ];
}

function drawPassphraseBox(page: PageBuilder, y: number, handling: PassphraseHandling): void {
  const width = page.width - MARGIN * 2;
  const height = 64;
  page.box(MARGIN, y, width, height);
  const x = MARGIN + 8;
  switch (handling.kind) {
    case "separate":
      page.text(x, y + 14, 8, "bold", "PASSPHRASE: NOT ON THIS SHEET");
      page.text(
        x,
        y + 28,
        8,
        "sans",
        "It is stored separately; without it this sheet cannot be read.",
      );
      page.text(x, y + 50, 8, "sans", "Where it is kept:");
      page.line(x + 70, y + 51, MARGIN + width - 8, y + 51, 0.5, FAINT);
      return;
    case "handwrite": {
      page.text(
        x,
        y + 13,
        8,
        "bold",
        "PASSPHRASE: HANDWRITE IT HERE (anyone who holds this sheet can then read the secret)",
      );
      const columns = 4;
      const cell = (width - 16) / columns;
      for (let i = 0; i < handling.words; i++) {
        const cx = x + (i % columns) * cell;
        const cy = y + 32 + Math.floor(i / columns) * 14;
        page.text(cx, cy, 6.5, "sans", String(i + 1), MUTED);
        page.line(cx + 10, cy + 1, cx + cell - 8, cy + 1, 0.5, FAINT);
      }
      return;
    }
    case "shares":
      page.text(
        x,
        y + 14,
        8,
        "bold",
        `PASSPHRASE: SPLIT INTO ${handling.total} SHARES; ANY ${handling.threshold} RESTORE IT`,
      );
      page.paragraph(
        x,
        y + 28,
        width - 16,
        8,
        "sans",
        "The shares are on separate cards. Keep them apart from this sheet and from each other.",
      );
      page.text(x, y + 54, 8, "sans", "Share holders:");
      page.line(x + 58, y + 55, MARGIN + width - 8, y + 55, 0.5, FAINT);
  }
}

function instructions(handling: PassphraseHandling): string {
  const secondStep =
    handling.kind === "shares"
      ? `Enter any ${handling.threshold} of the ${handling.total} passphrase shares (scan each share's QR code or type its lines).`
      : handling.kind === "handwrite"
        ? "Enter the passphrase handwritten in the box below."
        : "Enter the passphrase you stored separately.";
  return [
    "1. Scan the QR code with a phone camera and open the link. Everything after the # stays on your device.",
    `2. ${secondStep}`,
    "3. The secret appears on screen. Nothing is sent anywhere.",
  ].join("\n");
}

const NO_SITE_TEXT =
  "Open a saved copy of crypt.html (the entire app is that one file), choose Decrypt, and paste the link or type the lines below. Or run tools/reference-decrypt.py from the repository. The spec at the bottom is enough to write your own decryptor.";

/** Lays out the main sheet (and any continuation pages for very long ciphertext). */
export function layoutSheet(model: SheetModel): SheetLayout {
  const { width, height } = PAPER_SIZES[model.paper];
  const code = encodeBase32(model.payload);
  const qr = buildQr(code, model.ecc);
  const lines = formatLines(code);
  const label = toLatin1(model.label.trim());

  const first = new PageBuilder(width, height);
  header(first, "BREAK-GLASS SHEET", "format crypt/1");
  let metaY = 94;
  if (label.text !== "") {
    first.text(MARGIN, metaY, 12, "bold", label.text);
    metaY += 14;
  }
  first.text(
    MARGIN,
    metaY,
    8,
    "mono",
    `created ${model.created}   ${model.payload.length} bytes   id ${fingerprint(model.payload)}`,
    MUTED,
  );

  const qrSize = 300;
  const qrTop = metaY + 10;
  first.ops.push({ kind: "qr", x: MARGIN, y: qrTop, size: qrSize, qr });
  const side = MARGIN + qrSize + 18;
  const sideWidth = width - MARGIN - side;
  let y = qrTop + 18;
  first.text(side, y, 9, "bold", "TO RESTORE");
  y = first.paragraph(side, y + 14, sideWidth, 8.5, "sans", instructions(model.handling));
  y += 8;
  first.text(side, y + 4, 9, "bold", "NO INTERNET, OR THE SITE IS GONE");
  first.paragraph(side, y + 18, sideWidth, 8.5, "sans", NO_SITE_TEXT);

  const textTop = qrTop + qrSize + 14;
  first.text(MARGIN, textTop, 8, "bold", "CIPHERTEXT  (type this in if the QR code is damaged)");
  const bottomTop = height - BOTTOM_BLOCK;

  const pages = [first];
  const columnWidth = 37 * 9 * 0.6;
  flowLines(
    lines,
    { page: first, top: textTop + 14, bottom: bottomTop - 8 },
    () => {
      const next = new PageBuilder(width, height);
      header(next, "CIPHERTEXT (CONTINUED)", `id ${fingerprint(model.payload)}`);
      pages.push(next);
      return { page: next, top: 94, bottom: height - 36 };
    },
    columnWidth,
  );

  drawPassphraseBox(first, bottomTop, model.handling);
  let specY = bottomTop + 86;
  first.text(MARGIN, specY, 7, "bold", "FORMAT SPECIFICATION");
  specY += 10;
  for (const row of specLines(model.payload)) {
    first.text(MARGIN, specY, 5.9, "mono", row, MUTED);
    specY += 8.2;
  }

  for (const [i, page] of pages.entries()) footer(page, i + 1, pages.length);
  return { pages: pages.map((p) => p.page()), qr, lossyLabel: label.lossy };
}

/** Lays out one passphrase share card. */
export function layoutShare(model: ShareModel): { page: Page; qr: QrMatrix } {
  const { width, height } = PAPER_SIZES[model.paper];
  const code = encodeBase32(model.share);
  const qr = buildQr(code, model.ecc);
  const page = new PageBuilder(width, height);
  header(page, "PASSPHRASE SHARE", "format crypt/1");

  page.text(MARGIN, 112, 28, "bold", `SHARE ${model.index} OF ${model.total}`);
  page.text(
    MARGIN,
    132,
    10,
    "sans",
    `Any ${model.threshold} of the ${model.total} shares restore the passphrase. Fewer reveal nothing.`,
  );
  const label = toLatin1(model.label.trim());
  if (label.text !== "") page.text(MARGIN, 150, 10, "bold", label.text);
  page.text(
    MARGIN,
    label.text !== "" ? 164 : 150,
    8,
    "mono",
    `belongs to sheet ${model.sheetFingerprint}   set ${formatId(model.share.slice(4, 8))}`,
    MUTED,
  );

  const qrSize = 260;
  const qrTop = 182;
  page.ops.push({ kind: "qr", x: MARGIN, y: qrTop, size: qrSize, qr });
  const side = MARGIN + qrSize + 18;
  const sideWidth = width - MARGIN - side;
  let y = qrTop + 18;
  page.text(side, y, 9, "bold", "TO USE THIS SHARE");
  y = page.paragraph(
    side,
    y + 14,
    sideWidth,
    8.5,
    "sans",
    `Open the decryptor (crypt.owg.me, or your saved crypt.html), scan the sheet, then scan or type ${model.threshold} shares like this one.`,
  );
  y += 8;
  page.text(side, y + 4, 9, "bold", "KEEP IT SEPARATE");
  page.paragraph(
    side,
    y + 18,
    sideWidth,
    8.5,
    "sans",
    "Store this card apart from the sheet and from the other shares. Anyone holding enough shares holds the passphrase.",
  );

  const textTop = qrTop + qrSize + 16;
  page.text(MARGIN, textTop, 8, "bold", "SHARE TEXT  (type this in if the QR code is damaged)");
  formatLines(code).forEach((row, i) => {
    page.text(MARGIN, textTop + 16 + i * TEXT_ROW, 9, "mono", row);
  });

  const holderY = height - 90;
  page.text(MARGIN, holderY, 8, "sans", "Held by:");
  page.line(MARGIN + 40, holderY + 1, width - MARGIN, holderY + 1, 0.5, FAINT);
  footer(page, 1, 1);
  return { page: page.page(), qr };
}
