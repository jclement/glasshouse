// A minimal PDF writer for the display list in draw.ts.
//
// Why hand-written instead of a library: the output is a handful of rectangles and standard
// fonts, a library would be many times the size of everything else in the bundle, and every
// line of third-party code in here is a line a reader has to trust. The QR code is drawn as
// vector rectangles, so it prints razor sharp at any scale, and the file has no timestamps so the
// same input always gives the same bytes.

import { type Font, type Op, type Page, qrRuns, toLatin1 } from "./draw.ts";
import { QUIET_ZONE_MODULES } from "./qr.ts";

const FONT_NAMES: Record<Font, { resource: string; base: string }> = {
  sans: { resource: "F1", base: "Helvetica" },
  bold: { resource: "F2", base: "Helvetica-Bold" },
  mono: { resource: "F3", base: "Courier" },
};

function num(value: number): string {
  return Number(value.toFixed(2)).toString();
}

/** Escapes a Latin-1 string for a PDF literal string, using octal for anything non-ASCII. */
function pdfString(text: string): string {
  let out = "";
  for (const char of text) {
    const code = char.charCodeAt(0);
    if (char === "(" || char === ")" || char === "\\") out += `\\${char}`;
    else if (code >= 0x20 && code <= 0x7e) out += char;
    else out += `\\${code.toString(8).padStart(3, "0")}`;
  }
  return `(${out})`;
}

function opToStream(op: Op, pageHeight: number): string {
  const flip = (y: number) => pageHeight - y;
  switch (op.kind) {
    case "text":
      return `BT ${num(op.gray)} g /${FONT_NAMES[op.font].resource} ${num(op.size)} Tf ${num(op.x)} ${num(flip(op.y))} Td ${pdfString(op.text)} Tj ET`;
    case "line": {
      const dash = op.dash > 0 ? `[${num(op.dash)} ${num(op.dash)}] 0 d` : "[] 0 d";
      return `q ${num(op.gray)} G ${num(op.width)} w ${dash} ${num(op.x1)} ${num(flip(op.y1))} m ${num(op.x2)} ${num(flip(op.y2))} l S Q`;
    }
    case "box":
      return `q ${num(op.gray)} G ${num(op.width)} w ${num(op.x)} ${num(flip(op.y + op.h))} ${num(op.w)} ${num(op.h)} re S Q`;
    case "fill":
      return `q ${num(op.gray)} g ${num(op.x)} ${num(flip(op.y + op.h))} ${num(op.w)} ${num(op.h)} re f Q`;
    case "qr": {
      const cell = op.size / (op.qr.size + QUIET_ZONE_MODULES * 2);
      // Each run is nudged a hair taller so adjacent rows overlap: viewers that anti-alias
      // edges would otherwise show hairline gaps between rows.
      const rects = qrRuns(op.qr).map(([row, col, length]) => {
        const x = op.x + (QUIET_ZONE_MODULES + col) * cell;
        const top = op.y + (QUIET_ZONE_MODULES + row) * cell;
        return `${num(x)} ${num(flip(top + cell + 0.03))} ${num(length * cell)} ${num(cell + 0.03)} re`;
      });
      return `q 0 g ${rects.join(" ")} f Q`;
    }
  }
}

/** Renders pages to PDF bytes. */
export function renderPdf(pages: Page[], title: string): Uint8Array {
  const objects: string[] = [];
  const add = (body: string): number => objects.push(body);

  // Fixed object numbers: 1 catalog, 2 page tree, 3-5 fonts, then a (page, content) pair each.
  add("<< /Type /Catalog /Pages 2 0 R >>");
  const firstPage = 6;
  const kids = pages.map((_, i) => `${firstPage + i * 2} 0 R`).join(" ");
  add(`<< /Type /Pages /Kids [${kids}] /Count ${pages.length} >>`);
  for (const font of Object.values(FONT_NAMES)) {
    add(`<< /Type /Font /Subtype /Type1 /BaseFont /${font.base} /Encoding /WinAnsiEncoding >>`);
  }
  const fontResources = Object.values(FONT_NAMES)
    .map((font, i) => `/${font.resource} ${3 + i} 0 R`)
    .join(" ");
  pages.forEach((page, i) => {
    const content = page.ops.map((op) => opToStream(op, page.height)).join("\n");
    add(
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${num(page.width)} ${num(page.height)}] /Resources << /Font << ${fontResources} >> >> /Contents ${firstPage + i * 2 + 1} 0 R >>`,
    );
    add(`<< /Length ${content.length} >>\nstream\n${content}\nendstream`);
  });
  const infoId = add(`<< /Title ${pdfString(toLatin1(title).text)} /Producer (Glasshouse) >>`);

  // Every character is ASCII or a Latin-1 octal escape, so string length equals byte length.
  let out = "%PDF-1.4\n";
  const offsets: number[] = [];
  objects.forEach((body, i) => {
    offsets.push(out.length);
    out += `${i + 1} 0 obj\n${body}\nendobj\n`;
  });
  const xrefAt = out.length;
  out += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (const offset of offsets) out += `${String(offset).padStart(10, "0")} 00000 n \n`;
  out += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R /Info ${infoId} 0 R >>\nstartxref\n${xrefAt}\n%%EOF\n`;
  return Uint8Array.from(out, (char) => char.charCodeAt(0));
}
