// A tiny display list: the one description of what a printed page looks like.
//
// The PDF writer and the on-screen SVG preview both consume this, so the preview is not a
// look-alike of the PDF, it is the same drawing. Coordinates are PostScript points (1/72 inch)
// with the origin at the TOP-left, like the screen; the PDF writer flips the y axis.

import type { QrMatrix } from "./qr.ts";

export type Font = "sans" | "bold" | "mono";

export type Op =
  | { kind: "text"; x: number; y: number; size: number; font: Font; text: string; gray: number }
  | {
      kind: "line";
      x1: number;
      y1: number;
      x2: number;
      y2: number;
      width: number;
      gray: number;
      dash: number;
    }
  | { kind: "box"; x: number; y: number; w: number; h: number; width: number; gray: number }
  | { kind: "fill"; x: number; y: number; w: number; h: number; gray: number }
  | { kind: "qr"; x: number; y: number; size: number; qr: QrMatrix };

export interface Page {
  width: number;
  height: number;
  ops: Op[];
}

export type Paper = "letter" | "a4";

export const PAPER_SIZES: Record<Paper, { width: number; height: number }> = {
  letter: { width: 612, height: 792 },
  a4: { width: 595, height: 842 },
};

// Width of one character as a fraction of the font size. Courier is exactly 0.6 for every
// character. For the two Helvetica faces the widths differ a lot by case (capitals are about 40%
// wider than lowercase), so a single average badly under-measures an all-caps title and lets
// neighbouring text overlap it. These values are close to Helvetica's real metrics, rounded UP, so
// layout errs towards a little extra space rather than a collision.
function charWidth(font: Font, char: string): number {
  if (font === "mono") return 0.6;
  const bold = font === "bold";
  if (char === " ") return 0.28;
  if (char === "M" || char === "W") return 0.95;
  if (char === "m" || char === "w") return bold ? 0.89 : 0.83;
  if (char >= "A" && char <= "Z") return bold ? 0.75 : 0.72;
  if (char >= "a" && char <= "z") return bold ? 0.58 : 0.53;
  if (char >= "0" && char <= "9") return 0.56;
  return 0.45;
}

export function textWidth(font: Font, size: number, text: string): number {
  let ems = 0;
  for (const char of text) ems += charWidth(font, char);
  return ems * size;
}

/** Greedy word wrap to a width in points, using the per-character widths above. */
export function wrapText(font: Font, size: number, width: number, text: string): string[] {
  const lines: string[] = [];
  for (const paragraph of text.split("\n")) {
    let current = "";
    for (const word of paragraph.split(" ")) {
      const candidate = current === "" ? word : `${current} ${word}`;
      if (current !== "" && textWidth(font, size, candidate) > width) {
        lines.push(current);
        current = word;
      } else {
        current = candidate;
      }
    }
    lines.push(current);
  }
  return lines;
}

/**
 * Standard PDF fonts carry Latin-1 only. Anything else becomes "?" so the page never silently
 * drops a character; `lossy` lets the UI warn that a label will not print as typed.
 */
export function toLatin1(text: string): { text: string; lossy: boolean } {
  let lossy = false;
  let out = "";
  for (const char of text.replace(/[\r\n\t]+/g, " ")) {
    const code = char.codePointAt(0) ?? 63;
    if (code >= 0x20 && code <= 0x7e) out += char;
    else if (code >= 0xa0 && code <= 0xff) out += char;
    else {
      out += "?";
      lossy = true;
    }
  }
  return { text: out, lossy };
}

/** Collapses a QR matrix into horizontal runs of dark modules: [row, startColumn, length]. */
export function qrRuns(qr: QrMatrix): Array<[number, number, number]> {
  const runs: Array<[number, number, number]> = [];
  for (let row = 0; row < qr.size; row++) {
    let start = -1;
    for (let col = 0; col <= qr.size; col++) {
      const dark = col < qr.size && qr.modules[row]?.[col] === true;
      if (dark && start < 0) start = col;
      if (!dark && start >= 0) {
        runs.push([row, start, col - start]);
        start = -1;
      }
    }
  }
  return runs;
}
