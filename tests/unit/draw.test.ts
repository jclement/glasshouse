import { describe, expect, test } from "bun:test";
import { textWidth, wrapText } from "../../src/core/draw.ts";

// Helvetica-Bold advance widths (AFM, per 1000 units) for the title: G778 L611 A722 S667 S667 H722
// O778 U722 S667 E667 = 7001. The estimate may be a little wide but must never be narrower.
describe("text measurement", () => {
  test("an all-caps bold title is not under-measured (the title once overlapped its subtitle)", () => {
    const real = 7.001 * 20;
    const estimated = textWidth("bold", 20, "GLASSHOUSE");
    expect(estimated).toBeGreaterThanOrEqual(real);
    expect(estimated).toBeLessThan(real * 1.1);
  });

  test("capitals are wider than lowercase, and mono is exact", () => {
    expect(textWidth("sans", 10, "WWWW")).toBeGreaterThan(textWidth("sans", 10, "wwww"));
    expect(textWidth("sans", 10, "HHHH")).toBeGreaterThan(textWidth("sans", 10, "hhhh"));
    expect(textWidth("mono", 10, "abcd")).toBe(24);
  });

  test("wrapping never produces a line wider than the column (unless one word is)", () => {
    const text = "THE QUICK BROWN FOX jumps over the lazy dog and keeps going for a while longer";
    for (const font of ["sans", "bold", "mono"] as const) {
      for (const line of wrapText(font, 9, 150, text)) {
        const words = line.split(" ").length;
        if (words > 1) expect(textWidth(font, 9, line)).toBeLessThanOrEqual(150);
      }
    }
  });
});
