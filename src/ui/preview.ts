// Paints a display-list page (draw.ts) as inline SVG, for the on-screen preview and for printing.
//
// This draws the very same operations the PDF writer writes, so what is previewed is what the
// PDF contains. Only presentation attributes are used (no style="" attributes), because the
// page's CSP does not allow inline styles.

import { type Op, type Page, qrRuns } from "../core/draw.ts";
import { QUIET_ZONE_MODULES } from "../core/qr.ts";

const SVG = "http://www.w3.org/2000/svg";

const FONT_FAMILY = {
  sans: "Helvetica, Arial, sans-serif",
  bold: "Helvetica, Arial, sans-serif",
  mono: '"Courier New", Courier, monospace',
} as const;

function grey(value: number): string {
  const channel = Math.round(value * 255);
  return `rgb(${channel},${channel},${channel})`;
}

function svg<K extends keyof SVGElementTagNameMap>(
  tag: K,
  attributes: Record<string, string | number>,
): SVGElementTagNameMap[K] {
  const element = document.createElementNS(SVG, tag);
  for (const [name, value] of Object.entries(attributes)) element.setAttribute(name, String(value));
  return element;
}

function paintOp(op: Op): SVGElement {
  switch (op.kind) {
    case "text": {
      const node = svg("text", {
        x: op.x,
        y: op.y,
        "font-size": op.size,
        "font-family": FONT_FAMILY[op.font],
        "font-weight": op.font === "bold" ? "bold" : "normal",
        fill: grey(op.gray),
      });
      node.setAttributeNS("http://www.w3.org/XML/1998/namespace", "xml:space", "preserve");
      node.textContent = op.text;
      return node;
    }
    case "line":
      return svg("line", {
        x1: op.x1,
        y1: op.y1,
        x2: op.x2,
        y2: op.y2,
        stroke: grey(op.gray),
        "stroke-width": op.width,
        ...(op.dash > 0 ? { "stroke-dasharray": `${op.dash} ${op.dash}` } : {}),
      });
    case "box":
      return svg("rect", {
        x: op.x,
        y: op.y,
        width: op.w,
        height: op.h,
        fill: "none",
        stroke: grey(op.gray),
        "stroke-width": op.width,
      });
    case "fill":
      return svg("rect", { x: op.x, y: op.y, width: op.w, height: op.h, fill: grey(op.gray) });
    case "qr": {
      const cell = op.size / (op.qr.size + QUIET_ZONE_MODULES * 2);
      const path = qrRuns(op.qr)
        .map(([row, col, length]) => {
          const x = op.x + (QUIET_ZONE_MODULES + col) * cell;
          const y = op.y + (QUIET_ZONE_MODULES + row) * cell;
          return `M${x.toFixed(2)} ${y.toFixed(2)}h${(length * cell).toFixed(2)}v${cell.toFixed(2)}h${(-length * cell).toFixed(2)}z`;
        })
        .join("");
      return svg("path", { d: path, fill: "#000", "shape-rendering": "crispEdges" });
    }
  }
}

/** Builds an SVG element showing one page on white "paper". */
export function renderPageSvg(page: Page, extraClass = ""): SVGSVGElement {
  const root = svg("svg", {
    viewBox: `0 0 ${page.width} ${page.height}`,
    class: `paper ${extraClass}`.trim(),
    role: "img",
  });
  root.appendChild(
    svg("rect", { x: 0, y: 0, width: page.width, height: page.height, fill: "#fff" }),
  );
  for (const op of page.ops) root.appendChild(paintOp(op));
  return root;
}
