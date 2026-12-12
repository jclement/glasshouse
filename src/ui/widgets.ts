// Small shared UI pieces: notices, labelled fields, progress, and the print helper.

import type { Paper } from "../core/draw.ts";
import { type Child, h } from "./dom.ts";

export type NoticeKind = "info" | "ok" | "warn" | "error";

/** A coloured message box. Errors are announced to screen readers. */
export function notice(kind: NoticeKind, ...content: Child[]): HTMLElement {
  return h(
    "div",
    { class: `notice notice-${kind}`, role: kind === "error" ? "alert" : "status" },
    ...content,
  );
}

let fieldCounter = 0;

/** A label, a control and an optional hint, wired together. */
export function field(
  label: string,
  control: HTMLElement,
  hint?: string,
): { root: HTMLElement; control: HTMLElement } {
  fieldCounter++;
  const id = `field-${fieldCounter}`;
  control.id = id;
  const root = h(
    "div",
    { class: "field" },
    h("label", { for: id }, label),
    control,
    hint ? h("p", { class: "hint" }, hint) : null,
  );
  return { root, control };
}

/** A progress bar plus a caption, for key derivation, which takes a second or several. */
export function progressBlock(caption: string): { root: HTMLElement; set(fraction: number): void } {
  const bar = h("progress", { max: 1, value: 0 });
  const root = h("div", { class: "progress" }, h("span", {}, caption), bar);
  return {
    root,
    set(fraction: number) {
      bar.value = Math.max(0, Math.min(1, fraction));
    },
  };
}

/** Lets the browser paint before a long synchronous stretch of work. */
export function nextPaint(): Promise<void> {
  return new Promise((resolve) => requestAnimationFrame(() => setTimeout(resolve, 0)));
}

/**
 * Prints only the chosen pages. The other pages get a class that the print stylesheet hides, and
 * @page is set through the CSSOM (an inline style element would need its own CSP hash).
 */
export function printOnly(selected: Element[], all: Element[], paper: Paper): void {
  const sheet = document.styleSheets[0];
  const rule = sheet?.insertRule(
    `@page { size: ${paper === "a4" ? "A4" : "letter"}; margin: 0 }`,
    sheet.cssRules.length,
  );
  // The classes go on each page's wrapper, so the print rules need no :has() (a browser without it
  // would drop the whole rule and print every share card).
  const wrapper = (element: Element) => element.parentElement ?? element;
  for (const element of all) {
    wrapper(element).classList.toggle("print-skip", !selected.includes(element));
    wrapper(element).classList.toggle("print-selected", selected.includes(element));
  }
  const cleanup = () => {
    window.removeEventListener("afterprint", cleanup);
    for (const element of all) wrapper(element).classList.remove("print-skip", "print-selected");
    if (sheet && rule !== undefined) sheet.deleteRule(rule);
  };
  window.addEventListener("afterprint", cleanup);
  window.print();
}
