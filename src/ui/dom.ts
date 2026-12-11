// A very small element builder, so the UI is plain DOM calls with no framework to trust.
//
// Text is only ever added through text nodes (never innerHTML), which is what keeps a decrypted
// secret, or a hostile link, from being interpreted as markup.

export type Child = Node | string | null | undefined | false;

export interface Props {
  class?: string;
  [attribute: string]: unknown;
}

/** Creates an element. `on*` props become listeners; other props become attributes/properties. */
export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Props = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const element = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (name === "class") element.className = String(value);
    else if (name.startsWith("on") && typeof value === "function") {
      element.addEventListener(name.slice(2), value as EventListener);
    } else if (name in element && typeof value !== "string") {
      (element as unknown as Record<string, unknown>)[name] = value;
    } else element.setAttribute(name, value === true ? "" : String(value));
  }
  append(element, children);
  return element;
}

export function append(parent: Node, children: Child[]): void {
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    parent.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
}

/** Replaces all children of a node. */
export function replace(parent: Node, ...children: Child[]): void {
  parent.textContent = "";
  append(parent, children);
}

/** Triggers a browser download of bytes, with no network involved (a Blob URL). */
export function download(name: string, bytes: Uint8Array, type: string): void {
  const url = URL.createObjectURL(new Blob([bytes as BlobPart], { type }));
  const link = h("a", { href: url, download: name });
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

/** Formats a byte count for humans. */
export function plural(count: number, word: string): string {
  return `${count} ${word}${count === 1 ? "" : "s"}`;
}
