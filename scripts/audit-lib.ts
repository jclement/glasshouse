// The checks behind `mise run audit`, as functions, so tests can feed them hostile fixtures and
// prove the audit can FAIL (an audit nobody has seen fail proves nothing).
//
// What this is and is not: a tripwire over the source and the shipped file, to catch a careless or
// hostile change, such as a dependency update that starts making requests or navigating away.
// It is not a proof. The real enforcement is the browser applying the Content-Security-Policy; the
// parts of exfiltration that CSP cannot stop (navigation, window.open) are covered here by pattern
// and by the open source.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

export interface Finding {
  where: string;
  message: string;
}

/** Removes comments with a real parser, so a string containing "/*" cannot hide code. */
export function stripComments(code: string, loader: "ts" | "js"): string {
  return esbuild.transformSync(code, { loader, legalComments: "none", charset: "ascii" }).code;
}

/** A pattern that must not appear, with the number of times it may (the probe's own use). */
interface Rule {
  name: string;
  pattern: RegExp;
  /** How many matches are expected in the whole bundle. */
  allowedInBundle: number;
}

const RULES: Rule[] = [
  { name: "fetch", pattern: /\bfetch\b/g, allowedInBundle: 1 },
  { name: "XMLHttpRequest", pattern: /XMLHttpRequest/g, allowedInBundle: 0 },
  { name: "WebSocket", pattern: /WebSocket/g, allowedInBundle: 0 },
  { name: "WebTransport", pattern: /WebTransport/g, allowedInBundle: 0 },
  { name: "EventSource", pattern: /EventSource/g, allowedInBundle: 0 },
  { name: "sendBeacon", pattern: /sendBeacon/g, allowedInBundle: 0 },
  { name: "Image constructor", pattern: /\bImage\b/g, allowedInBundle: 1 },
  { name: "importScripts", pattern: /importScripts/g, allowedInBundle: 0 },
  { name: "serviceWorker", pattern: /serviceWorker/g, allowedInBundle: 0 },
  { name: "dynamic import()", pattern: /\bimport\s*\(/g, allowedInBundle: 0 },
  { name: "eval", pattern: /\beval\s*\(/g, allowedInBundle: 0 },
  { name: "new Function", pattern: /\bnew\s+Function\b/g, allowedInBundle: 0 },
  // WebRTC is not governed by connect-src in every browser: no RTC* global, prefixed or not.
  { name: "WebRTC", pattern: /RTC[A-Z]\w*|PeerConnection/g, allowedInBundle: 0 },
  { name: "BroadcastChannel", pattern: /BroadcastChannel/g, allowedInBundle: 0 },
  // Navigation is what CSP cannot block: these send a URL, and anything in it, off the page.
  {
    name: "navigation via location",
    pattern: /\blocation\s*(\.\s*(href|assign|replace|reload|protocol|host|hostname)\b|=(?!=))/g,
    allowedInBundle: 0,
  },
  {
    // Setting search, pathname, port or hash also navigates (reading them, as main.ts does, is fine).
    name: "navigation by assigning a part of location",
    pattern: /\blocation\s*\.\s*(search|pathname|port|hash|origin)\s*=(?!=)/g,
    allowedInBundle: 0,
  },
  {
    name: "location reached by key, alias or destructuring",
    pattern:
      /\blocation\s*\[|[=:,(]\s*((window|self|globalThis|top|parent)\s*\.\s*)?location\s*[;,)]|\{[^{}]*\blocation\b[^{}]*\}\s*=(?!=)|Object\s*\.\s*assign\s*\(\s*((window|self|globalThis)\s*\.\s*)?location/g,
    allowedInBundle: 0,
  },
  {
    name: "global looked up by a computed name",
    pattern:
      /\b(window|self|globalThis|top|parent)\s*\[(?!\s*["'])|Reflect\s*\.\s*(get|construct|apply)/g,
    allowedInBundle: 0,
  },
  {
    name: "navigator.share",
    pattern: /navigator\s*\.\s*share/g,
    allowedInBundle: 0,
  },
  {
    name: "markup injection (innerHTML, insertAdjacentHTML, srcdoc, document.write)",
    pattern: /\b(innerHTML|outerHTML|insertAdjacentHTML|srcdoc)\b|document\s*\.\s*write/g,
    allowedInBundle: 0,
  },
  {
    name: "synthetic events",
    pattern: /\bdispatchEvent\s*\(/g,
    allowedInBundle: 0,
  },
  {
    name: "window.open",
    pattern: /(\b(window|self|globalThis|top|parent)\s*\.\s*|(?<![.\w$]))open\s*\(/g,
    allowedInBundle: 0,
  },
  {
    name: "document.domain / document.location",
    pattern: /document\s*\.\s*(domain|location)\b/g,
    allowedInBundle: 0,
  },
  { name: "form submit", pattern: /\.\s*submit\s*\(/g, allowedInBundle: 0 },
  // Anchor clicks navigate or download; the one allowed use is the Blob download helper.
  { name: "programmatic click", pattern: /\.\s*click\s*\(/g, allowedInBundle: 1 },
  {
    name: "creating a network-capable element",
    pattern:
      /createElement(NS)?\s*\([^)]*["'](script|iframe|link|embed|object|form|meta|base)["']/g,
    allowedInBundle: 0,
  },
  {
    name: "creating a network-capable element through h()",
    pattern: /\bh\(\s*["'](script|iframe|link|embed|object|form|meta|base)["']/g,
    allowedInBundle: 0,
  },
  {
    name: "string-keyed access to a network API",
    pattern: /\[\s*["'](fetch|XMLHttpRequest|WebSocket|open|location|sendBeacon)["']\s*\]/g,
    allowedInBundle: 0,
  },
];

/** Per-file allowances in first-party source: the probe may try, the download helper may click. */
const SOURCE_ALLOWANCES: Record<string, string[]> = {
  "src/ui/selfcheck.ts": ["fetch", "Image constructor"],
  "src/ui/dom.ts": ["programmatic click"],
};

/** Scans one first-party source file (TypeScript). */
export function scanSource(path: string, code: string): Finding[] {
  const stripped = stripComments(code, "ts");
  const allowed = SOURCE_ALLOWANCES[path] ?? [];
  return RULES.filter(
    (rule) => !allowed.includes(rule.name) && new RegExp(rule.pattern).test(stripped),
  ).map((rule) => ({ where: path, message: `uses ${rule.name}` }));
}

/**
 * The embedded Diceware list is one huge string literal, and "fetch" is a word on it. Only this
 * exact literal (as esbuild writes it) is removed before scanning, never "any long string": a
 * pattern like that can be steered by quote characters hidden in comments or other strings.
 */
function knownDataLiterals(): string[] {
  const here = dirname(fileURLToPath(import.meta.url));
  const list = readFileSync(join(here, "../src/vendor/eff_large_wordlist.txt"), "utf8");
  // Written the way esbuild writes a string (it keeps tabs raw and escapes newlines), so the
  // match is on bytes that really occur in the bundle.
  const written = esbuild.transformSync(`x = ${JSON.stringify(list)}`, { charset: "ascii" }).code;
  return [written.replace(/^x = /, "").replace(/;\n$/, "")];
}

/**
 * Scans the shipped, bundled script, dependencies included. Counts must not exceed the allowance.
 * `dataLiterals` are exact source text to blank out first (the word list); a test passes its own.
 */
export function scanBundle(script: string, dataLiterals = knownDataLiterals()): Finding[] {
  let withoutData = script;
  for (const literal of dataLiterals) withoutData = withoutData.split(literal).join('""');
  const stripped = stripComments(withoutData, "js");
  const findings: Finding[] = [];
  for (const rule of RULES) {
    const count = (stripped.match(rule.pattern) ?? []).length;
    if (count > rule.allowedInBundle) {
      findings.push({
        where: "bundle",
        message: `${rule.name} appears ${count} time(s), at most ${rule.allowedInBundle} allowed`,
      });
    }
  }
  return findings;
}

/**
 * Every URL allowed to appear in the shipped file, and why. A new URL, e.g. from a dependency
 * update, fails the audit until a human reads it and adds it here.
 */
export const ALLOWED_URLS = new Map<string, string>([
  ["https://crypt.owg.me/", "the site: QR links and instructions point here"],
  ["https://github.com/jclement/glasshouse", "the source repository, shown to the user"],
  ["http://www.w3.org/2000/svg", "SVG XML namespace identifier (never fetched)"],
  ["http://www.w3.org/XML/1998/namespace", "XML namespace identifier (never fetched)"],
  ["https://probe.invalid/", "unroutable host used to prove the CSP blocks requests"],
  [
    "https://www.nayuki.io/page/qr-code-generator-library",
    "licence header of the vendored QR encoder",
  ],
  ["https://www.nayuki.io/", "licence header of the vendored QR encoder"],
  ["https://github.com/cozmo/jsQR", "licence header of jsQR"],
]);

/** True if `url` is an allowed URL or a path/extension directly under one (not a look-alike). */
export function urlAllowed(url: string): boolean {
  const trimmed = url.replace(/[.,;:]+$/, "");
  return [...ALLOWED_URLS.keys()].some(
    (allowed) =>
      trimmed === allowed ||
      (allowed.endsWith("/") && trimmed.startsWith(allowed)) ||
      trimmed.startsWith(`${allowed}/`) ||
      trimmed.startsWith(`${allowed}#`) ||
      trimmed === `${allowed}.git`,
  );
}

/** Any URL with a scheme, plus protocol-relative "//host.tld" inside a string. */
export function findUrls(text: string): string[] {
  const withScheme = text.match(/[a-z][a-z0-9+.-]*:\/\/[^\s"'<>)\]\\`]+/gi) ?? [];
  const relative = text.match(/["'`]\/\/[a-z0-9-]+\.[a-z0-9.-]+[^\s"'`]*/gi) ?? [];
  return [...withScheme, ...relative.map((url) => url.slice(1))];
}

const sha256Base64 = (text: string) => createHash("sha256").update(text).digest("base64");

/** Checks the built HTML (structure, URLs, CSP) and the _headers file beside it. */
export function checkBuilt(html: string, headers: string): Finding[] {
  const findings: Finding[] = [];
  const add = (message: string) => findings.push({ where: "dist/crypt.html", message });

  for (const url of new Set(findUrls(html))) {
    if (!urlAllowed(url)) add(`unexpected URL ${url}`);
  }

  const script = html.match(/<script>([\s\S]*)<\/script>/)?.[1] ?? "";
  const style = html.match(/<style>([\s\S]*?)<\/style>/)?.[1] ?? "";
  const structure = html.replace(script, "").replace(style, "");
  for (const [pattern, what] of [
    [/<script[^>]*\ssrc=/i, "external <script src>"],
    [
      /<link[^>]*rel=["']?(stylesheet|preload|prefetch|modulepreload|preconnect|dns-prefetch)/i,
      "external <link>",
    ],
    [
      /<(img|iframe|embed|object|audio|video|source|form)\b[^>]*\s(src|action)=["']?(https?:)?\/\//i,
      "external element source",
    ],
    [/<meta[^>]*http-equiv=["']?refresh/i, "meta refresh"],
    [/<base\b/i, "<base>"],
  ] as const) {
    if (pattern.test(structure)) add(what);
  }
  if (/@import/i.test(style)) add("CSS @import");

  findings.push(...scanBundle(script));

  const csp =
    html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/)?.[1] ?? "";
  if (csp === "") add("no Content-Security-Policy meta tag");
  const directive = (name: string) =>
    csp.split("; ").find((part) => part.startsWith(`${name} `)) ?? "";
  for (const [name, value] of [
    ["default-src", "'none'"],
    ["connect-src", "'none'"],
    ["img-src", "data:"],
    ["form-action", "'none'"],
    ["frame-src", "'none'"],
    ["object-src", "'none'"],
    ["worker-src", "'none'"],
    ["base-uri", "'none'"],
    ["media-src", "'none'"],
    ["manifest-src", "'none'"],
  ] as const) {
    if (directive(name) !== `${name} ${value}`) {
      add(`CSP: ${name} must be exactly ${value}, got "${directive(name)}"`);
    }
  }
  if (/unsafe-|\*/.test(csp)) add("CSP contains 'unsafe-*' or a wildcard");
  const KNOWN = new Set([
    "default-src",
    "script-src",
    "style-src",
    "img-src",
    "connect-src",
    "form-action",
    "base-uri",
    "object-src",
    "frame-src",
    "worker-src",
    "manifest-src",
    "media-src",
  ]);
  for (const part of csp.split("; ")) {
    const name = part.split(" ")[0] ?? "";
    if (!KNOWN.has(name)) add(`CSP has a directive this audit does not know: "${part}"`);
  }
  if (directive("script-src") !== `script-src 'sha256-${sha256Base64(script)}'`) {
    add("CSP: script-src hash does not match the inlined script");
  }
  if (directive("style-src") !== `style-src 'sha256-${sha256Base64(style)}'`) {
    add("CSP: style-src hash does not match the inlined style");
  }

  const headerPolicies = headers.match(/^\s*Content-Security-Policy:.*$/gm) ?? [];
  if (
    headerPolicies.length !== 1 ||
    headerPolicies[0]?.trim() !== `Content-Security-Policy: ${csp}; frame-ancestors 'none'`
  ) {
    findings.push({
      where: "dist/_headers",
      message: "exactly one CSP header, equal to the page's plus frame-ancestors",
    });
  }
  return findings;
}
