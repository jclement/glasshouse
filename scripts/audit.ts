// Static proof that nothing in the source or the built file can reach the network.
//
// This is the machine-checkable half of the "no phoning home" claim (the other half is the
// browser enforcing the Content-Security-Policy, which tests/e2e proves with a real browser).
// It fails on:
//   - any network-capable API in src/ outside the one file that deliberately probes the policy;
//   - any URL in the built file that is not on the short allowlist below;
//   - a Content-Security-Policy that is missing, loosened, or whose hashes do not match the file;
//   - any external script, stylesheet, image, font or import reference in the built HTML.
//
// Run it after `mise run build`. It reads dist/crypt.html and the source tree.

import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";

const ROOT = resolve(import.meta.dir, "..");
const failures: string[] = [];
const fail = (message: string) => failures.push(message);

// ---- 1. source scan ----

/** APIs that can send or fetch data. Matching code outside ALLOWED_FILES fails the audit. */
const NETWORK_PATTERNS: Array<[RegExp, string]> = [
  [/\bfetch\s*\(/, "fetch()"],
  [/\bXMLHttpRequest\b/, "XMLHttpRequest"],
  [/\bWebSocket\b/, "WebSocket"],
  [/\bEventSource\b/, "EventSource"],
  [/\bsendBeacon\b/, "sendBeacon"],
  [/\bnew\s+Image\b/, "new Image()"],
  [/\bimportScripts\b/, "importScripts"],
  [/\bserviceWorker\b/, "serviceWorker"],
  [/\bimport\s*\(/, "dynamic import()"],
  [/\beval\s*\(/, "eval()"],
  [/\bnew\s+Function\b/, "new Function()"],
  [/\bRTCPeerConnection\b/, "RTCPeerConnection"],
  [/\bBroadcastChannel\b/, "BroadcastChannel"],
  [/\bnavigator\.(connection|geolocation)\b/, "navigator.connection/geolocation"],
];

/** The only source file allowed to touch the network APIs: it tries to, to prove they are blocked. */
const PROBE_FILE = "src/ui/selfcheck.ts";

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? walk(path) : [path];
  });
}

/** Removes comments so prose that mentions an API is not mistaken for a call. */
function stripComments(code: string): string {
  return code.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");
}

for (const file of walk(join(ROOT, "src")).filter((path) => /\.(ts|html|css)$/.test(path))) {
  const rel = relative(ROOT, file);
  const code = stripComments(readFileSync(file, "utf8"));
  for (const [pattern, name] of NETWORK_PATTERNS) {
    if (!pattern.test(code)) continue;
    const isProbe = rel === PROBE_FILE && (name === "fetch()" || name === "new Image()");
    if (!isProbe) fail(`${rel}: uses ${name}`);
  }
}

// ---- 2. built file ----

const built = join(ROOT, "dist/crypt.html");
let html = "";
try {
  html = readFileSync(built, "utf8");
} catch {
  fail("dist/crypt.html does not exist: run `mise run build` first.");
}

/**
 * Every URL allowed to appear in the shipped file, and why. A new URL in a dependency update
 * fails the audit until a human reads it and adds it here.
 */
const ALLOWED_URLS = new Map<string, string>([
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
  ["https://github.com/paulmillr/noble-hashes", "licence header of @noble/hashes"],
  ["https://github.com/paulmillr/noble-ciphers", "licence header of @noble/ciphers"],
  ["https://github.com/cozmo/jsQR", "licence header of jsQR"],
]);

if (html !== "") {
  const urls = new Set(html.match(/https?:\/\/[^\s"'<>)\]\\`]+/g) ?? []);
  for (const url of urls) {
    const trimmed = url.replace(/[.,;:]+$/, "");
    const allowed = [...ALLOWED_URLS.keys()].some(
      (prefix) => trimmed === prefix || trimmed.startsWith(prefix),
    );
    if (!allowed) fail(`dist/crypt.html: unexpected URL ${trimmed}`);
  }

  // No external resource of any kind in the document structure.
  const structure = html
    .replace(/<script>[\s\S]*<\/script>/, "<script></script>")
    .replace(/<style>[\s\S]*?<\/style>/, "<style></style>");
  for (const [pattern, what] of [
    [/<script[^>]*\ssrc=/i, "external <script src>"],
    [
      /<link[^>]*rel=["']?(stylesheet|preload|prefetch|modulepreload|preconnect|dns-prefetch)/i,
      "external <link>",
    ],
    [
      /<(img|iframe|embed|object|audio|video|source|form)\b[^>]*\s(src|action)=["']?https?:/i,
      "external element source",
    ],
    [/@import/i, "CSS @import"],
  ] as const) {
    if (
      pattern.test(structure) ||
      (what === "CSS @import" && pattern.test(html.match(/<style>([\s\S]*?)<\/style>/)?.[1] ?? ""))
    ) {
      fail(`dist/crypt.html: ${what}`);
    }
  }

  // The network APIs in the bundle: dependencies included. Exactly the probe's calls may remain.
  const script = html.match(/<script>([\s\S]*)<\/script>/)?.[1] ?? "";
  const bundleCode = stripComments(script);
  const expectedCounts: Record<string, number> = { "fetch()": 1, "new Image()": 1 };
  for (const [pattern, name] of NETWORK_PATTERNS) {
    const count = (bundleCode.match(new RegExp(pattern.source, "g")) ?? []).length;
    if (count !== (expectedCounts[name] ?? 0)) {
      fail(`bundle: ${name} appears ${count} time(s), expected ${expectedCounts[name] ?? 0}`);
    }
  }

  // ---- 3. CSP ----
  const cspMatch = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/);
  const csp = cspMatch?.[1] ?? "";
  if (csp === "") fail("dist/crypt.html: no Content-Security-Policy meta tag");
  const directive = (name: string) =>
    csp.split("; ").find((part) => part.startsWith(`${name} `)) ?? "";
  const mustBe = (name: string, value: string) => {
    if (directive(name) !== `${name} ${value}`)
      fail(`CSP: ${name} must be exactly ${value}, got "${directive(name)}"`);
  };
  mustBe("default-src", "'none'");
  mustBe("connect-src", "'none'");
  mustBe("img-src", "data:");
  mustBe("form-action", "'none'");
  mustBe("frame-src", "'none'");
  mustBe("object-src", "'none'");
  mustBe("worker-src", "'none'");
  mustBe("base-uri", "'none'");
  if (/unsafe-|\*/.test(csp)) fail("CSP contains 'unsafe-*' or a wildcard");
  const b64 = (text: string) => createHash("sha256").update(text).digest("base64");
  const style = html.match(/<style>([\s\S]*?)<\/style>/)?.[1] ?? "";
  if (directive("script-src") !== `script-src 'sha256-${b64(script)}'`)
    fail("CSP: script-src hash does not match the inlined script");
  if (directive("style-src") !== `style-src 'sha256-${b64(style)}'`)
    fail("CSP: style-src hash does not match the inlined style");

  // The shipped headers must carry the same policy as the meta tag.
  const headers = readFileSync(join(ROOT, "dist/_headers"), "utf8");
  if (!headers.includes(`Content-Security-Policy: ${csp}; frame-ancestors 'none'`))
    fail("dist/_headers: CSP differs from the page's CSP");
}

if (failures.length > 0) {
  console.error("AUDIT FAILED");
  for (const message of failures) console.error(`  - ${message}`);
  process.exit(1);
}
console.log(
  "audit passed: no network APIs outside the probe, only allowlisted URLs, CSP intact and matching the file",
);
