// Builds the whole app into ONE self-contained HTML file, plus the files that ship beside it.
//
//   dist/crypt.html   the app: HTML + CSS + JS inlined, no external references of any kind
//   dist/index.html   byte-identical copy, served at the site root
//   dist/SHA256SUMS   hashes of the two files above, published with each release
//   dist/_headers     Cloudflare response headers (the same CSP, plus frame and referrer rules)
//
// Verifiability depends on this build being deterministic: no timestamps, no absolute paths, a
// pinned toolchain and lockfile. `mise run repro` builds twice and fails unless the bytes match.
//
// The Content-Security-Policy is computed here from the exact text of the inlined script and
// style, so the browser will run those bytes and nothing else, and forbids every network request.

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import * as esbuild from "esbuild";

const ROOT = resolve(import.meta.dir, "..");

export interface BuildOptions {
  /** Output directory; defaults to ./dist. */
  outDir?: string;
  /** Fail if the working tree has uncommitted changes (used when deploying). */
  requireClean?: boolean;
}

export interface BuildResult {
  outDir: string;
  html: string;
  sha256: string;
  csp: string;
  version: string;
  commit: string;
}

const sha256Hex = (text: string) => createHash("sha256").update(text).digest("hex");
const sha256Base64 = (text: string) => createHash("sha256").update(text).digest("base64");

/** Runs git and returns trimmed stdout, or null if the command fails (no git, no commits). */
async function git(...args: string[]): Promise<string | null> {
  const proc = Bun.spawn(["git", ...args], {
    cwd: ROOT,
    env: process.env,
    stdout: "pipe",
    stderr: "pipe",
  });
  const out = await new Response(proc.stdout).text();
  return (await proc.exited) === 0 ? out.trim() : null;
}

/** The commit this build is of, with "-dirty" when the tree has uncommitted changes. */
async function currentCommit(requireClean: boolean): Promise<string> {
  const override = process.env.CRYPT_COMMIT;
  if (override) return override;
  const head = await git("rev-parse", "HEAD");
  const status = await git("status", "--porcelain");
  // Unknown is not clean: a build nobody can identify cannot be rebuilt from its commit.
  if (requireClean && (head === null || status === null)) {
    throw new Error("Git cannot say which commit this is, so the build cannot be matched to one.");
  }
  if (requireClean && status !== "") {
    throw new Error(
      "The working tree has uncommitted changes; commit first so the build matches a commit.",
    );
  }
  const commit = head ?? "uncommitted";
  return status ? `${commit}-dirty` : commit;
}

function contentSecurityPolicy(scriptHash: string, styleHash: string): string {
  return [
    "default-src 'none'",
    `script-src 'sha256-${scriptHash}'`,
    `style-src 'sha256-${styleHash}'`,
    "img-src data:",
    "connect-src 'none'",
    "form-action 'none'",
    "base-uri 'none'",
    "object-src 'none'",
    "frame-src 'none'",
    "worker-src 'none'",
    "manifest-src 'none'",
    "media-src 'none'",
  ].join("; ");
}

export async function build(options: BuildOptions = {}): Promise<BuildResult> {
  const outDir = resolve(options.outDir ?? join(ROOT, "dist"));
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { version: string };
  const commit = await currentCommit(options.requireClean ?? false);
  const site = process.env.CRYPT_SITE || "https://crypt.owg.me/";
  const repo = "https://github.com/jclement/glasshouse";

  const bundle = await esbuild.build({
    // absWorkingDir keeps the (unminified) bundle's relative path comments identical wherever the
    // build is started from; without it the bytes, and so the hash, depend on the current directory.
    absWorkingDir: ROOT,
    entryPoints: [join(ROOT, "src/main.ts")],
    bundle: true,
    write: false,
    format: "iife",
    platform: "browser",
    target: "es2022",
    // Not minified on purpose: a reader auditing the shipped file should be able to read it.
    minify: false,
    legalComments: "inline",
    // The bundler drops most dependency licence comments; MIT and Apache-2.0 require the notice
    // to travel with the code, so state them once at the top of the shipped file.
    banner: { js: readFileSync(join(ROOT, "scripts/banner.txt"), "utf8") },
    charset: "ascii",
    loader: { ".txt": "text" },
    logLevel: "silent",
    define: {
      __CRYPT_VERSION__: JSON.stringify(pkg.version),
      __CRYPT_COMMIT__: JSON.stringify(commit),
      __CRYPT_SITE__: JSON.stringify(site),
      __CRYPT_REPO__: JSON.stringify(repo),
    },
  });
  const script = bundle.outputFiles[0]?.text ?? "";
  if (script === "") throw new Error("esbuild produced no output.");
  // These would end the inline script early or change how the HTML parser reads it.
  for (const forbidden of ["</script", "<!--"]) {
    if (script.toLowerCase().includes(forbidden)) {
      throw new Error(`The bundled script contains "${forbidden}", which is unsafe to inline.`);
    }
  }

  const style = readFileSync(join(ROOT, "src/style.css"), "utf8");
  if (style.toLowerCase().includes("</style")) {
    throw new Error('The stylesheet contains "</style", which is unsafe to inline.');
  }
  const template = readFileSync(join(ROOT, "src/app.html"), "utf8");
  const csp = contentSecurityPolicy(sha256Base64(script), sha256Base64(style));

  // Replacement functions (not strings) so "$&"-style sequences in the script are not expanded.
  const html = template
    .replace("<!--CSP-->", () => `<meta http-equiv="Content-Security-Policy" content="${csp}">`)
    .replace("<!--CSS-->", () => style)
    .replace("<!--JS-->", () => script);

  const hash = sha256Hex(html);
  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, "crypt.html"), html);
  writeFileSync(join(outDir, "index.html"), html);
  writeFileSync(join(outDir, "SHA256SUMS"), `${hash}  crypt.html\n${hash}  index.html\n`);
  writeFileSync(
    join(outDir, "_headers"),
    [
      "/*",
      `  Content-Security-Policy: ${csp}; frame-ancestors 'none'`,
      "  X-Content-Type-Options: nosniff",
      "  X-Frame-Options: DENY",
      "  Referrer-Policy: no-referrer",
      "  Permissions-Policy: camera=(self), microphone=(), geolocation=(), payment=(), usb=(), bluetooth=()",
      "  Cross-Origin-Opener-Policy: same-origin",
      // no-transform asks Cloudflare not to rewrite the page (e.g. auto-injecting its analytics
      // beacon): the served bytes must be exactly the file whose hash is published.
      "  Cache-Control: no-transform, public, max-age=0, must-revalidate",
      "",
    ].join("\n"),
  );
  return { outDir, html, sha256: hash, csp, version: pkg.version, commit };
}

if (import.meta.main) {
  const result = await build({
    outDir: process.env.CRYPT_OUT,
    requireClean: process.env.CRYPT_REQUIRE_CLEAN === "1",
  });
  console.log(`built v${result.version} (${result.commit.slice(0, 12)})`);
  console.log(`  ${result.outDir}/crypt.html  ${(result.html.length / 1024).toFixed(0)} KiB`);
  console.log(`  sha256 ${result.sha256}`);
}
