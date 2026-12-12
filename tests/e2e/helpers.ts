// Shared helpers for the browser tests: launching Chromium, driving the UI, and the "physical
// world" steps (PDF to pixels to QR) that prove a printed sheet can really be read back.

import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { type Browser, chromium, type Page } from "playwright-core";

export const ROOT = resolve(import.meta.dir, "../..");
export const APP_URL = `file://${join(ROOT, "dist/crypt.html")}`;
export const SITE = "https://crypt.owg.me/";

/** Finds a Chromium: $CRYPT_CHROMIUM, else the newest in Playwright's cache, else its default. */
function chromiumPath(): string | undefined {
  if (process.env.CRYPT_CHROMIUM) return process.env.CRYPT_CHROMIUM;
  const cache = join(homedir(), "Library/Caches/ms-playwright");
  if (!existsSync(cache)) return undefined;
  const newest = readdirSync(cache)
    .filter((name) => /^chromium-\d+$/.test(name))
    .sort((a, b) => Number(b.split("-")[1]) - Number(a.split("-")[1]))[0];
  if (!newest) return undefined;
  const path = join(
    cache,
    newest,
    "chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
  );
  return existsSync(path) ? path : undefined;
}

export async function launch(): Promise<Browser> {
  return chromium.launch({ headless: true, executablePath: chromiumPath() });
}

export function tempDir(): string {
  const base = join(tmpdir(), "crypt-e2e");
  mkdirSync(base, { recursive: true });
  return mkdtempSync(join(base, "run-"));
}

export interface EncryptOptions {
  secret: string;
  label?: string;
  handling?: "separate" | "handwrite" | "shares";
  threshold?: number;
  total?: number;
  dice?: string;
  paper?: "letter" | "a4";
}

export interface Encrypted {
  words: string[];
  fingerprint: string;
}

/** Fills the Encrypt form, runs it, and returns the passphrase words shown. */
export async function encryptViaUi(page: Page, options: EncryptOptions): Promise<Encrypted> {
  await page.getByLabel("Text to protect").fill(options.secret);
  if (options.label) await page.getByLabel("Label for the sheet").fill(options.label);
  if (options.handling === "handwrite")
    await page.getByLabel("What to do with it").selectOption("handwrite");
  if (options.handling === "shares") {
    await page.getByLabel("What to do with it").selectOption("shares");
    await page.getByLabel("Total shares").selectOption(String(options.total ?? 3));
    await page.getByLabel("Shares needed").selectOption(String(options.threshold ?? 2));
  }
  if (options.paper) await page.getByLabel("Paper", { exact: true }).selectOption(options.paper);
  if (options.dice) {
    await page.getByLabel("Where the words come from").selectOption("dice");
    await page.getByLabel("Dice rolls").fill(options.dice);
  }
  await page.getByRole("button", { name: "Encrypt", exact: true }).click();
  await page.locator(".words li").first().waitFor({ timeout: 120_000 });
  const words = (await page.locator(".words li span").allTextContents()).map((word) => word.trim());
  const hint = (await page.locator("p.hint", { hasText: "Sheet id" }).textContent()) ?? "";
  return { words, fingerprint: /Sheet id ([0-9A-F]{4}-[0-9A-F]{4})/.exec(hint)?.[1] ?? "" };
}

/** Expands the optional "check my copy" section (idempotent). */
export async function openCopyCheck(page: Page): Promise<void> {
  await page.locator("details.optional").evaluate((element) => {
    (element as HTMLDetailsElement).open = true;
  });
}

/** Types the passphrase into the confirmation box and waits for the verified message. */
export async function confirmPassphrase(page: Page, words: string[]): Promise<void> {
  await openCopyCheck(page);
  await page.getByPlaceholder("Type the words back, in order").fill(words.join(" "));
  await page.getByRole("button", { name: "Check my copy" }).click();
  await page.getByText("Verified: the sheet opens").waitFor({ timeout: 120_000 });
}

/** Clicks a download button and saves the file. */
export async function saveDownload(page: Page, buttonName: string, dir: string): Promise<string> {
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: buttonName }).click(),
  ]);
  const path = join(dir, download.suggestedFilename());
  await download.saveAs(path);
  return path;
}

async function run(command: string[]): Promise<string> {
  const proc = Bun.spawn(command, { stdout: "pipe", stderr: "pipe" });
  const [out, err] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
  ]);
  if ((await proc.exited) !== 0) throw new Error(`${command.join(" ")} failed: ${err}`);
  return out;
}

/** Text of a PDF, as a person copying from it would see it. */
export async function pdfText(path: string): Promise<string> {
  return run(["pdftotext", "-layout", path, "-"]);
}

/** Text of a PDF in drawing order, one printed line per row (layout mode pads columns unpredictably). */
export async function pdfRawText(path: string): Promise<string> {
  return run(["pdftotext", "-raw", path, "-"]);
}

/** Rasterizes every page of a PDF to PNG at 200 dpi (what a camera or scanner would see). */
export async function pdfToPngs(path: string, dir: string): Promise<string[]> {
  const prefix = join(dir, `page-${Math.random().toString(36).slice(2, 8)}`);
  await run(["pdftoppm", "-r", "200", "-png", path, prefix]);
  return readdirSync(dir)
    .filter((name) => name.startsWith(prefix.split("/").pop() ?? ""))
    .sort()
    .map((name) => join(dir, name));
}

/** Decodes the QR code in a PNG using jsQR in a blank browser page (no policy, no app). */
export async function decodeQrFromPng(browser: Browser, png: string): Promise<string | null> {
  const page = await browser.newPage();
  try {
    await page.goto("about:blank");
    await page.addScriptTag({ path: join(ROOT, "node_modules/jsqr/dist/jsQR.js") });
    const base64 = readFileSync(png).toString("base64");
    return await page.evaluate(async (data) => {
      const image = new Image();
      image.src = `data:image/png;base64,${data}`;
      await image.decode();
      const canvas = document.createElement("canvas");
      canvas.width = image.width;
      canvas.height = image.height;
      const context = canvas.getContext("2d");
      if (!context) return null;
      context.drawImage(image, 0, 0);
      const pixels = context.getImageData(0, 0, canvas.width, canvas.height);
      const found = (
        window as unknown as {
          jsQR: (d: Uint8ClampedArray, w: number, h: number) => { data: string } | null;
        }
      ).jsQR(pixels.data, pixels.width, pixels.height);
      return found ? found.data : null;
    }, base64);
  } finally {
    await page.close();
  }
}

/** Turns the link a QR code carries into a link to the locally built app. */
export function localLink(link: string): string {
  if (!link.startsWith(`${SITE}#`)) throw new Error(`unexpected QR content: ${link.slice(0, 40)}`);
  return `${APP_URL}#${link.slice(SITE.length + 1)}`;
}

/**
 * The numbered ciphertext lines ("01  ABCD ... XY"; pdftotext collapses the double spaces, SVG text keeps them) in raw PDF text, in line order. Pass the
 * output of pdfRawText, where each printed line is its own row.
 */
export function extractLines(text: string): string[] {
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => /^\d{2,3}\/\d{2,3} +([0-9A-Z]{1,4} +){1,6}[0-9A-Z]{2}$/.test(line))
    .sort((a, b) => Number.parseInt(a, 10) - Number.parseInt(b, 10));
}

/**
 * True if the text contains any two consecutive passphrase words, in order. Single words are not
 * checked: ordinary words ("copy", "camera") also appear in the sheet's instructions, and a
 * pair is what a leaked passphrase would actually look like.
 */
export function leaksPassphrase(text: string, words: string[]): boolean {
  const flat = text.toLowerCase().replace(/\s+/g, " ");
  return words.slice(1).some((word, i) => flat.includes(`${words[i]} ${word}`));
}

export interface WordBox {
  text: string;
  xMin: number;
  yMin: number;
  xMax: number;
  yMax: number;
}

/** Every word on every page of a PDF with its bounding box, from poppler's own text layout. */
export async function wordBoxes(path: string): Promise<WordBox[][]> {
  const html = await run(["pdftotext", "-bbox", path, "-"]);
  const pages = html.split(/<page /).slice(1);
  return pages.map((page) =>
    [
      ...page.matchAll(
        /<word xMin="([\d.]+)" yMin="([\d.]+)" xMax="([\d.]+)" yMax="([\d.]+)">([^<]*)<\/word>/g,
      ),
    ].map((m) => ({
      xMin: Number(m[1]),
      yMin: Number(m[2]),
      xMax: Number(m[3]),
      yMax: Number(m[4]),
      text: m[5] ?? "",
    })),
  );
}

/**
 * Pairs of words whose boxes overlap by more than a sliver. Run on the real PDF, so it uses the
 * real font metrics, which no estimate in the layout code can; it catches text colliding with
 * other text (a title over its subtitle, the footer over the spec) whatever the cause.
 */
export function overlappingWords(pages: WordBox[][]): string[] {
  const clashes: string[] = [];
  pages.forEach((words, pageIndex) => {
    for (let i = 0; i < words.length; i++) {
      for (let j = i + 1; j < words.length; j++) {
        const a = words[i] as WordBox;
        const b = words[j] as WordBox;
        const overlapX = Math.min(a.xMax, b.xMax) - Math.max(a.xMin, b.xMin);
        const overlapY = Math.min(a.yMax, b.yMax) - Math.max(a.yMin, b.yMin);
        if (overlapX > 1 && overlapY > 1) {
          clashes.push(`page ${pageIndex + 1}: "${a.text}" overlaps "${b.text}"`);
        }
      }
    }
  });
  return clashes;
}
