// Browser tests against the built dist/crypt.html, opened from disk exactly as a person would open
// a saved copy. They prove the claims that matter: no network, a printed sheet round-trips back
// to the secret by QR and by typing, and the passphrase split works end to end.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import type { Browser, Page } from "playwright-core";
import {
  APP_URL,
  confirmPassphrase,
  decodeQrFromPng,
  encryptViaUi,
  extractLines,
  launch,
  localLink,
  pdfRawText,
  pdfText,
  pdfToPngs,
  saveDownload,
  tempDir,
} from "./helpers.ts";

let browser: Browser;
const dir = tempDir();

beforeAll(async () => {
  browser = await launch();
});
afterAll(async () => {
  await browser.close();
});

interface Traffic {
  /** Every URL the page asked for. */
  requests: string[];
  /** URLs that got any response from a server. */
  responded: string[];
  /** URLs the browser refused, with the reason it gave (Chrome reports CSP blocks as "csp"). */
  refused: Map<string, string>;
}

/**
 * Anything the page asked for that is not local, and was not stopped by the CSP before sending.
 * Chrome announces a CSP-blocked image request (and then fails it), so "no request events" would
 * be the wrong test; the right one is "nothing non-local was allowed to go out or come back".
 */
function escapedRequests(traffic: Traffic): string[] {
  const local = (url: string) =>
    url.startsWith("file:") || url.startsWith("data:") || url.startsWith("blob:");
  return traffic.requests.filter(
    (url) => !local(url) && (traffic.responded.includes(url) || traffic.refused.get(url) !== "csp"),
  );
}

async function openApp(
  url = APP_URL,
): Promise<{ page: Page; traffic: Traffic; problems: string[] }> {
  const page = await browser.newPage({ viewport: { width: 1280, height: 1000 } });
  const traffic: Traffic = { requests: [], responded: [], refused: new Map() };
  const problems: string[] = [];
  page.on("request", (request) => traffic.requests.push(request.url()));
  page.on("response", (response) => traffic.responded.push(response.url()));
  page.on("requestfailed", (request) =>
    traffic.refused.set(request.url(), request.failure()?.errorText ?? ""),
  );
  page.on("pageerror", (error) => problems.push(`pageerror: ${error.message}`));
  page.on("console", (message) => {
    if (message.type() === "error") problems.push(`console: ${message.text()}`);
  });
  await page.goto(url);
  return { page, traffic, problems };
}

async function decryptViaUi(page: Page, passphraseWords: string[] | null): Promise<string> {
  if (passphraseWords)
    await page.getByPlaceholder("The passphrase words").fill(passphraseWords.join(" "));
  await page.getByRole("button", { name: "Decrypt", exact: true }).click();
  await page.locator("pre.secret").waitFor({ timeout: 120_000 });
  return (await page.locator("pre.secret").textContent()) ?? "";
}

describe("no network", () => {
  test("loading and using the page makes no requests, and the browser proves it is sandboxed", async () => {
    const { page, traffic, problems } = await openApp();
    await page.waitForFunction(
      () => document.querySelector(".pill")?.textContent === "network blocked",
      null,
      { timeout: 10_000 },
    );
    await page.getByRole("tab", { name: "Verify" }).click();
    const verify = (await page.locator("#panel-verify").textContent()) ?? "";
    expect(verify).toContain("The browser is blocking all network access");
    expect(verify).toContain("fetch request to an outside host was refused");
    expect(verify).toContain("image load from an outside host was refused");
    expect(escapedRequests(traffic)).toEqual([]);
    // The probe really did try, and the browser said why it was stopped.
    expect(traffic.refused.get("https://probe.invalid/pixel.png")).toBe("csp");
    expect(
      problems.filter(
        (problem) =>
          !problem.includes("Content Security Policy") &&
          !problem.includes("Content-Security-Policy"),
      ),
    ).toEqual([]);
    await page.close();
  });

  test("in-browser self-tests all pass", async () => {
    const { page } = await openApp();
    await page.getByRole("tab", { name: "Verify" }).click();
    await page.getByRole("button", { name: "Run self-tests in this browser" }).click();
    await page.locator("li.pass").first().waitFor({ timeout: 30_000 });
    await page.waitForFunction(
      () => document.querySelectorAll("#panel-verify li.pass, #panel-verify li.fail").length >= 6,
    );
    expect(await page.locator("#panel-verify li.fail").count()).toBe(0);
    await page.close();
  });
});

describe("a sheet on paper", () => {
  const secret =
    "Router admin: hunter2-ß-π\nNAS recovery key: 7K4Q-ZZ19-AB05\nSafe combo: 12-34-56";

  test("encrypt, verify the passphrase, download the PDF, scan its QR, and read the secret back", async () => {
    const { page, traffic } = await openApp();
    const { words, fingerprint } = await encryptViaUi(page, { secret, label: "Home safe" });
    expect(words.length).toBe(8);

    // PDF and print are locked until the passphrase copy is verified.
    expect(await page.getByRole("button", { name: "Download sheet PDF" }).isDisabled()).toBe(true);
    await page
      .getByPlaceholder("Type the words back, in order")
      .fill(`${words.slice(0, 7).join(" ")} abacus`);
    await page.getByRole("button", { name: "Check my copy" }).click();
    await page.getByText("That does not match").waitFor();
    await confirmPassphrase(page, words);

    const pdf = await saveDownload(page, "Download sheet PDF", dir);
    expect(readFileSync(pdf).subarray(0, 9).toString("latin1")).toBe("%PDF-1.4\n");
    const text = await pdfText(pdf);
    expect(text).toContain("BREAK-GLASS SHEET");
    expect(text).toContain("Home safe");
    expect(text).toContain(fingerprint);
    expect(text).toContain("FORMAT SPECIFICATION");
    for (const word of words) expect(text.toLowerCase()).not.toContain(` ${word} `); // passphrase never printed

    // Scan the printed QR (from rasterized pixels) and open it on a fresh page, as a phone would.
    const [png] = await pdfToPngs(pdf, dir);
    const link = await decryptQr(png as string);
    const { page: restored } = await openApp(localLink(link));
    expect(await restored.locator(".notice-ok").first().textContent()).toContain(fingerprint);
    expect(await decryptViaUi(restored, words)).toBe(secret);

    // The same sheet restored by typing its printed lines, with a differently written passphrase.
    const { page: typed } = await openApp();
    await typed.getByRole("tab", { name: "Decrypt" }).click();
    await typed
      .getByPlaceholder(/Paste the link/)
      .fill(extractLines(await pdfRawText(pdf)).join("\n"));
    await typed.getByRole("button", { name: "Add", exact: true }).click();
    await typed.locator(".notice-ok").first().waitFor();
    await typed
      .getByPlaceholder("The passphrase words")
      .fill(words.map((w) => w.toUpperCase()).join("-"));
    await typed.getByRole("button", { name: "Decrypt", exact: true }).click();
    await typed.locator("pre.secret").waitFor({ timeout: 120_000 });
    expect(await typed.locator("pre.secret").textContent()).toBe(secret);

    expect(escapedRequests(traffic)).toEqual([]);
    await Promise.all([page.close(), restored.close(), typed.close()]);
  }, 300_000);

  async function decryptQr(png: string): Promise<string> {
    const link = await decodeQrFromPng(browser, png);
    if (!link) throw new Error(`no QR code decoded from ${png}`);
    return link;
  }

  test("a typo in a typed line is named, not reported as a wrong passphrase", async () => {
    const { page } = await openApp();
    await encryptViaUi(page, { secret: "typo test ".repeat(30) });
    const text = await page
      .locator("#panel-encrypt svg.paper")
      .first()
      .evaluate((svg) => [...svg.querySelectorAll("text")].map((t) => t.textContent).join("\n"));
    const lines = extractLines(text);
    expect(lines.length).toBeGreaterThan(2);
    const damaged = [...lines];
    damaged[1] = (damaged[1] ?? "").replace(
      /^(\d{2}\s+)(\w)/,
      (_m, a: string, c: string) => a + (c === "7" ? "8" : "7"),
    );
    await page.getByRole("tab", { name: "Decrypt" }).click();
    await page.getByPlaceholder(/Paste the link/).fill(damaged.join("\n"));
    await page.getByRole("button", { name: "Add", exact: true }).click();
    await page.getByText("Line 02 has a typo").waitFor();
    expect(await page.getByRole("button", { name: "Decrypt", exact: true }).isDisabled()).toBe(
      true,
    );
    await page.close();
  }, 120_000);
});

describe("physical dice", () => {
  test("typed rolls become exactly the published words, and still round-trip", async () => {
    const { page } = await openApp();
    // 11111=abacus 11112=abdomen 11113=abdominal 11114=abide 11115=abiding 11116=ability 11121=ablaze 11122=able
    const { words } = await encryptViaUi(page, {
      secret: "dice secret",
      dice: "11111 11112 11113 11114 11115 11116 11121 11122",
    });
    expect(words).toEqual([
      "abacus",
      "abdomen",
      "abdominal",
      "abide",
      "abiding",
      "ability",
      "ablaze",
      "able",
    ]);
    await confirmPassphrase(page, words);
    await page.close();
  }, 180_000);

  test("a malformed roll is refused before any work is done", async () => {
    const { page } = await openApp();
    await page.getByLabel("Text to protect").fill("x");
    await page.getByLabel("Where the words come from").selectOption("dice");
    await page.getByLabel("Dice rolls").fill("11111 11117 11113 11114 11115 11116");
    await page.getByRole("button", { name: "Encrypt", exact: true }).click();
    await page.getByText(/must be five dice/).waitFor();
    await page.close();
  });
});

describe("split passphrase", () => {
  test("2 of 3 shares: cards print, any two rebuild the passphrase, one is not enough", async () => {
    const secret = "shared secret: 99-ALPHA-ZULU";
    const { page } = await openApp();
    const { words, fingerprint } = await encryptViaUi(page, {
      secret,
      handling: "shares",
      threshold: 2,
      total: 3,
    });
    await confirmPassphrase(page, words);

    const sheetPdf = await saveDownload(page, "Download sheet PDF", dir);
    const sharesPdf = await saveDownload(page, "Download all 3 share cards (PDF)", dir);
    const sharesText = await pdfText(sharesPdf);
    expect(sharesText).toContain("SHARE 1 OF 3");
    expect(sharesText).toContain("SHARE 3 OF 3");
    expect(sharesText).toContain(`belongs to sheet ${fingerprint}`);
    for (const word of words) expect(sharesText.toLowerCase()).not.toContain(` ${word} `);

    const sheetLink = (await decodeQrFromPng(
      browser,
      (
        await pdfToPngs(sheetPdf, dir)
      )[0] as string,
    )) as string;
    const shareLinks: string[] = [];
    for (const png of await pdfToPngs(sharesPdf, dir)) {
      shareLinks.push((await decodeQrFromPng(browser, png)) as string);
    }
    expect(shareLinks.length).toBe(3);
    expect(new Set(shareLinks).size).toBe(3);

    // Open from the sheet's QR, add shares 3 and 1 by link.
    const { page: restore } = await openApp(localLink(sheetLink));
    await restore.getByPlaceholder(/Paste the link/).fill(shareLinks[2] as string);
    await restore.getByRole("button", { name: "Add", exact: true }).click();
    await restore.getByText(/1 of 2 needed/).waitFor();
    expect(await restore.getByRole("button", { name: "Decrypt", exact: true }).isDisabled()).toBe(
      true,
    );
    await restore.getByPlaceholder(/Paste the link/).fill(shareLinks[0] as string);
    await restore.getByRole("button", { name: "Add", exact: true }).click();
    await restore.getByText("Shares 1, 3: passphrase rebuilt.").waitFor();
    expect(await decryptViaUi(restore, null)).toBe(secret);

    await Promise.all([page.close(), restore.close()]);
  }, 300_000);
});

describe("viewport", () => {
  test("no horizontal scroll at phone width on every tab", async () => {
    const page = await browser.newPage({ viewport: { width: 375, height: 800 } });
    await page.goto(APP_URL);
    for (const tab of ["Encrypt", "Decrypt", "Verify"]) {
      await page.getByRole("tab", { name: tab }).click();
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      expect({ tab, overflow }).toEqual({ tab, overflow: 0 });
    }
    await page.close();
  });
});
