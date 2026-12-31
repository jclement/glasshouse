// Browser tests against the built dist/crypt.html, opened from disk exactly as a person would open
// a saved copy. They prove the claims that matter: no network, a printed sheet round-trips back
// to the secret by QR and by typing, and the passphrase split works end to end.

import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Browser, Page } from "playwright-core";
import { encodeBase32 } from "../../src/core/base32.ts";
import { encrypt } from "../../src/core/format.ts";
import { correctPassphrase } from "../../src/core/words.ts";
import {
  APP_URL,
  confirmPassphrase,
  decodeQrFromPng,
  encryptViaUi,
  extractLines,
  launch,
  leaksPassphrase,
  localLink,
  openCopyCheck,
  overlappingWords,
  pdfRawText,
  pdfText,
  pdfToPngs,
  saveDownload,
  tempDir,
  wordBoxes,
} from "./helpers.ts";

let browser: Browser;
const dir = tempDir();

beforeAll(async () => {
  browser = await launch();
});
afterAll(async () => {
  await browser.close();
});

/** Traffic records of every page opened during the current test, checked after each one. */
const opened: Traffic[] = [];
afterEach(() => {
  for (const traffic of opened.splice(0)) expect(escapedRequests(traffic)).toEqual([]);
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
  options: {
    viewport?: { width: number; height: number };
    /** Runs before the page loads (to install a fake clock or stub a browser API). */
    before?: (page: Page) => Promise<unknown>;
  } = {},
): Promise<{ page: Page; traffic: Traffic; problems: string[] }> {
  const page = await browser.newPage({
    viewport: options.viewport ?? { width: 1280, height: 1000 },
  });
  await options.before?.(page);
  const traffic: Traffic = { requests: [], responded: [], refused: new Map() };
  const problems: string[] = [];
  opened.push(traffic);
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
    expect(verify).toContain("The browser is refusing the requests this page tries to make");
    expect(verify).toContain("request to an outside host was refused");
    expect(verify).toContain("image load from an outside host was refused");
    expect(verify).toContain("CRYPT_SITE=https://crypt.owg.me/ mise run build");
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

    // Downloading never waits on verification; checking the copy is optional.
    expect(await page.getByRole("button", { name: "Download sheet PDF" }).isDisabled()).toBe(false);
    await openCopyCheck(page);
    await page
      .getByPlaceholder("Type the words back, in order")
      .fill(`${words.slice(0, 7).join(" ")} ${words[7] === "abacus" ? "abdomen" : "abacus"}`);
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
    expect(leaksPassphrase(text, words)).toBe(false); // the passphrase is never printed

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
    damaged[1] = (damaged[1] ?? "").replace(/\w$/, (c) => (c === "7" ? "8" : "7"));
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

describe("the printed pages have no colliding text", () => {
  // Checks the real PDF with poppler's own text boxes, so the font metrics are the real ones.
  const longLabel =
    "Home safe, router, NAS, and the spare key under the third flowerpot on the left";
  for (const paper of ["letter", "a4"] as const) {
    for (const handling of ["separate", "handwrite", "shares"] as const) {
      test(`${paper}, ${handling}: sheet${handling === "shares" ? " and every share card" : ""}`, async () => {
        const { page } = await openApp();
        await encryptViaUi(page, { secret: "overlap check", label: longLabel, handling, paper });
        const files = [await saveDownload(page, "Download sheet PDF", dir)];
        if (handling === "shares") {
          for (const n of [1, 2, 3]) files.push(await saveDownload(page, `Share ${n} PDF`, dir));
        }
        for (const file of files) {
          const boxes = await wordBoxes(file);
          expect(boxes.flat().length).toBeGreaterThan(40);
          expect(overlappingWords(boxes)).toEqual([]);
        }
        await page.close();
      }, 120_000);
    }
  }

  test("a long ciphertext that flows onto continuation pages does not collide either", async () => {
    const { page } = await openApp();
    await encryptViaUi(page, { secret: "long secret line ".repeat(60), handling: "shares" });
    const sheet = await saveDownload(page, "Download sheet PDF", dir);
    const boxes = await wordBoxes(sheet);
    expect(boxes.length).toBeGreaterThan(1);
    expect(overlappingWords(boxes)).toEqual([]);
    await page.close();
  }, 120_000);
});

describe("no gate on printing", () => {
  test("handwrite mode: the PDF downloads at once, with the write-in box and no passphrase", async () => {
    const { page } = await openApp();
    const { words } = await encryptViaUi(page, { secret: "handwrite me", handling: "handwrite" });
    expect(await page.getByRole("button", { name: "Download sheet PDF" }).isDisabled()).toBe(false);
    const pdf = await saveDownload(page, "Download sheet PDF", dir);
    const text = await pdfText(pdf);
    expect(text).toContain("HANDWRITE IT HERE");
    expect(leaksPassphrase(text, words)).toBe(false);
    // Start over asks for a second click, since the words are shown only once.
    await page.getByRole("button", { name: "Start over (clear everything)" }).click();
    expect(await page.locator(".words li").count()).toBe(8);
    await page.getByRole("button", { name: /Click again to discard/ }).click();
    await page.getByText("Your sheet appears here").waitFor();
    await page.close();
  }, 120_000);
});

describe("things a careless print or click must not do", () => {
  test("Ctrl+P prints the sheet only: never the share cards, never the passphrase words", async () => {
    const { page } = await openApp();
    await encryptViaUi(page, { secret: "print me", handling: "shares", threshold: 2, total: 3 });
    await page.emulateMedia({ media: "print" });
    expect(await page.locator("svg.paper:not(.share-card)").first().isVisible()).toBe(true);
    for (const card of await page.locator("svg.share-card").all()) {
      expect(await card.isVisible()).toBe(false);
    }
    expect(await page.locator("ol.words").isVisible()).toBe(false);
    await page.close();
  }, 120_000);

  test("a secret too big for a scannable QR is refused before any key derivation", async () => {
    const { page } = await openApp();
    await page.getByLabel("Text to protect").fill("x".repeat(3000));
    // Records a derivation even if it has finished and gone by the time the test looks.
    // Watches the encrypt panel, not the body: the inlined script itself contains these words.
    await page.locator("#panel-encrypt").evaluate((panel) => {
      new MutationObserver(() => {
        if (panel.textContent?.includes("Deriving the key")) {
          Object.assign(window, { derived: true });
        }
      }).observe(panel, { childList: true, subtree: true });
    });
    await page.getByRole("button", { name: "Encrypt", exact: true }).click();
    await page
      .locator("#panel-encrypt .notice-error", { hasText: /too (dense|large)/ })
      .waitFor({ timeout: 5000 });
    expect(await page.evaluate(() => "derived" in window)).toBe(false);
    expect(await page.locator(".words li").count()).toBe(0);
    await page.close();
  });

  test("a label with characters the PDF cannot print says so", async () => {
    const { page } = await openApp();
    await encryptViaUi(page, { secret: "label test", label: "密码 vault" });
    await page.getByText(/cannot print/).waitFor();
    await page.close();
  }, 120_000);

  test("a link's fragment is taken out of the address bar once it has been read", async () => {
    const { page } = await openApp();
    const { words } = await encryptViaUi(page, { secret: "fragment test" });
    const dir2 = tempDir();
    const pdf = await saveDownload(page, "Download sheet PDF", dir2);
    const link = (await decodeQrFromPng(
      browser,
      (
        await pdfToPngs(pdf, dir2)
      )[0] as string,
    )) as string;
    const { page: restored } = await openApp(localLink(link));
    await restored.getByText("Sheet loaded.").waitFor();
    expect(await restored.evaluate(() => location.hash)).toBe("");
    // Decrypt, then Clear: the passphrase, the sheet and the secret are all forgotten.
    expect(await decryptViaUi(restored, words)).toBe("fragment test");
    await restored.getByRole("button", { name: "Clear", exact: true }).click();
    expect(await restored.locator("pre.secret").count()).toBe(0);
    expect(await restored.getByPlaceholder("The passphrase words").inputValue()).toBe("");
    await restored.getByText("No sheet loaded yet.").waitFor();
    expect(await restored.getByRole("button", { name: "Decrypt", exact: true }).isDisabled()).toBe(
      true,
    );
    await Promise.all([page.close(), restored.close()]);
  }, 180_000);
});

describe("hyphenated Diceware words", () => {
  test("t-shirt and yo-yo are kept whole, raise no false typo warning, and restore", async () => {
    const { page } = await openApp();
    // 61534 = t-shirt, 66622 = yo-yo in the EFF large list.
    const { words } = await encryptViaUi(page, {
      secret: "hyphen secret",
      dice: "61534 66622 11111 11112 11113 11114 11115 11116",
    });
    expect(words.slice(0, 2)).toEqual(["t-shirt", "yo-yo"]);
    await page.getByRole("tab", { name: "Decrypt" }).click();
    await page.getByPlaceholder("The passphrase words").fill(words.join(" "));
    expect(await page.getByText(/not on the EFF word list/i).count()).toBe(0);
    await page.getByRole("tab", { name: "Encrypt" }).click();
    await confirmPassphrase(page, words);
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
    // There is deliberately no "download all": each share is its own file.
    expect(await page.getByRole("button", { name: /Download all/ }).count()).toBe(0);
    const sharePdfs: string[] = [];
    for (const n of [1, 2, 3]) sharePdfs.push(await saveDownload(page, `Share ${n} PDF`, dir));
    for (const [n, pdf] of sharePdfs.entries()) {
      const text = await pdfText(pdf);
      expect(text).toContain(`SHARE ${n + 1} OF 3`);
      expect(text).toContain(`belongs to sheet ${fingerprint}`);
      expect(text).toContain("SHARE FORMAT");
      expect(leaksPassphrase(text, words)).toBe(false);
    }
    expect(leaksPassphrase(await pdfText(sheetPdf), words)).toBe(false);

    const sheetLink = (await decodeQrFromPng(
      browser,
      (
        await pdfToPngs(sheetPdf, dir)
      )[0] as string,
    )) as string;
    // A share's QR is bare text: a phone's camera app would show it, not open a browser.
    const shareLinks: string[] = [];
    for (const pdf of sharePdfs) {
      const [png] = await pdfToPngs(pdf, dir);
      shareLinks.push((await decodeQrFromPng(browser, png as string)) as string);
    }
    expect(shareLinks.length).toBe(3);
    expect(new Set(shareLinks).size).toBe(3);
    for (const code of shareLinks) expect(code).toMatch(/^[0-9A-Z]+$/);

    // Open from the sheet's QR, add shares 3 and 1 by their scanned text.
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

describe("the top menu", () => {
  test("every tab stays readable at rest, hovered and selected", async () => {
    const { page } = await openApp();
    /** WCAG contrast of a tab's text against what is actually painted behind it. */
    const contrast = (name: string) =>
      page.getByRole("tab", { name }).evaluate((tab) => {
        const rgba = (value: string) => (value.match(/[\d.]+/g) ?? []).map(Number);
        const under = rgba(getComputedStyle(tab.closest(".topbar") as Element).backgroundColor);
        const [r = 0, g = 0, b = 0, a = 1] = rgba(getComputedStyle(tab).backgroundColor);
        const behind = [r, g, b].map((c, i) => c * a + (under[i] ?? 0) * (1 - a));
        const luminance = (channels: number[]) =>
          channels.slice(0, 3).reduce((sum, channel, i) => {
            const s = channel / 255;
            const linear = s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
            return sum + linear * ([0.2126, 0.7152, 0.0722][i] ?? 0);
          }, 0);
        const [x, y] = [luminance(rgba(getComputedStyle(tab).color)), luminance(behind)];
        return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
      });
    for (const selected of ["Encrypt", "Decrypt", "Verify"]) {
      await page.getByRole("tab", { name: selected }).click();
      for (const name of ["Encrypt", "Decrypt", "Verify"]) {
        await page.mouse.move(0, 500);
        expect(await contrast(name)).toBeGreaterThan(4.5);
        await page.getByRole("tab", { name }).hover();
        expect(await contrast(name)).toBeGreaterThan(4.5);
      }
    }
    await page.close();
  });
});

describe("viewport", () => {
  test("no horizontal scroll at phone width on every tab", async () => {
    const { page } = await openApp(APP_URL, { viewport: { width: 375, height: 800 } });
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

describe("round-2 review fixes", () => {
  test("the header pill turns red when the page's own policy is loosened, even though probe.invalid is still blocked", async () => {
    const html = readFileSync(join(import.meta.dir, "../../dist/crypt.html"), "utf8");
    const weakened = html.replace("connect-src 'none'", "connect-src https://collector.example");
    expect(weakened).not.toBe(html);
    const copy = join(dir, "weakened.html");
    writeFileSync(copy, weakened);
    const { page } = await openApp(`file://${copy}`);
    await page.waitForFunction(
      () => document.querySelector(".pill")?.textContent !== "checking network…",
      null,
      {
        timeout: 10_000,
      },
    );
    expect(await page.locator(".pill").textContent()).toBe("NOT SANDBOXED");
    await page.getByRole("tab", { name: "Verify" }).click();
    expect(await page.locator("#panel-verify").textContent()).toContain("connect-src");
    await page.close();
  });

  test("encrypting again with a result showing needs a second click, and changes nothing until then", async () => {
    const { page } = await openApp();
    const { words } = await encryptViaUi(page, { secret: "keep these words" });
    await page.getByLabel("Paper", { exact: true }).selectOption("a4");
    await page.getByRole("button", { name: "Encrypt", exact: true }).click();
    await page.getByRole("button", { name: /NEW passphrase/ }).waitFor();
    const unchanged = (await page.locator(".words li span").allTextContents()).map((w) => w.trim());
    expect(unchanged).toEqual(words);
    await page.getByRole("button", { name: /NEW passphrase/ }).click();
    await page.waitForFunction(
      (before) =>
        [...document.querySelectorAll(".words li span")]
          .map((e) => e.textContent?.trim())
          .join(" ") !== before,
      words.join(" "),
      { timeout: 120_000 },
    );
    await page.close();
  }, 240_000);

  test("everything is forgotten after five idle minutes, and activity postpones it", async () => {
    const { page } = await openApp(APP_URL, { before: (p) => p.clock.install() });
    await page.getByRole("tab", { name: "Decrypt" }).click();
    const phrase = page.getByPlaceholder("The passphrase words");
    await phrase.fill("abacus abdomen");
    expect(await phrase.inputValue()).toBe("abacus abdomen");
    await page.clock.fastForward("04:00");
    await phrase.press("x"); // activity: the countdown starts again
    await phrase.press("Backspace");
    await page.clock.fastForward("04:00");
    expect(await phrase.inputValue()).toBe("abacus abdomen");
    await page.clock.fastForward("02:00");
    expect(await phrase.inputValue()).toBe("");
    await page.close();
  });

  test("a masked passphrase is not spelled out in the page's hint text", async () => {
    const { page } = await openApp();
    await page.getByRole("tab", { name: "Decrypt" }).click();
    await page.getByPlaceholder("The passphrase words").fill("zzzsecretword abacus");
    const hint = (await page.locator("#panel-decrypt p.hint").allTextContents()).join(" ");
    expect(hint).toContain("not on the EFF word list");
    expect(hint).not.toContain("zzzsecretword");
    await page.getByRole("button", { name: "Show" }).click();
    expect((await page.locator("#panel-decrypt p.hint").allTextContents()).join(" ")).toContain(
      "zzzsecretword",
    );
    await page.close();
  });

  test("a link can load a sheet but never plants a share", async () => {
    const { page } = await openApp();
    const { words } = await encryptViaUi(page, {
      secret: "link test",
      handling: "shares",
      threshold: 2,
      total: 3,
    });
    expect(words.length).toBeGreaterThan(0);
    const dir3 = tempDir();
    const pdf = await saveDownload(page, "Share 1 PDF", dir3);
    const [png] = await pdfToPngs(pdf, dir3);
    const code = (await decodeQrFromPng(browser, png as string)) as string;
    expect(code).toMatch(/^[0-9A-Z]+$/);
    const { page: fresh } = await openApp(`${APP_URL}#${code}`);
    await fresh.getByText(/never loaded from a link/).waitFor();
    expect(await fresh.getByText(/Shares? \d/).count()).toBe(0);
    await Promise.all([page.close(), fresh.close()]);
  }, 240_000);

  test('the "Choose a photo" control is drawn as a button, like its neighbours', async () => {
    const { page } = await openApp();
    await page.getByRole("tab", { name: "Decrypt" }).click();
    const style = (selector: string) =>
      page
        .locator(selector)
        .first()
        .evaluate((el) => {
          const css = getComputedStyle(el);
          return { border: css.borderTopWidth, pad: css.paddingLeft, cursor: css.cursor };
        });
    const photo = await style("label.button");
    const add = await style("#panel-decrypt button");
    expect(photo).toEqual(add);
    expect(photo.border).not.toBe("0px");
    await page.close();
  });
});

describe("round-3 review fixes", () => {
  const exportButton = (page: Page) => page.getByRole("button", { name: "Download sheet PDF" });

  test("a sheet made before an edit says so and cannot be saved until it matches the form again", async () => {
    const { page } = await openApp();
    await encryptViaUi(page, { secret: "locker 123" });
    const box = page.getByLabel("Text to protect");
    await box.fill("locker 124");
    await page.getByText("The form has changed since this sheet was made").waitFor();
    expect(await exportButton(page).isDisabled()).toBe(true);
    expect(await page.getByRole("button", { name: "Print sheet" }).isDisabled()).toBe(true);
    await box.fill("locker 123");
    expect(await exportButton(page).isDisabled()).toBe(false);
    // Emptying the box afterwards is housekeeping, not a change to the sheet.
    await box.fill("");
    expect(await exportButton(page).isDisabled()).toBe(false);
    // But emptying it after an edit must not bring the old sheet back.
    await box.fill("locker 124");
    await box.fill("");
    expect(await exportButton(page).isDisabled()).toBe(true);
    await page.close();
  }, 120_000);

  test("Ctrl+P prints no sheet while it is out of date", async () => {
    const { page } = await openApp();
    await encryptViaUi(page, { secret: "locker 123" });
    await page.getByLabel("Text to protect").fill("locker 124");
    await page.emulateMedia({ media: "print" });
    expect(await page.locator("svg.paper").first().isVisible()).toBe(false);
    expect(await page.getByText("Nothing was printed").isVisible()).toBe(true);
    await page.getByLabel("Text to protect").evaluate((element) => {
      (element as HTMLTextAreaElement).value = "locker 123";
      element.dispatchEvent(new Event("input", { bubbles: true }));
    });
    expect(await page.locator("svg.paper").first().isVisible()).toBe(true);
    expect(await page.getByText("Nothing was printed").isVisible()).toBe(false);
    await page.close();
  }, 120_000);

  test("editing the form disarms the replace-the-sheet button", async () => {
    const { page } = await openApp();
    await encryptViaUi(page, {
      secret: "disarm",
      dice: "11111 11112 11113 11114 11115 11116 11121 11122",
    });
    await page.getByRole("button", { name: "Encrypt", exact: true }).click();
    await page.getByRole("button", { name: /same rolls/ }).waitFor();
    await page.getByLabel("Where the words come from").selectOption("computer");
    expect(await page.getByRole("button", { name: /same rolls/ }).count()).toBe(0);
    await page.close();
  }, 120_000);

  test("a photo still being decoded is dropped after a newer load or leaving the tab", async () => {
    const { page: maker } = await openApp();
    await encryptViaUi(maker, { secret: "sheet A" });
    const dirA = tempDir();
    const [pngA] = await pdfToPngs(await saveDownload(maker, "Download sheet PDF", dirA), dirA);
    const { page: other } = await openApp();
    const { fingerprint: idB } = await encryptViaUi(other, { secret: "sheet B" });
    const linesB = extractLines(
      await pdfRawText(await saveDownload(other, "Download sheet PDF", tempDir())),
    ).join("\n");

    // Holds each photo decode until the test lets it go.
    const { page } = await openApp(APP_URL, {
      before: (p) =>
        p.addInitScript(() => {
          const real = window.createImageBitmap.bind(window);
          Object.assign(window, {
            createImageBitmap: (file: Blob) =>
              new Promise((resolve) => {
                Object.assign(window, { release: () => resolve(real(file)) });
              }),
          });
        }),
    });
    const release = async () => {
      await page.evaluate(() => (window as unknown as { release(): void }).release());
      // Long enough for the decode that follows to finish and be applied, were it going to be.
      await page.waitForTimeout(1500);
    };
    await page.getByRole("tab", { name: "Decrypt" }).click();

    await page.locator('input[type="file"]').setInputFiles(pngA as string);
    await page.getByRole("tab", { name: "Encrypt" }).click();
    await release();
    await page.getByRole("tab", { name: "Decrypt" }).click();
    expect(await page.getByText("No sheet loaded yet.").count()).toBe(1);

    await page.locator('input[type="file"]').setInputFiles(pngA as string);
    await page.getByPlaceholder(/Paste the link/).fill(linesB);
    await page.getByRole("button", { name: "Add", exact: true }).click();
    await release();
    expect(await page.getByText(`Sheet loaded. id ${idB}`).count()).toBe(1);

    // And an undisturbed photo still loads, so the two checks above are not passing by accident.
    await page.locator('input[type="file"]').setInputFiles(pngA as string);
    await release();
    expect(await page.getByText(`Sheet loaded. id ${idB}`).count()).toBe(0);
    await Promise.all([maker.close(), other.close(), page.close()]);
  }, 300_000);

  test("an edit made while the key is being derived is caught when the sheet appears", async () => {
    const { page } = await openApp();
    await page.getByLabel("Text to protect").fill("locker 123");
    await page.getByRole("button", { name: "Encrypt", exact: true }).click();
    await page.getByText("Deriving the key").waitFor();
    await page.getByLabel("Text to protect").fill("locker 124");
    await page.locator(".words li").first().waitFor({ timeout: 120_000 });
    expect(await exportButton(page).isDisabled()).toBe(true);
    await page.close();
  }, 120_000);

  test("the confirmation is for the words that were checked, not whatever is in the box now", async () => {
    const { page } = await openApp();
    const { words } = await encryptViaUi(page, { secret: "confirm me" });
    await openCopyCheck(page);
    const box = page.getByPlaceholder("Type the words back, in order");
    await box.fill(words.join(" "));
    await page.getByRole("button", { name: "Check my copy" }).click();
    expect(await box.getAttribute("readonly")).not.toBeNull();
    await page.getByText("Verified: the sheet opens").waitFor({ timeout: 120_000 });
    await box.fill(`${words.join(" ")} x`);
    expect(await page.getByText("Verified: the sheet opens").count()).toBe(0);
    await page.close();
  }, 120_000);

  test("loading another sheet removes the first one's secret, and a scan keeps a half-typed draft", async () => {
    const { page } = await openApp();
    const { words } = await encryptViaUi(page, { secret: "first account" });
    const first = await saveDownload(page, "Download sheet PDF", tempDir());
    const { page: other } = await openApp();
    await encryptViaUi(other, { secret: "second account" });
    const dirB = tempDir();
    const second = await saveDownload(other, "Download sheet PDF", dirB);
    const [secondPng] = await pdfToPngs(second, dirB);
    const firstLines = extractLines(await pdfRawText(first)).join("\n");

    const { page: restore } = await openApp();
    await restore.getByRole("tab", { name: "Decrypt" }).click();
    const draft = restore.getByPlaceholder(/Paste the link/);
    await draft.fill(firstLines);
    await restore.getByRole("button", { name: "Add", exact: true }).click();
    expect(await decryptViaUi(restore, words)).toBe("first account");
    await draft.fill("01/09 half typed");
    await restore.locator('input[type="file"]').setInputFiles(secondPng as string);
    await restore.locator("pre.secret").waitFor({ state: "detached" });
    expect(await draft.inputValue()).toBe("01/09 half typed");
    await Promise.all([page.close(), other.close(), restore.close()]);
  }, 300_000);

  test("a camera granted after the tab was left is released at once", async () => {
    const { page } = await openApp();
    await page.addInitScript(() => {
      navigator.mediaDevices.getUserMedia = () =>
        new Promise((resolve) => {
          Object.assign(window, {
            grant: () => {
              const canvas = document.createElement("canvas");
              const context = canvas.getContext("2d");
              const stream = canvas.captureStream(10);
              setInterval(() => context?.fillRect(0, 0, 4, 4), 50);
              Object.assign(window, { stream });
              resolve(stream);
            },
          });
        });
    });
    await page.reload();
    await page.getByRole("tab", { name: "Decrypt" }).click();
    await page.getByRole("button", { name: "Scan with camera" }).click();
    await page.getByRole("tab", { name: "Encrypt" }).click();
    await page.evaluate(() => (window as unknown as { grant(): void }).grant());
    await page.waitForFunction(
      () =>
        (window as unknown as { stream: MediaStream }).stream
          .getTracks()
          .every((track) => track.readyState === "ended"),
      null,
      { timeout: 10_000 },
    );
    await page.close();
  });

  test("with dice the Length menu, which the rolls override, is hidden", async () => {
    const { page } = await openApp();
    await page.getByLabel("Where the words come from").selectOption("dice");
    expect(await page.getByLabel("Length").isVisible()).toBe(false);
    await page.getByLabel("Where the words come from").selectOption("computer");
    expect(await page.getByLabel("Length").isVisible()).toBe(true);
    await page.close();
  });

  test("a hundred-line sheet prints without collisions and restores by typing", async () => {
    const secret = "a".repeat(1425);
    const { page } = await openApp();
    const { words } = await encryptViaUi(page, { secret });
    const pdf = await saveDownload(page, "Download sheet PDF", tempDir());
    expect(overlappingWords(await wordBoxes(pdf))).toEqual([]);
    const lines = extractLines(await pdfRawText(pdf));
    expect(lines.length).toBe(100);
    const { page: restore } = await openApp();
    await restore.getByRole("tab", { name: "Decrypt" }).click();
    await restore.getByPlaceholder(/Paste the link/).fill(lines.join("\n"));
    await restore.getByRole("button", { name: "Add", exact: true }).click();
    expect(await decryptViaUi(restore, words)).toBe(secret);
    await Promise.all([page.close(), restore.close()]);
  }, 300_000);
});

describe("round-4 review fixes", () => {
  test("choosing the threshold before the total never lowers it", async () => {
    const { page } = await openApp();
    await page.getByLabel("What to do with it").selectOption("shares");
    const needed = page.getByLabel("Shares needed");
    const total = page.getByLabel("Total shares");
    await needed.selectOption("5");
    expect(await total.inputValue()).toBe("5");
    await total.selectOption("7");
    expect(await needed.inputValue()).toBe("5");
    await total.selectOption("3");
    expect(await needed.inputValue()).toBe("3");
    await page.close();
  });

  test("replacing a share set says every card changes, and nothing old can be saved meanwhile", async () => {
    const { page } = await openApp();
    await encryptViaUi(page, { secret: "cards", handling: "shares", threshold: 2, total: 3 });
    await page.getByRole("button", { name: "Encrypt", exact: true }).click();
    // Clicked and read in one step: the replacement can finish before a second round trip.
    const during = await page
      .getByRole("button", { name: /NEW share cards, which cannot be mixed/ })
      .evaluate((button) => {
        (button as HTMLButtonElement).click();
        const buttons = [...document.querySelectorAll("#panel-encrypt button")];
        const off = (text: string) =>
          buttons.find((b) => b.textContent === text)?.matches(":disabled");
        return {
          notice: document.querySelector("#panel-encrypt .output")?.textContent,
          sheet: off("Download sheet PDF"),
          share: off("Share 1 PDF"),
        };
      });
    expect(during.notice).toContain("This one is being replaced");
    expect([during.sheet, during.share]).toEqual([true, true]);
    await page.waitForFunction(
      () => !document.querySelector<HTMLButtonElement>("#panel-encrypt button.primary")?.disabled,
      null,
      { timeout: 120_000 },
    );
    await page.getByText("This one is being replaced").waitFor({ state: "detached" });
    await page.close();
  }, 240_000);

  test("switching from share cards to one passphrase does not promise new cards", async () => {
    const { page } = await openApp();
    await encryptViaUi(page, { secret: "cards", handling: "shares", threshold: 2, total: 3 });
    await page.getByLabel("What to do with it").selectOption("separate");
    await page.getByRole("button", { name: "Encrypt", exact: true }).click();
    const armed = page.getByRole("button", { name: /Keep the old share cards/ });
    await armed.waitFor();
    // Nothing may tell a person to get rid of cards: they can be the only way into an old sheet.
    expect(await armed.textContent()).not.toMatch(/destroy|throw|discard/i);
    await page.close();
  }, 120_000);

  test("start over during a replacement stays cleared, label included", async () => {
    const { page } = await openApp();
    await encryptViaUi(page, { secret: "gone", label: "old label" });
    await page.getByRole("button", { name: "Encrypt", exact: true }).click();
    // Replace and both Start over clicks in one step, so all land while the key is being derived.
    await page.getByRole("button", { name: /NEW passphrase/ }).evaluate((button) => {
      (button as HTMLButtonElement).click();
      const startOver = [...document.querySelectorAll("#panel-encrypt button")].find(
        (b) => b.textContent === "Start over (clear everything)",
      ) as HTMLButtonElement;
      startOver.click();
      startOver.click();
    });
    // The button comes back when the dropped derivation finishes.
    await page.waitForFunction(
      () => !document.querySelector<HTMLButtonElement>("#panel-encrypt button.primary")?.disabled,
      null,
      { timeout: 120_000 },
    );
    await page.getByText("Cleared. Your sheet appears here.").waitFor();
    expect(await page.locator(".words li").count()).toBe(0);
    expect(await page.getByLabel("Label for the sheet").inputValue()).toBe("");
    await page.close();
  }, 240_000);

  test("leaving the page forgets the words, the secret and the passphrase", async () => {
    const { page } = await openApp();
    const { words } = await encryptViaUi(page, { secret: "back button" });
    const pdf = await saveDownload(page, "Download sheet PDF", tempDir());
    // A download is not leaving.
    expect(await page.locator(".words li").count()).toBe(8);
    await page.getByRole("tab", { name: "Decrypt" }).click();
    await page
      .getByPlaceholder(/Paste the link/)
      .fill(extractLines(await pdfRawText(pdf)).join("\n"));
    await page.getByRole("button", { name: "Add", exact: true }).click();
    expect(await decryptViaUi(page, words)).toBe("back button");
    await page.evaluate(() =>
      window.dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true })),
    );
    expect(await page.locator("pre.secret").count()).toBe(0);
    expect(await page.locator(".words li").count()).toBe(0);
    expect(await page.getByPlaceholder("The passphrase words").inputValue()).toBe("");
    await page.close();
  }, 180_000);

  test("Clear is there after a failure, the failure names no words, and success says what opened it", async () => {
    const { page: maker } = await openApp();
    const { words } = await encryptViaUi(maker, {
      secret: "rehearsal",
      handling: "shares",
      threshold: 2,
      total: 3,
    });
    const lines = extractLines(
      await pdfRawText(await saveDownload(maker, "Download sheet PDF", tempDir())),
    ).join("\n");
    const card = await maker
      .locator("#panel-encrypt svg.share-card")
      .first()
      .evaluate((svg) => [...svg.querySelectorAll("text")].map((t) => t.textContent).join("\n"));

    const { page } = await openApp();
    await page.getByRole("tab", { name: "Decrypt" }).click();
    const box = page.getByPlaceholder(/Paste the link/);
    await box.fill(lines);
    await page.getByRole("button", { name: "Add", exact: true }).click();
    // One card of the two needed, and the words typed: it opens, and says the cards were not used.
    await box.fill(extractLines(card).join("\n"));
    await page.getByRole("button", { name: "Add", exact: true }).click();
    await page.getByText(/1 of 2 needed/).waitFor();
    expect(await decryptViaUi(page, words)).toBe("rehearsal");
    expect(await page.locator(".opened-with").textContent()).toContain("NOT with the share cards");

    await page.getByRole("button", { name: "Show" }).click();
    await page.getByPlaceholder("The passphrase words").fill("zzzwrong abacus");
    await page.getByRole("button", { name: "Decrypt", exact: true }).click();
    await page.getByText("see the note under the passphrase").waitFor({ timeout: 120_000 });
    await page.getByPlaceholder("The passphrase words").fill(words.join(" "));
    expect(await page.getByText("see the note under the passphrase").count()).toBe(0);
    expect(await page.getByText("zzzwrong").count()).toBe(0);

    await page.getByRole("button", { name: "Clear everything" }).click();
    await page.getByText("No sheet loaded yet.").waitFor();
    expect(await page.getByPlaceholder("The passphrase words").inputValue()).toBe("");
    await Promise.all([maker.close(), page.close()]);
  }, 300_000);

  test("Remove shares also drops a card still being read from a photo", async () => {
    const { page: maker } = await openApp();
    await encryptViaUi(maker, { secret: "x", handling: "shares", threshold: 2, total: 3 });
    const dirA = tempDir();
    const [one] = await pdfToPngs(await saveDownload(maker, "Share 1 PDF", dirA), dirA);
    const dirB = tempDir();
    const [two] = await pdfToPngs(await saveDownload(maker, "Share 2 PDF", dirB), dirB);
    const { page } = await openApp(APP_URL, {
      before: (p) =>
        p.addInitScript(() => {
          const real = window.createImageBitmap.bind(window);
          Object.assign(window, {
            createImageBitmap: (file: Blob) =>
              new Promise((resolve) => {
                Object.assign(window, { release: () => resolve(real(file)) });
              }),
          });
        }),
    });
    const release = async () => {
      await page.evaluate(() => (window as unknown as { release(): void }).release());
      await page.waitForTimeout(1500);
    };
    await page.getByRole("tab", { name: "Decrypt" }).click();
    await page.locator('input[type="file"]').setInputFiles(one as string);
    await release();
    await page.getByText(/1 of 2 needed/).waitFor();
    await page.locator('input[type="file"]').setInputFiles(two as string);
    await page.getByRole("button", { name: "Remove shares" }).click();
    await release();
    expect(await page.getByText(/of 2 needed|passphrase rebuilt/).count()).toBe(0);
    await Promise.all([maker.close(), page.close()]);
  }, 240_000);

  test("a browser detector that cannot be set up falls back instead of holding the camera", async () => {
    const { page } = await openApp(APP_URL, {
      before: (p) =>
        p.addInitScript(() => {
          Object.assign(window, {
            BarcodeDetector: class {
              constructor() {
                throw new Error("no QR support");
              }
            },
          });
          navigator.mediaDevices.getUserMedia = async () => {
            const canvas = document.createElement("canvas");
            const context = canvas.getContext("2d");
            const stream = canvas.captureStream(10);
            setInterval(() => context?.fillRect(0, 0, 4, 4), 50);
            Object.assign(window, { stream });
            return stream;
          };
        }),
    });
    await page.getByRole("tab", { name: "Decrypt" }).click();
    await page.getByRole("button", { name: "Scan with camera" }).click();
    await page.getByRole("button", { name: "Stop camera" }).click();
    expect(
      await page.evaluate(() =>
        (window as unknown as { stream: MediaStream }).stream
          .getTracks()
          .every((track) => track.readyState === "ended"),
      ),
    ).toBe(true);
    await page.close();
  });
});

describe("from scan to passphrase", () => {
  const PHONE = { width: 390, height: 664 };

  /** Replaces the camera with a canvas that shows whatever picture `show` was last given. */
  async function openWithCamera(): Promise<{ page: Page; show(png: string): Promise<void> }> {
    const { page } = await openApp(APP_URL, {
      viewport: PHONE,
      before: (p) =>
        p.addInitScript(() => {
          const canvas = document.createElement("canvas");
          canvas.width = 1000;
          canvas.height = 1000;
          const context = canvas.getContext("2d") as CanvasRenderingContext2D;
          let picture: HTMLImageElement | null = null;
          setInterval(() => {
            context.fillStyle = "#fff";
            context.fillRect(0, 0, 1000, 1000);
            // The top of the page, where the QR code is, filling the frame.
            if (picture)
              context.drawImage(picture, 0, 0, picture.width, picture.width, 0, 0, 1000, 1000);
          }, 50);
          navigator.mediaDevices.getUserMedia = async () => {
            const stream = canvas.captureStream(20);
            Object.assign(window, { stream });
            return stream;
          };
          Object.assign(window, {
            show: async (data: string) => {
              const image = new Image();
              image.src = `data:image/png;base64,${data}`;
              await image.decode();
              picture = image;
            },
          });
        }),
    });
    await page.getByRole("tab", { name: "Decrypt" }).click();
    return {
      page,
      show: (png) =>
        page.evaluate(
          (data) => (window as unknown as { show(d: string): Promise<void> }).show(data),
          readFileSync(png).toString("base64"),
        ),
    };
  }

  const cameraReleased = (page: Page) =>
    page.evaluate(() =>
      (window as unknown as { stream: MediaStream }).stream
        .getTracks()
        .every((track) => track.readyState === "ended"),
    );
  const focusedPlaceholder = (page: Page) =>
    page.evaluate(() => document.activeElement?.getAttribute("placeholder") ?? null);
  /** Fully on screen, and not underneath the sticky top bar. */
  const inView = async (page: Page, locator: ReturnType<Page["locator"]>) => {
    const box = await locator.boundingBox();
    const bar = await page.locator(".topbar").boundingBox();
    return (
      box !== null &&
      bar !== null &&
      box.y >= bar.y + bar.height &&
      box.y + box.height <= PHONE.height
    );
  };

  /** One word typed with its first two letters swapped, chosen so that only one word is nearest. */
  function withSlip(words: string[]): string[] | null {
    for (const [i, word] of words.entries()) {
      const slip = `${word[1]}${word[0]}${word.slice(2)}`;
      const typed = words.with(i, slip);
      if (correctPassphrase(typed.join(" ")).passphrase === words.join(" ")) return typed;
    }
    return null;
  }

  test("a camera scan on a phone closes the camera and brings up the passphrase box; a typo is corrected", async () => {
    const { page: maker } = await openApp();
    const { words } = await encryptViaUi(maker, { secret: "scan me" });
    const out = tempDir();
    const [png] = await pdfToPngs(await saveDownload(maker, "Download sheet PDF", out), out);

    const { page, show } = await openWithCamera();
    await page.getByRole("button", { name: "Scan with camera" }).click();
    await page.getByRole("button", { name: "Stop camera" }).waitFor();
    await show(png as string);

    const said = page.getByText("Scanned. The sheet is in. Now type the passphrase words.");
    await said.waitFor({ timeout: 20_000 });
    const phrase = page.getByPlaceholder("The passphrase words");
    expect(await focusedPlaceholder(page)).toBe("The passphrase words");
    expect(await inView(page, said)).toBe(true);
    expect(await inView(page, phrase)).toBe(true);
    expect(await cameraReleased(page)).toBe(true);
    expect(await page.locator("video").isVisible()).toBe(false);

    const typed = withSlip(words);
    if (!typed) throw new Error(`no correctable slip in ${words.join(" ")}`);
    await phrase.fill(typed.join(" "));
    // Masked: it says a correction will be tried, not which word or what it is near.
    const hints = async () =>
      (await page.locator("#panel-decrypt p.hint").allTextContents()).join(" ");
    expect(await hints()).toContain("Decrypt will try the closest list words");
    const slip = typed.find((word, i) => word !== words[i]) as string;
    const meant = words.find((word, i) => word !== typed[i]) as string;
    expect(await hints()).not.toContain(slip);
    expect(await hints()).not.toContain(meant);
    await phrase.press("Enter");
    await page.locator("pre.secret").waitFor({ timeout: 120_000 });
    expect(await page.locator("pre.secret").textContent()).toBe("scan me");
    expect(await page.locator(".opened-with").textContent()).toContain(
      "1 word not on the list was read as the closest list word",
    );
    expect(await page.locator(".opened-with").textContent()).not.toContain(meant);
    expect(await said.count()).toBe(0);
    await page.getByRole("button", { name: "Show", exact: true }).click();
    expect(await hints()).toContain(`${slip} (${meant}?)`);
    await Promise.all([maker.close(), page.close()]);
  }, 300_000);

  test("opening the sheet's link on a phone, and a photo, also land on the passphrase box", async () => {
    const { page: maker } = await openApp();
    await encryptViaUi(maker, { secret: "link me" });
    const out = tempDir();
    const [png] = await pdfToPngs(await saveDownload(maker, "Download sheet PDF", out), out);
    const link = (await decodeQrFromPng(browser, png as string)) as string;

    const { page: linked } = await openApp(localLink(link), { viewport: PHONE });
    await linked.getByText("QR code read. The sheet is in.").waitFor();
    expect(await focusedPlaceholder(linked)).toBe("The passphrase words");
    expect(await inView(linked, linked.getByText("QR code read."))).toBe(true);
    expect(await inView(linked, linked.getByPlaceholder("The passphrase words"))).toBe(true);

    const { page: photo } = await openWithCamera();
    await photo.locator('input[type="file"]').setInputFiles(png as string);
    await photo.getByText("Photo read. The sheet is in.").waitFor();
    expect(await inView(photo, photo.getByPlaceholder("The passphrase words"))).toBe(true);
    await Promise.all([maker.close(), linked.close(), photo.close()]);
  }, 300_000);

  test("share cards: the camera stays on between cards, ignores the sheet, and ends at Decrypt", async () => {
    const { page: maker } = await openApp();
    await encryptViaUi(maker, { secret: "cards", handling: "shares", threshold: 2, total: 3 });
    const png = async (button: string) => {
      const out = tempDir();
      return (await pdfToPngs(await saveDownload(maker, button, out), out))[0] as string;
    };
    const sheet = await png("Download sheet PDF");
    const one = await png("Share 1 PDF");
    const three = await png("Share 3 PDF");

    const { page, show } = await openWithCamera();
    await show(sheet);
    await page.getByRole("button", { name: "Scan with camera" }).click();
    await page.getByText("Scanned. The sheet is in.").waitFor({ timeout: 20_000 });
    // The sheet is still in front of the camera when the cards are asked for.
    await page.getByRole("button", { name: "Scan share cards" }).click();
    await page.getByText("That is the sheet. Hold up a share card.").waitFor({ timeout: 20_000 });
    expect(await cameraReleased(page)).toBe(false);
    await show(one);
    await page.getByText("Now hold up the next share card.").waitFor({ timeout: 20_000 });
    expect(await cameraReleased(page)).toBe(false);
    await show(three);
    await page.getByText("The share cards gave the passphrase. Press Decrypt.").waitFor({
      timeout: 20_000,
    });
    expect(await cameraReleased(page)).toBe(true);
    const button = page.getByRole("button", { name: "Decrypt", exact: true });
    expect(await inView(page, button)).toBe(true);
    expect(await button.evaluate((element) => element === document.activeElement)).toBe(true);
    expect(await decryptViaUi(page, null)).toBe("cards");
    await Promise.all([maker.close(), page.close()]);
  }, 300_000);

  test("a corrected guess that is wrong still lets the words as typed open the sheet", async () => {
    // Made outside the app, with a word that is not on the list but is one slip from one that is.
    const phrase = "abacus abdomne zoom";
    const payload = await encrypt("off the list", phrase, { kdf: { logN: 12, r: 8, p: 1 } });
    const { page } = await openApp(`${APP_URL}#${encodeBase32(payload)}`);
    expect(await decryptViaUi(page, [phrase])).toBe("off the list");
    expect(await page.locator(".opened-with").textContent()).toBe("Opened with the typed words.");
    await page.close();
  }, 60_000);

  test("a scan that lands while someone is typing a card does not take the cursor", async () => {
    const { page: maker } = await openApp();
    await encryptViaUi(maker, { secret: "typing" });
    const out = tempDir();
    const [png] = await pdfToPngs(await saveDownload(maker, "Download sheet PDF", out), out);
    const { page, show } = await openWithCamera();
    await page.getByRole("button", { name: "Scan with camera" }).click();
    await page.getByRole("button", { name: "Stop camera" }).waitFor();
    const box = page.getByPlaceholder(/Paste the link/);
    await box.click();
    await page.keyboard.type("01/09 AB");
    await show(png as string);
    await page.getByText("Scanned. The sheet is in.").waitFor({ timeout: 20_000 });
    await page.keyboard.type("CD");
    expect(await box.inputValue()).toBe("01/09 ABCD");
    expect(await page.getByPlaceholder("The passphrase words").inputValue()).toBe("");
    await Promise.all([maker.close(), page.close()]);
  }, 120_000);

  test("a camera still starting when the sheet arrives another way is released, even if playback hangs", async () => {
    const payload = await encrypt("late", "abacus zoom", { kdf: { logN: 12, r: 8, p: 1 } });
    const { page } = await openWithCamera();
    await page.evaluate(() => {
      HTMLMediaElement.prototype.play = () => new Promise(() => {});
    });
    await page.getByRole("button", { name: "Scan with camera" }).click();
    await page.waitForFunction(() => "stream" in window);
    expect(await cameraReleased(page)).toBe(false);
    await page.getByPlaceholder(/Paste the link/).fill(encodeBase32(payload));
    await page.getByRole("button", { name: "Add", exact: true }).click();
    await page.getByText("Now type the passphrase words.").waitFor();
    expect(await cameraReleased(page)).toBe(true);
    // And the button works again rather than waiting on the start that never finished.
    expect(await page.getByRole("button", { name: "Scan with camera" }).isEnabled()).toBe(true);
    await page.close();
  }, 60_000);

  test("a camera allowed only after Clear is never played, and scanning can start again", async () => {
    const { page } = await openWithCamera();
    await page.evaluate(() => {
      const real = navigator.mediaDevices.getUserMedia;
      const play = HTMLMediaElement.prototype.play;
      Object.assign(window, { plays: 0 });
      HTMLMediaElement.prototype.play = function () {
        (window as unknown as { plays: number }).plays++;
        return play.call(this);
      };
      navigator.mediaDevices.getUserMedia = async (constraints) => {
        await new Promise<void>((resolve) => Object.assign(window, { allow: resolve }));
        return real.call(navigator.mediaDevices, constraints);
      };
    });
    const scan = page.getByRole("button", { name: "Scan with camera" });
    await scan.click();
    await page.getByRole("button", { name: "Clear everything" }).click();
    await page.evaluate(() => (window as unknown as { allow(): void }).allow());
    await scan.and(page.locator(":enabled")).waitFor();
    expect(await cameraReleased(page)).toBe(true);
    expect(await page.evaluate(() => (window as unknown as { plays: number }).plays)).toBe(0);
    await scan.click();
    await page.evaluate(() => (window as unknown as { allow(): void }).allow());
    await page.getByRole("button", { name: "Stop camera" }).waitFor();
    await page.close();
  }, 60_000);

  test("a card from another sheet's set is called out, and the advice leaves with the cards", async () => {
    const { page: maker } = await openApp();
    await encryptViaUi(maker, { secret: "set A", handling: "shares", threshold: 2, total: 3 });
    const out = tempDir();
    const [card] = await pdfToPngs(await saveDownload(maker, "Share 1 PDF", out), out);
    const { page: other } = await openApp();
    await encryptViaUi(other, { secret: "sheet B" });
    const outB = tempDir();
    const [sheetB] = await pdfToPngs(await saveDownload(other, "Download sheet PDF", outB), outB);

    const { page, show } = await openWithCamera();
    await show(card as string);
    await page.getByRole("button", { name: "Scan with camera" }).click();
    await page
      .getByText("Now scan the sheet, or the next share card.")
      .waitFor({ timeout: 20_000 });
    await show(sheetB as string);
    await page.getByText("belong to a different sheet").first().waitFor({ timeout: 20_000 });
    expect(await page.getByText("hold up the next share card").count()).toBe(0);
    await page.getByRole("button", { name: "Remove shares" }).click();
    expect(await page.getByText("belong to a different sheet").count()).toBe(0);

    // The other way round, with the sheet coming back into view after the wrong card.
    await page.getByRole("button", { name: "Scan share cards" }).click();
    await page.getByText("That is the sheet. Hold up a share card.").waitFor({ timeout: 20_000 });
    await show(card as string);
    await page.getByText(/Scanned\. But the share cards belong/).waitFor({ timeout: 20_000 });
    await show(sheetB as string);
    await page.getByText(/That is the sheet\. But the share cards belong/).waitFor({
      timeout: 20_000,
    });
    expect(await page.getByText(/[Hh]old up/).count()).toBe(0);
    await page.getByRole("button", { name: "Remove shares" }).click();
    expect(await page.getByText("belong to a different sheet").count()).toBe(0);
    expect(await page.getByText("Now type the passphrase words.").count()).toBe(1);
    await Promise.all([maker.close(), other.close(), page.close()]);
  }, 300_000);

  test("Clear during the first of two attempts shows nothing and leaves the tab usable", async () => {
    const payload = await encrypt("cleared", "abacus abdomen zoom");
    const link = encodeBase32(payload);
    const { page } = await openApp(`${APP_URL}#${link}`);
    await page.getByPlaceholder("The passphrase words").fill("abacus abdomne zoom");
    await page.getByRole("button", { name: "Decrypt", exact: true }).click();
    await page.getByText("Deriving the key").waitFor();
    await page.getByRole("button", { name: "Clear everything" }).click();
    await page.getByPlaceholder("The passphrase words").and(page.locator(":enabled")).waitFor({
      timeout: 60_000,
    });
    expect(await page.locator("pre.secret").count()).toBe(0);
    await page.getByPlaceholder(/Paste the link/).fill(link);
    await page.getByRole("button", { name: "Add", exact: true }).click();
    expect(await decryptViaUi(page, ["abacus", "abdomen", "zoom"])).toBe("cleared");
    await page.close();
  }, 120_000);
});
