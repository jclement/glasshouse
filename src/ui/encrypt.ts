// The Encrypt tab: secret in, printable sheet (and passphrase shares) out.
//
// Flow: form -> encrypt (progress) -> the passphrase is shown once and the page is previewed ->
// the person retypes the passphrase, which runs a real decryption -> only then are the PDF and
// print buttons enabled. The retype step exists because the worst failure of a break-glass
// sheet is discovering at the moment of need that the passphrase was copied down wrong.

import jsQR from "jsqr";
import { encodeBase32 } from "../core/base32.ts";
import type { Paper } from "../core/draw.ts";
import {
  CryptError,
  decrypt,
  encrypt,
  fingerprint,
  OVERHEAD_BYTES,
  payloadId,
} from "../core/format.ts";
import { renderPdf } from "../core/pdf.ts";
import {
  buildQr,
  densityOf,
  type EccLevel,
  payloadUrl,
  type QrMatrix,
  rasterize,
} from "../core/qr.ts";
import { combineShares, parseShare, splitSecret } from "../core/shamir.ts";
import { layoutShare, layoutSheet, type PassphraseHandling } from "../core/sheet.ts";
import {
  BITS_PER_WORD,
  DEFAULT_WORDS,
  DiceError,
  generateWords,
  MAX_WORDS,
  MIN_WORDS,
  normalizePassphrase,
  unknownWords,
  wordsFromDice,
} from "../core/words.ts";
import { download, h, plural, replace } from "./dom.ts";
import { renderPageSvg } from "./preview.ts";
import { field, nextPaint, notice, printOnly, progressBlock } from "./widgets.ts";

const ESTIMATE_DELAY_MS = 150;

interface Settings {
  secret: string;
  label: string;
  words: number;
  source: "computer" | "dice";
  dice: string;
  handling: "separate" | "handwrite" | "shares";
  threshold: number;
  total: number;
  paper: Paper;
  ecc: EccLevel;
}

/** What the person is shown after encrypting. Held in memory only; "Start over" drops it. */
interface Result {
  settings: Settings;
  payload: Uint8Array;
  passphrase: string;
  words: string[];
  shareBytes: Uint8Array[];
  sheetPages: ReturnType<typeof layoutSheet>["pages"];
  sharePages: ReturnType<typeof layoutShare>["page"][];
  confirmed: boolean;
}

function options(values: Array<[string, string]>, selected: string): HTMLOptionElement[] {
  return values.map(([value, text]) => h("option", { value, selected: value === selected }, text));
}

/** QR text of a code decodes back to the same link: catches any encoder/printer-side surprise. */
function qrDecodesTo(qr: QrMatrix, expected: string): boolean {
  const image = rasterize(qr, 5);
  return jsQR(image.data, image.width, image.height)?.data === expected;
}

function estimateCapacity(
  secret: string,
  ecc: EccLevel,
): { text: string; kind: "ok" | "warn" | "error" } {
  const bytes = new TextEncoder().encode(secret).length;
  const total = bytes + OVERHEAD_BYTES;
  const code = "0".repeat(Math.ceil((total * 8) / 5));
  try {
    const { version } = buildQr(code, ecc);
    const density = densityOf(version);
    const base = `${plural(bytes, "byte")}, QR version ${version}`;
    if (density === "ok") return { text: `${base}: scans easily.`, kind: "ok" };
    if (density === "dense") {
      return {
        text: `${base}: dense. Print full-page and test-scan it before relying on it.`,
        kind: "warn",
      };
    }
    return {
      text: `${base}: too dense to scan reliably from paper. Shorten the secret.`,
      kind: "error",
    };
  } catch {
    return {
      text: `${plural(bytes, "byte")}: too large for a QR code. Shorten the secret.`,
      kind: "error",
    };
  }
}

/** Mounts the Encrypt tab into `root`. */
export function mountEncrypt(root: HTMLElement): void {
  const secret = h("textarea", {
    rows: 8,
    spellcheck: "false",
    autocomplete: "off",
    autocapitalize: "off",
    placeholder: "Recovery codes, a seed phrase, a key, where the safe is…",
  });
  const capacity = h("p", { class: "hint", "aria-live": "polite" }, "Nothing entered yet.");
  const label = h("input", {
    type: "text",
    maxlength: 60,
    placeholder: "e.g. Home safe + router (printed in the clear)",
  });
  const words = h(
    "select",
    {},
    ...options(
      [6, 8, 10, 12].map(
        (n) =>
          [String(n), `${n} words (${Math.round(n * BITS_PER_WORD)} bits)`] as [string, string],
      ),
      String(DEFAULT_WORDS),
    ),
  );
  const source = h(
    "select",
    {},
    ...options(
      [
        ["computer", "Generate with this computer"],
        ["dice", "I'll roll physical dice"],
      ],
      "computer",
    ),
  );
  const dice = h("textarea", { rows: 3, spellcheck: "false", placeholder: "43521 16253 55421 …" });
  const diceField = field(
    "Dice rolls",
    dice,
    "Roll five dice per word and type each group of five digits (1-6), as in the EFF Diceware list.",
  );
  diceField.root.hidden = true;
  const handling = h(
    "select",
    {},
    ...options(
      [
        ["separate", "Keep it separately (write it on a card, not on the sheet)"],
        ["handwrite", "Handwrite it on the sheet (less secure, simplest)"],
        ["shares", "Split into shares (any k of n restore it)"],
      ],
      "separate",
    ),
  );
  const threshold = h(
    "select",
    { "aria-label": "Shares needed" },
    ...options(
      [2, 3, 4, 5, 6].map((n) => [String(n), String(n)] as [string, string]),
      "2",
    ),
  );
  const total = h(
    "select",
    { "aria-label": "Total shares" },
    ...options(
      [3, 4, 5, 6, 7, 8, 9, 10].map((n) => [String(n), String(n)] as [string, string]),
      "3",
    ),
  );
  const shareRow = h(
    "div",
    { class: "row" },
    "Any ",
    threshold,
    " of ",
    total,
    " shares restore it",
  );
  shareRow.hidden = true;
  const paper = h(
    "select",
    {},
    ...options(
      [
        ["letter", "US Letter"],
        ["a4", "A4"],
      ],
      "letter",
    ),
  );
  const ecc = h(
    "select",
    {},
    ...options(
      [
        ["L", "L: smallest code"],
        ["M", "M: balanced (default)"],
        ["Q", "Q: survives more damage"],
      ],
      "M",
    ),
  );
  const button = h("button", { class: "primary", type: "button" }, "Encrypt");
  const formMessage = h("div", {});
  const output = h(
    "div",
    { class: "output" },
    notice(
      "info",
      "Your sheet appears here. It is built entirely in this page; nothing is uploaded.",
    ),
  );

  // ---- form behaviour ----
  let estimateTimer: ReturnType<typeof setTimeout> | undefined;
  const refreshEstimate = () => {
    clearTimeout(estimateTimer);
    estimateTimer = setTimeout(() => {
      if (secret.value === "") {
        replace(capacity, "Nothing entered yet.");
        return;
      }
      const estimate = estimateCapacity(secret.value, ecc.value as EccLevel);
      capacity.className = `hint hint-${estimate.kind}`;
      replace(capacity, estimate.text);
    }, ESTIMATE_DELAY_MS);
  };
  secret.addEventListener("input", refreshEstimate);
  ecc.addEventListener("change", refreshEstimate);
  source.addEventListener("change", () => {
    diceField.root.hidden = source.value !== "dice";
  });
  handling.addEventListener("change", () => {
    shareRow.hidden = handling.value !== "shares";
  });
  const keepThresholdValid = () => {
    if (Number(threshold.value) > Number(total.value)) threshold.value = total.value;
  };
  threshold.addEventListener("change", keepThresholdValid);
  total.addEventListener("change", keepThresholdValid);

  const readSettings = (): Settings => ({
    secret: secret.value,
    label: label.value,
    words: Number(words.value),
    source: source.value as Settings["source"],
    dice: dice.value,
    handling: handling.value as Settings["handling"],
    threshold: Number(threshold.value),
    total: Number(total.value),
    paper: paper.value as Paper,
    ecc: ecc.value as EccLevel,
  });

  button.addEventListener("click", async () => {
    replace(formMessage);
    const settings = readSettings();
    if (settings.secret.trim() === "") {
      replace(formMessage, notice("error", "Enter the secret to protect first."));
      return;
    }
    let chosenWords: string[];
    try {
      chosenWords =
        settings.source === "dice" ? wordsFromDice(settings.dice) : generateWords(settings.words);
    } catch (error) {
      replace(
        formMessage,
        notice("error", error instanceof DiceError ? error.message : String(error)),
      );
      return;
    }
    if (chosenWords.length < MIN_WORDS || chosenWords.length > MAX_WORDS) {
      replace(
        formMessage,
        notice(
          "error",
          `Dice rolls must give ${MIN_WORDS} to ${MAX_WORDS} words; you gave ${chosenWords.length}.`,
        ),
      );
      return;
    }
    button.disabled = true;
    const progress = progressBlock("Deriving the key (memory-hard, takes a few seconds)…");
    replace(formMessage, progress.root);
    await nextPaint();
    try {
      const result = await buildResult(settings, chosenWords, progress.set);
      replace(formMessage);
      showResult(output, result, () => {
        secret.value = "";
        dice.value = "";
        replace(output, notice("info", "Cleared. Your sheet appears here."));
        refreshEstimate();
      });
    } catch (error) {
      replace(formMessage, notice("error", error instanceof Error ? error.message : String(error)));
    } finally {
      button.disabled = false;
    }
  });

  const form = h(
    "section",
    { class: "card" },
    h("h2", {}, "1. The secret"),
    field("Text to protect", secret).root,
    capacity,
    field("Label for the sheet", label, "Printed in the clear. Do not put a secret in it.").root,
    h("h2", {}, "2. The passphrase"),
    field("Where the words come from", source).root,
    field("Length", words, "Eight words is about 103 bits: far beyond any guessing attack.").root,
    diceField.root,
    field("What to do with it", handling).root,
    shareRow,
    h("h2", {}, "3. The paper"),
    h(
      "div",
      { class: "row two" },
      field("Paper", paper).root,
      field("QR error correction", ecc, "Higher survives more damage but is denser.").root,
    ),
    h("div", { class: "actions" }, button),
    formMessage,
  );
  replace(root, h("div", { class: "split" }, form, output));
}

async function buildResult(
  settings: Settings,
  words: string[],
  onProgress: (fraction: number) => void,
): Promise<Result> {
  const passphrase = words.join(" ");
  const payload = await encrypt(settings.secret, passphrase, { onProgress });
  const handling: PassphraseHandling =
    settings.handling === "shares"
      ? { kind: "shares", threshold: settings.threshold, total: settings.total }
      : settings.handling === "handwrite"
        ? { kind: "handwrite", words: words.length }
        : { kind: "separate" };

  const sheet = layoutSheet({
    label: settings.label,
    created: new Date().toISOString().slice(0, 10),
    payload,
    ecc: settings.ecc,
    paper: settings.paper,
    handling,
  });
  if (!qrDecodesTo(sheet.qr, payloadUrl(encodeBase32(payload)))) {
    throw new Error(
      "The generated QR code did not scan back to its own data. Not safe to print; please report this.",
    );
  }

  const shareBytes: Uint8Array[] = [];
  const sharePages: Result["sharePages"] = [];
  if (handling.kind === "shares") {
    const secretBytes = new TextEncoder().encode(normalizePassphrase(passphrase));
    shareBytes.push(
      ...splitSecret(secretBytes, handling.threshold, handling.total, payloadId(payload)),
    );
    // Prove the split before showing it: the first k and the last k shares must both rebuild it.
    for (const subset of [
      shareBytes.slice(0, handling.threshold),
      shareBytes.slice(-handling.threshold),
    ]) {
      const rebuilt = combineShares(subset.map(parseShare));
      if (new TextDecoder().decode(rebuilt) !== normalizePassphrase(passphrase)) {
        throw new Error(
          "The passphrase split failed its own check. Not safe to use; please report this.",
        );
      }
    }
    shareBytes.forEach((share, i) => {
      const card = layoutShare({
        label: settings.label,
        share,
        index: i + 1,
        threshold: handling.threshold,
        total: handling.total,
        sheetFingerprint: fingerprint(payload),
        ecc: settings.ecc,
        paper: settings.paper,
      });
      if (!qrDecodesTo(card.qr, payloadUrl(encodeBase32(share)))) {
        throw new Error("A share's QR code did not scan back to its own data. Not safe to print.");
      }
      sharePages.push(card.page);
    });
  }
  return {
    settings,
    payload,
    passphrase,
    words,
    shareBytes,
    sheetPages: sheet.pages,
    sharePages,
    confirmed: false,
  };
}

// ---- result view ----

function showResult(output: HTMLElement, result: Result, startOver: () => void): void {
  const { settings } = result;
  const sheetSvgs = result.sheetPages.map(renderPageSvg);
  const shareSvgs = result.sharePages.map(renderPageSvg);
  const allSvgs: Element[] = [...sheetSvgs, ...shareSvgs];
  const fp = fingerprint(result.payload);

  const wordGrid = h(
    "ol",
    { class: "words" },
    ...result.words.map((word) => h("li", {}, h("span", { class: "mono" }, word))),
  );
  const guidance =
    settings.handling === "separate"
      ? "Write these words on a separate card or keep them in a password manager: not on the sheet, and not on the same printer."
      : settings.handling === "handwrite"
        ? "Write these words in the box at the bottom of the printed sheet, in order."
        : `The passphrase is split into ${settings.total} shares (any ${settings.threshold} restore it). Hand out the share cards; do not keep this screen or the words.`;
  const unknown = unknownWords(result.passphrase);

  const confirmInput = h("input", {
    type: "text",
    spellcheck: "false",
    autocomplete: "off",
    autocapitalize: "off",
    placeholder: "Type the words back, in order",
  });
  const confirmButton = h("button", { type: "button" }, "Check my copy");
  const confirmMessage = h("div", {});
  const downloads = h("div", { class: "actions" });

  const paperName = settings.paper === "a4" ? "A4" : "Letter";
  const pdfOf = (pages: Result["sheetPages"], title: string) => renderPdf(pages, title);

  const renderDownloads = () => {
    const enabled = result.confirmed;
    const sheetButton = h(
      "button",
      { class: "primary", type: "button", disabled: !enabled },
      "Download sheet PDF",
    );
    sheetButton.addEventListener("click", () => {
      download(
        `crypt-sheet-${fp}.pdf`,
        pdfOf(result.sheetPages, `crypt sheet ${fp}`),
        "application/pdf",
      );
    });
    const printButton = h("button", { type: "button", disabled: !enabled }, "Print sheet");
    printButton.addEventListener("click", () => printOnly(sheetSvgs, allSvgs, settings.paper));
    const parts: Array<HTMLElement | string> = [sheetButton, printButton];
    if (result.sharePages.length > 0) {
      const all = h(
        "button",
        { type: "button", disabled: !enabled },
        `Download all ${result.sharePages.length} share cards (PDF)`,
      );
      all.addEventListener("click", () => {
        download(
          `crypt-shares-${fp}.pdf`,
          pdfOf(result.sharePages, `crypt shares ${fp}`),
          "application/pdf",
        );
      });
      parts.push(all);
    }
    replace(downloads, ...parts);
  };
  renderDownloads();

  confirmButton.addEventListener("click", async () => {
    replace(confirmMessage);
    const typed = confirmInput.value;
    if (normalizePassphrase(typed) !== normalizePassphrase(result.passphrase)) {
      const bad = unknownWords(typed);
      replace(
        confirmMessage,
        notice(
          "error",
          bad.length > 0
            ? `That does not match. Not on the word list: ${bad.join(", ")}.`
            : "That does not match the passphrase shown. Check the order and spelling.",
        ),
      );
      return;
    }
    confirmButton.disabled = true;
    const progress = progressBlock("Opening the sheet with what you typed…");
    replace(confirmMessage, progress.root);
    await nextPaint();
    try {
      const opened = await decrypt(result.payload, typed, progress.set);
      if (opened !== settings.secret)
        throw new Error("The decrypted text differs from what you entered.");
      result.confirmed = true;
      replace(
        confirmMessage,
        notice(
          "ok",
          "Verified: the sheet opens with the passphrase as you wrote it. PDF and print are unlocked.",
        ),
      );
      renderDownloads();
    } catch (error) {
      const message = error instanceof CryptError ? error.message : String(error);
      replace(confirmMessage, notice("error", message));
    } finally {
      confirmButton.disabled = false;
    }
  });

  const shareButtons =
    result.sharePages.length > 0
      ? h(
          "div",
          { class: "card-sub" },
          h("h3", {}, "Share cards"),
          h("p", { class: "hint" }, "Each share is its own page: give each holder only theirs."),
          h(
            "div",
            { class: "actions" },
            ...result.sharePages.map((page, i) => {
              const print = h("button", { type: "button" }, `Print share ${i + 1}`);
              print.addEventListener("click", () => {
                if (!result.confirmed) {
                  replace(
                    confirmMessage,
                    notice("warn", "Verify your passphrase copy first (above)."),
                  );
                  return;
                }
                printOnly([shareSvgs[i] as Element], allSvgs, settings.paper);
              });
              const save = h("button", { type: "button" }, `Share ${i + 1} PDF`);
              save.addEventListener("click", () => {
                if (!result.confirmed) {
                  replace(
                    confirmMessage,
                    notice("warn", "Verify your passphrase copy first (above)."),
                  );
                  return;
                }
                download(
                  `crypt-share-${i + 1}of${settings.total}-${fp}.pdf`,
                  renderPdf([page], `crypt share ${i + 1}`),
                  "application/pdf",
                );
              });
              return h("span", { class: "pair" }, save, print);
            }),
          ),
          notice(
            "warn",
            "Printing shares puts them through the printer's memory. Handwriting each share's text from the screen is safer for a high-value secret.",
          ),
        )
      : null;

  const startOverButton = h(
    "button",
    { type: "button", class: "danger" },
    "Start over (clear everything)",
  );
  startOverButton.addEventListener("click", startOver);

  replace(
    output,
    h(
      "section",
      { class: "card" },
      h("h2", {}, "Your passphrase"),
      h("p", {}, guidance),
      wordGrid,
      unknown.length > 0
        ? notice("warn", `Not on the EFF list (dice typo?): ${unknown.join(", ")}`)
        : null,
      h(
        "p",
        { class: "hint" },
        `${result.words.length} words, about ${Math.round(result.words.length * BITS_PER_WORD)} bits. Sheet id ${fp}. This is the only time the words are shown.`,
      ),
      h("h3", {}, "Check your copy"),
      h("div", { class: "row" }, confirmInput, confirmButton),
      confirmMessage,
      downloads,
      shareButtons,
    ),
    h(
      "section",
      { class: "card" },
      h("h2", {}, `Preview (${paperName})`),
      notice(
        "ok",
        `The QR code was decoded back from its own pixels and matches (${plural(result.payload.length, "byte")} of ciphertext).`,
      ),
      h(
        "div",
        { class: "papers" },
        ...allSvgs.map((svg) => h("div", { class: "paper-wrap" }, svg)),
      ),
    ),
    h("div", { class: "actions" }, startOverButton),
  );
  output.scrollIntoView({ block: "start", behavior: "smooth" });
}
