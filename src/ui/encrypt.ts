// The Encrypt tab: secret in, printable sheet (and passphrase shares) out.
//
// Flow: form -> encrypt (progress) -> the passphrase is shown once and the page is previewed, with
// PDF and print available straight away. An optional "check my copy" step has the person retype
// the passphrase, which runs a real decryption; it is optional because the worst failure of a
// break-glass sheet is a passphrase copied down wrong, but when the words are handwritten onto the
// printed sheet the screen-typed check says nothing about the paper copy.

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
import {
  combineShares,
  packPassphrase,
  parseShare,
  splitSecret,
  unpackPassphrase,
} from "../core/shamir.ts";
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
  /** The label held characters the PDF fonts cannot print; they appear as "?". */
  lossyLabel: boolean;
}

function options(values: Array<[string, string]>, selected: string): HTMLOptionElement[] {
  return values.map(([value, text]) => h("option", { value, selected: value === selected }, text));
}

/** Today's date in the person's own timezone, as YYYY-MM-DD (toISOString would give UTC). */
function localDate(): string {
  const now = new Date();
  const month = String(now.getMonth() + 1).padStart(2, "0");
  const day = String(now.getDate()).padStart(2, "0");
  return `${now.getFullYear()}-${month}-${day}`;
}

/**
 * True if the form no longer describes the sheet on screen. `now` carries the last non-empty secret
 * and rolls: emptying a box after encrypting is sensible housekeeping, but emptying one that had
 * been edited must not make the old sheet look current again.
 */
function formChanged(made: Settings, now: Settings): boolean {
  if (now.secret !== made.secret) return true;
  if (now.label !== made.label || now.paper !== made.paper || now.ecc !== made.ecc) return true;
  if (now.source !== made.source || now.handling !== made.handling) return true;
  if (now.source === "computer" && now.words !== made.words) return true;
  if (now.source === "dice" && now.dice !== made.dice) return true;
  return (
    now.handling === "shares" && (now.threshold !== made.threshold || now.total !== made.total)
  );
}

/** What the Encrypt button says when pressing it again would replace the sheet on screen. */
function renewWarning(hadShares: boolean, makesShares: boolean, dice: boolean): string {
  const words = dice ? "The same rolls give the same words" : "This makes a NEW passphrase";
  // Old and new share cards look alike and cannot be combined, even when the words are the same.
  // Never say to get rid of the old ones: they may be the only way into a sheet already on paper.
  if (hadShares && makesShares) {
    return "This makes a NEW sheet and NEW share cards, which cannot be mixed with the old. Click again";
  }
  if (hadShares) {
    return `${words}. Keep the old share cards while you need the old sheet. Click again to replace it`;
  }
  return `${words}. Click again to replace the sheet`;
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
export function mountEncrypt(root: HTMLElement): { wipe(): void } {
  const secret = h("textarea", {
    rows: 8,
    spellcheck: "false",
    autocomplete: "off",
    autocapitalize: "off",
    autocorrect: "off",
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
  // The rolls ARE the passphrase, so the browser must not remember them in form history.
  const dice = h("textarea", {
    rows: 3,
    spellcheck: "false",
    autocomplete: "off",
    autocapitalize: "off",
    autocorrect: "off",
    placeholder: "43521 16253 55421 …",
  });
  const diceField = field(
    "Dice rolls",
    dice,
    "Roll five dice per word and type each group of five digits (1-6), as in the EFF Diceware list. The number of groups is the number of words.",
  );
  diceField.root.hidden = true;
  const lengthField = field(
    "Length",
    words,
    "Eight words is about 103 bits: far beyond any guessing attack.",
  );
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
    // With dice the rolls decide the length, so the menu would only contradict them.
    lengthField.root.hidden = source.value === "dice";
  });
  handling.addEventListener("change", () => {
    shareRow.hidden = handling.value !== "shares";
  });
  // Whichever menu was just used wins, and the other follows: a choice is never silently undone.
  threshold.addEventListener("change", () => {
    if (Number(threshold.value) > Number(total.value)) total.value = threshold.value;
  });
  total.addEventListener("change", () => {
    if (Number(threshold.value) > Number(total.value)) threshold.value = total.value;
  });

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

  // Encrypting again makes a NEW passphrase and replaces the sheet on screen, so while a result is
  // showing it takes a deliberate second click (a person who only wanted a different paper size
  // would otherwise lose the words they have just written down).
  let shown: ShownResult | null = null;
  let renewArmed = false;
  let renewTimer: ReturnType<typeof setTimeout> | undefined;
  const disarmRenew = () => {
    renewArmed = false;
    clearTimeout(renewTimer);
    button.textContent = "Encrypt";
  };
  let lastSecret = "";
  let lastDice = "";
  secret.addEventListener("input", () => {
    if (secret.value !== "") lastSecret = secret.value;
  });
  dice.addEventListener("input", () => {
    if (dice.value !== "") lastDice = dice.value;
  });
  /** Bumped by every new run and by every reset: a run that finishes under an old one is dropped. */
  let run = 0;
  /** Forgets the secret and the result, including one still being derived. */
  const reset = (message: string) => {
    run++;
    disarmRenew();
    shown = null;
    secret.value = "";
    label.value = "";
    dice.value = "";
    lastSecret = "";
    lastDice = "";
    replace(formMessage);
    replace(output, notice("info", message));
    refreshEstimate();
  };
  const markStale = () => {
    if (!shown) return;
    const now = readSettings();
    const last = { ...now, secret: now.secret || lastSecret, dice: now.dice || lastDice };
    shown.setStale(formChanged(shown.settings, last));
  };
  button.addEventListener("click", async () => {
    if (shown && !renewArmed) {
      renewArmed = true;
      button.textContent = renewWarning(
        shown.settings.handling === "shares",
        handling.value === "shares",
        source.value === "dice",
      );
      renewTimer = setTimeout(disarmRenew, 6000);
      return;
    }
    disarmRenew();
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
    const capacityCheck = estimateCapacity(settings.secret, settings.ecc);
    if (capacityCheck.kind === "error") {
      replace(formMessage, notice("error", capacityCheck.text));
      return;
    }
    button.disabled = true;
    const mine = ++run;
    // Nothing from the sheet being replaced may be saved while its successor is made.
    shown?.setReplacing(true);
    const progress = progressBlock("Deriving the key (memory-hard, takes a few seconds)…");
    replace(formMessage, progress.root);
    await nextPaint();
    try {
      const result = await buildResult(settings, chosenWords, progress.set);
      if (mine !== run) return;
      replace(formMessage);
      shown = showResult(output, result, () => reset("Cleared. Your sheet appears here."));
      // The form may have been edited while the key was being derived.
      markStale();
    } catch (error) {
      if (mine !== run) return;
      shown?.setReplacing(false);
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
    lengthField.root,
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
  const formEdited = () => {
    disarmRenew();
    markStale();
  };
  form.addEventListener("input", formEdited);
  form.addEventListener("change", formEdited);
  replace(root, h("div", { class: "split" }, form, output));

  return { wipe: () => reset("Cleared when you left the page. Your sheet appears here.") };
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
    created: localDate(),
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
    const normalized = normalizePassphrase(passphrase);
    shareBytes.push(
      ...splitSecret(
        packPassphrase(normalized),
        handling.threshold,
        handling.total,
        payloadId(payload),
      ),
    );
    // Prove the split before showing it: the first k and the last k shares must both rebuild it.
    for (const subset of [
      shareBytes.slice(0, handling.threshold),
      shareBytes.slice(-handling.threshold),
    ]) {
      const rebuilt = unpackPassphrase(combineShares(subset.map(parseShare)));
      if (rebuilt !== normalized) {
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
      if (!qrDecodesTo(card.qr, encodeBase32(share))) {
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
    lossyLabel: sheet.lossyLabel,
  };
}

// ---- result view ----

interface ShownResult {
  settings: Settings;
  /** Marks the result as made from earlier input, and blocks printing and saving it. */
  setStale(stale: boolean): void;
  /** Blocks printing and saving while a sheet that will replace this one is being made. */
  setReplacing(replacing: boolean): void;
}

function showResult(output: HTMLElement, result: Result, startOver: () => void): ShownResult {
  output.classList.remove("stale");
  const { settings } = result;
  const sheetSvgs = result.sheetPages.map((page) => renderPageSvg(page));
  const shareSvgs = result.sharePages.map((page) => renderPageSvg(page, "share-card"));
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
        : `The passphrase is split into ${settings.total} shares (any ${settings.threshold} restore it). Hand out the share cards; do not keep this screen or the words. This sheet and these cards work only as a set: cards from another run cannot be mixed in.`;

  const confirmInput = h("input", {
    type: "text",
    spellcheck: "false",
    autocomplete: "off",
    autocapitalize: "off",
    autocorrect: "off",
    placeholder: "Type the words back, in order",
  });
  const confirmButton = h("button", { type: "button" }, "Check my copy");
  const confirmMessage = h("div", {});
  confirmInput.addEventListener("input", () => {
    result.confirmed = false;
    replace(confirmMessage);
  });
  const downloads = h("div", { class: "actions" });
  const staleNotice = h("div", { "aria-live": "polite" });

  const paperName = settings.paper === "a4" ? "A4" : "Letter";
  const pdfOf = (pages: Result["sheetPages"], title: string) => renderPdf(pages, title);

  const renderDownloads = () => {
    const sheetButton = h("button", { class: "primary", type: "button" }, "Download sheet PDF");
    sheetButton.addEventListener("click", () => {
      download(
        `crypt-sheet-${fp}.pdf`,
        pdfOf(result.sheetPages, `crypt sheet ${fp}`),
        "application/pdf",
      );
    });
    const printButton = h("button", { type: "button" }, "Print sheet");
    printButton.addEventListener("click", () => printOnly(sheetSvgs, allSvgs, settings.paper));
    const parts: Array<HTMLElement | string> = [sheetButton, printButton];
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
    // Held still while it is checked, so the answer cannot land under different words.
    confirmInput.readOnly = true;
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
        notice("ok", "Verified: the sheet opens with the passphrase exactly as you typed it."),
      );
      renderDownloads();
    } catch (error) {
      const message = error instanceof CryptError ? error.message : String(error);
      replace(confirmMessage, notice("error", message));
    } finally {
      confirmButton.disabled = false;
      confirmInput.readOnly = false;
    }
  });

  const sheetExports = h("fieldset", { class: "bare" }, downloads);
  const shareExports = h("fieldset", { class: "bare" });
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
                printOnly([shareSvgs[i] as Element], allSvgs, settings.paper);
              });
              const save = h("button", { type: "button" }, `Share ${i + 1} PDF`);
              save.addEventListener("click", () => {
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
            "Printing or saving a share puts it in the printer's memory or a Downloads folder that may sync to the cloud. Keep each share's PDF apart from the sheet and from the other shares, and delete the files once printed. Handwriting a share's text from the screen is safer for a high-value secret.",
          ),
        )
      : null;

  const startOverButton = h(
    "button",
    { type: "button", class: "danger" },
    "Start over (clear everything)",
  );
  // The words are shown once, so discarding them takes a deliberate second click.
  let armed = false;
  startOverButton.addEventListener("click", () => {
    if (!armed) {
      armed = true;
      startOverButton.textContent = "Click again to discard the passphrase and start over";
      setTimeout(() => {
        armed = false;
        startOverButton.textContent = "Start over (clear everything)";
      }, 5000);
      return;
    }
    startOver();
  });

  if (shareButtons) shareExports.append(shareButtons);

  replace(
    output,
    staleNotice,
    h(
      "p",
      { class: "print-stale" },
      "Nothing was printed: this sheet is out of date. Press Encrypt again, or undo your change to the form.",
    ),
    h(
      "section",
      { class: "card" },
      h("h2", {}, "Your passphrase"),
      h("p", {}, guidance),
      wordGrid,
      result.lossyLabel
        ? notice(
            "warn",
            'The label has characters the PDF fonts cannot print; they appear as "?". Use plain Latin letters if that matters.',
          )
        : null,
      h(
        "p",
        { class: "hint" },
        `${result.words.length} words, about ${Math.round(result.words.length * BITS_PER_WORD)} bits. Sheet id ${fp}. The words are shown once and are gone when you leave this page.`,
      ),
      sheetExports,
      h(
        "details",
        { class: "optional" },
        h("summary", {}, "Check my copy (optional)"),
        h(
          "p",
          { class: "hint" },
          "Worth doing if you will keep the words somewhere other than this sheet: type them back from what you wrote. If you are handwriting them onto the printed sheet, skip this and test a restore from the paper later; that checks the real copy.",
        ),
        h("div", { class: "row" }, confirmInput, confirmButton),
        confirmMessage,
      ),
      shareExports,
    ),
    h(
      "section",
      { class: "card" },
      h("h2", {}, `Preview (${paperName}), sheet: ${plural(result.sheetPages.length, "page")}`),
      notice(
        "ok",
        `The QR code was decoded back from its own pixels and matches (${plural(result.payload.length, "byte")} of ciphertext).`,
      ),
      h(
        "div",
        { class: "papers" },
        ...sheetSvgs.map((svg) => h("div", { class: "paper-wrap" }, svg)),
        ...shareSvgs.map((svg) => h("div", { class: "paper-wrap share-wrap" }, svg)),
      ),
    ),
    h("div", { class: "actions" }, startOverButton),
  );
  output.scrollIntoView({ block: "start", behavior: "smooth" });

  let stale = false;
  let replacing = false;
  const update = () => {
    const blocked = stale || replacing;
    output.classList.toggle("stale", blocked);
    sheetExports.disabled = blocked;
    shareExports.disabled = blocked;
    replace(
      staleNotice,
      replacing
        ? notice("warn", "Making a new sheet. This one is being replaced: do not use it.")
        : stale
          ? notice(
              "warn",
              "The form has changed since this sheet was made. The sheet below still holds the earlier version, so saving and printing are off. Press Encrypt to make a new one, or undo the change.",
            )
          : null,
    );
  };
  return {
    settings,
    setStale(next) {
      if (next === stale) return;
      stale = next;
      update();
    },
    setReplacing(next) {
      replacing = next;
      update();
    },
  };
}
