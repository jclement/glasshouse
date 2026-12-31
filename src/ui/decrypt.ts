// The Decrypt tab: load a sheet (and shares), supply the passphrase, read the secret.
//
// One input accepts everything a person can have: a pasted link, the bare code, the printed
// lines, a camera scan or a photo of the QR code. What it recognises is sorted into "the
// sheet" or "a share", so someone in a hurry never has to say which is which.

import { openTyped } from "../core/attempt.ts";
import { CryptError, decrypt, formatId, parseHeader } from "../core/format.ts";
import { InputError, parseInput } from "../core/input.ts";
import { recoverPassphrase, type Share, ShareError } from "../core/shamir.ts";
import { correctPassphrase, normalizePassphrase, unknownWords } from "../core/words.ts";
import { h, plural, replace } from "./dom.ts";
import { type CameraScan, decodePhoto, startCamera } from "./scan.ts";
import { nextPaint, notice, progressBlock } from "./widgets.ts";

/** Everything sensitive is forgotten after this long with no keyboard, pointer or touch activity. */
const IDLE_CLEAR_MS = 5 * 60 * 1000;
/** More near words than this for one typo is noise, not a suggestion. */
const MAX_SUGGESTIONS = 4;

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((value, i) => value === b[i]);
}

/** How a sheet or share got here, so the page can say "scanned" to someone who scanned. */
type Source = "camera" | "photo" | "link" | "typed";

const ARRIVED: Record<Source, string> = {
  camera: "Scanned. The sheet is in.",
  photo: "Photo read. The sheet is in.",
  link: "QR code read. The sheet is in.",
  typed: "The sheet is in.",
};

interface Loaded {
  bytes: Uint8Array;
  fingerprint: string;
}

export interface DecryptTab {
  /**
   * Feeds text (a link, code or lines) into the tab, as if pasted. Text that arrived in a link's
   * fragment passes `fromLink`: a link may load the sheet but never a share, because shares are
   * not printed as links and a crafted link could otherwise plant one.
   */
  add(text: string, fromLink?: boolean): void;
  /** Forgets everything sensitive, as Clear does. */
  wipe(): void;
  /** Releases the camera (when the tab is hidden). */
  stop(): void;
}

/** Mounts the Decrypt tab into `root`. */
export function mountDecrypt(root: HTMLElement): DecryptTab {
  let sheet: Loaded | null = null;
  let sheetSource: Source = "typed";
  const shares = new Map<number, Share>();
  let camera: CameraScan | null = null;
  /** True while the browser is still asking for camera permission. */
  let starting = false;
  /** Cancels a camera that is still starting, which has no handle to stop yet. */
  let startup: AbortController | null = null;
  // Bumped by Stop, Clear and a tab change (photos also by anything newer being loaded): a camera
  // or photo result from before the bump is dropped.
  let scanGeneration = 0;
  let photoGeneration = 0;
  /** Bumped by every wipe: a decryption that finishes after one shows nothing. */
  let wipes = 0;
  /** True while a key derivation is running, so nothing can start a second 128 MiB one. */
  let busy = false;
  let clearTimer: ReturnType<typeof setTimeout> | undefined;

  const input = h("textarea", {
    rows: 5,
    spellcheck: "false",
    autocomplete: "off",
    autocapitalize: "off",
    autocorrect: "off",
    placeholder: "Paste the link, the code, or the numbered lines from the sheet…",
  });
  const inputMessage = h("div", { "aria-live": "polite" });
  const loadedStatus = h("div", { class: "status" });
  const passphrase = h("input", {
    type: "password",
    spellcheck: "false",
    autocomplete: "off",
    autocapitalize: "off",
    autocorrect: "off",
    placeholder: "The passphrase words",
  });
  const passphraseHint = h("p", { class: "hint" });
  /** Beside the passphrase box: that the sheet is in, and what to do next. */
  const nextStep = h("div", { "aria-live": "polite" });
  const reveal = h("button", { type: "button" }, "Show");
  const decryptButton = h(
    "button",
    { class: "primary", type: "button", disabled: true },
    "Decrypt",
  );
  const resultBox = h("div", {});
  const video = h("video", { class: "camera", playsinline: true, muted: true });
  video.hidden = true;
  const photo = h("input", { type: "file", accept: "image/*", class: "visually-hidden" });
  // A label around the input opens the file chooser natively, with no programmatic click.
  const scanButton = h("button", { type: "button" }, "Scan with camera");
  const photoButton = h("label", { class: "button" }, "Choose a photo of the QR code", photo);
  const scanCardsButton = h("button", { type: "button" }, "Scan share cards");
  const addButton = h("button", { type: "button" }, "Add");

  /** The passphrase to use: rebuilt from shares when enough are loaded, else what was typed. */
  const sharePassphrase = (): {
    value: string | null;
    problem: string | null;
    needed: number;
    inconsistent: number[];
  } => {
    const first = [...shares.values()][0];
    if (!first) return { value: null, problem: null, needed: 0, inconsistent: [] };
    if (shares.size < first.threshold) {
      return { value: null, problem: null, needed: first.threshold, inconsistent: [] };
    }
    try {
      const recovered = recoverPassphrase([...shares.values()]);
      return {
        value: recovered.passphrase,
        problem: null,
        needed: first.threshold,
        inconsistent: recovered.inconsistent,
      };
    } catch (error) {
      return {
        value: null,
        problem: error instanceof ShareError ? error.message : String(error),
        needed: first.threshold,
        inconsistent: [],
      };
    }
  };

  /** What to do now that the sheet is in, in one sentence. */
  const nextInstruction = (
    rebuilt: ReturnType<typeof sharePassphrase>,
    loaded: Loaded,
  ): { kind: "ok" | "warn"; text: string } => {
    const first = [...shares.values()][0];
    if (!first) return { kind: "ok", text: "Now type the passphrase words." };
    if (formatId(first.setId) !== loaded.fingerprint)
      return {
        kind: "warn",
        text: "But the share cards belong to a different sheet. Press Remove shares, or load the sheet they belong to.",
      };
    if (rebuilt.problem)
      return {
        kind: "warn",
        text: "But the share cards do not fit together. Press Remove shares and add them again.",
      };
    if (rebuilt.value !== null)
      return { kind: "ok", text: "The share cards gave the passphrase. Press Decrypt." };
    return {
      kind: "ok",
      text: `${shares.size} of ${rebuilt.needed} share cards read. Add the next one.`,
    };
  };
  let nextShown = "";
  /** What the running camera is asking for; it goes when the camera or the cards do. */
  let scanPrompt: HTMLElement | null = null;

  const refresh = () => {
    const rows: HTMLElement[] = [];
    if (sheet) {
      const { kdf } = parseHeader(sheet.bytes);
      rows.push(
        notice(
          "ok",
          `Sheet loaded. id ${sheet.fingerprint}, ${plural(sheet.bytes.length, "byte")}, scrypt 2^${kdf.logN}.`,
        ),
      );
    } else {
      rows.push(notice("info", "No sheet loaded yet."));
    }
    const first = [...shares.values()][0];
    const rebuilt = sharePassphrase();
    if (first) {
      const have = [...shares.keys()].sort((a, b) => a - b).join(", ");
      const mismatch =
        sheet && formatId(first.setId) !== sheet.fingerprint
          ? ` These shares belong to sheet ${formatId(first.setId)}, not the sheet loaded (${sheet.fingerprint}).`
          : "";
      if (rebuilt.problem) rows.push(notice("error", rebuilt.problem));
      else if (rebuilt.value) {
        rows.push(
          notice(mismatch ? "warn" : "ok", `Shares ${have}: passphrase rebuilt.${mismatch}`),
        );
        if (rebuilt.inconsistent.length > 0) {
          rows.push(
            notice(
              "warn",
              `${rebuilt.inconsistent.length > 1 ? "Shares" : "Share"} ${rebuilt.inconsistent.join(", ")} did not match the rest and ${rebuilt.inconsistent.length > 1 ? "were" : "was"} not used. Check ${rebuilt.inconsistent.length > 1 ? "them" : "it"} for a typo before relying on ${rebuilt.inconsistent.length > 1 ? "them" : "it"}.`,
            ),
          );
        }
      } else
        rows.push(
          notice("info", `Shares ${have}: ${shares.size} of ${rebuilt.needed} needed.${mismatch}`),
        );
      const clear = h("button", { type: "button" }, "Remove shares");
      clear.addEventListener("click", () => {
        shares.clear();
        // A card still being read from a photo must not come back on its own.
        photoGeneration++;
        camera?.forget();
        scanPrompt?.remove();
        refresh();
      });
      rows.push(h("div", { class: "actions" }, clear));
    }
    replace(loadedStatus, ...rows);

    const fromShares = rebuilt.value !== null;
    const opened = resultBox.querySelector("pre") !== null;
    const next = !sheet || opened || busy ? null : nextInstruction(rebuilt, sheet);
    // Rebuilt only when it changes, or a screen reader would repeat it on every key.
    const key = next ? `${sheetSource} ${next.text}` : "";
    if (key !== nextShown) {
      nextShown = key;
      replace(
        nextStep,
        next && notice(next.kind, h("strong", {}, ARRIVED[sheetSource]), ` ${next.text}`),
      );
    }
    scanCardsButton.hidden = !sheet || opened || fromShares || camera !== null;
    passphrase.disabled = fromShares || busy;
    reveal.disabled = fromShares;
    decryptButton.disabled =
      busy || !sheet || (!fromShares && normalizePassphrase(passphrase.value) === "");
    replace(passphraseHint, fromShares ? "Using the passphrase rebuilt from shares." : "");
    const unknown = unknownWords(passphrase.value);
    if (unknown.length > 0 && !fromShares) {
      const { corrections, passphrase: corrected } = correctPassphrase(passphrase.value);
      const willTry = corrected ? " Decrypt will try the closest list words." : "";
      // While the field is masked the hint must not spell out what was typed, nor what it is near.
      const named =
        corrections.length > 0
          ? corrections.map(({ typed, candidates }) =>
              candidates.length > 0 && candidates.length <= MAX_SUGGESTIONS
                ? `${typed} (${candidates.join(" or ")}?)`
                : typed,
            )
          : unknown;
      replace(
        passphraseHint,
        passphrase.type === "text"
          ? `Not on the EFF word list (typo?): ${named.join(", ")}.${willTry}`
          : `${plural(unknown.length, "word")} not on the EFF word list (typo?).${willTry} Press Show to see which.`,
      );
    }
  };

  /** Brings the passphrase step into view once the sheet is in: on a phone it is below the fold. */
  const showNextStep = () => {
    if (!sheet || resultBox.querySelector("pre")) return;
    passphraseCard.scrollIntoView({ block: "start" });
    const target = passphrase.disabled ? decryptButton : passphrase;
    target.focus({ preventScroll: true });
  };

  /** Interprets text and files it as the sheet or a share. Returns true if it was understood. */
  const add = (text: string, source: Source): boolean => {
    replace(inputMessage);
    if (busy) {
      replace(
        inputMessage,
        notice("warn", "A decryption is running. Wait for it to finish, then load again."),
      );
      return false;
    }
    try {
      const parsed = parseInput(text);
      if (parsed.kind === "share" && source === "link") {
        throw new InputError([
          "Shares are never loaded from a link. Use Scan, or paste or type the share here.",
        ]);
      }
      if (parsed.kind === "ciphertext") {
        // A different sheet takes the old one's secret off the screen with it.
        if (sheet && !sameBytes(sheet.bytes, parsed.bytes)) replace(resultBox);
        sheet = { bytes: parsed.bytes, fingerprint: parsed.fingerprint };
        sheetSource = source;
      } else {
        const existing = [...shares.values()][0];
        const sameSet =
          !existing ||
          (formatId(existing.setId) === formatId(parsed.share.setId) &&
            existing.threshold === parsed.share.threshold &&
            existing.total === parsed.share.total &&
            existing.data.length === parsed.share.data.length);
        if (!sameSet) {
          throw new InputError([
            "That share is from a different set than the ones already loaded. Use Remove shares first if you want to start again.",
          ]);
        }
        shares.set(parsed.share.index, parsed.share);
      }
      // Anything loaded now is newer than a photo still being decoded.
      photoGeneration++;
      // Only the draft that was just read: a half-typed card survives a camera scan.
      if (input.value === text) input.value = "";
      // Part-way through a set of share cards the next thing is another card, so stay there.
      const wantsCards = shares.size > 0 && sharePassphrase().value === null;
      const ready = sheet !== null && !wantsCards;
      if (ready) stopCamera();
      refresh();
      // A scan or photo can land after the person has gone back to typing in the box above: their
      // next keys must not end up in the passphrase.
      const typing =
        (source === "camera" || source === "photo") && document.activeElement === input;
      if (ready && !typing) showNextStep();
      armIdle();
      return true;
    } catch (error) {
      const problems = error instanceof InputError ? error.problems : [String(error)];
      replace(inputMessage, notice("error", ...problems.map((problem) => h("div", {}, problem))));
      return false;
    }
  };

  input.addEventListener("paste", () => {
    // The pasted text is not in the box yet when the event fires.
    setTimeout(() => {
      if (input.value.trim() !== "") add(input.value, "typed");
    }, 0);
  });
  addButton.addEventListener("click", () => add(input.value, "typed"));

  reveal.addEventListener("click", () => {
    const hidden = passphrase.type === "password";
    passphrase.type = hidden ? "text" : "password";
    reveal.textContent = hidden ? "Hide" : "Show";
    refresh();
  });
  passphrase.addEventListener("input", () => {
    // A failed attempt's messages describe what was typed then, not what is there now.
    if (!busy && !resultBox.querySelector("pre")) replace(resultBox);
    refresh();
    armIdle();
  });
  passphrase.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !decryptButton.disabled) void runDecrypt();
  });

  const isLoadedSheet = (text: string): boolean => {
    try {
      return sheet !== null && sameBytes(parseInput(text).bytes, sheet.bytes);
    } catch {
      return false;
    }
  };
  /** While the camera stays on: what it just read, and what to hold up (or put right) next. */
  const askForNext = (read: string) => {
    const next = sheet ? nextInstruction(sharePassphrase(), sheet) : null;
    const wanted = !sheet
      ? "Now scan the sheet, or the next share card."
      : shares.size === 0
        ? "Hold up a share card."
        : "Now hold up the next share card.";
    scanPrompt =
      next?.kind === "warn"
        ? notice("warn", `${read} ${next.text}`)
        : notice("ok", `${read} ${wanted}`);
    replace(inputMessage, scanPrompt);
  };
  const stopCamera = () => {
    scanPrompt?.remove();
    startup?.abort();
    scanGeneration++;
    photoGeneration++;
    camera?.stop();
    camera = null;
    video.hidden = true;
    scanButton.textContent = "Scan with camera";
  };
  const scan = async (forCards = false) => {
    if (starting) return;
    replace(inputMessage);
    starting = true;
    scanButton.disabled = true;
    const generation = ++scanGeneration;
    startup = new AbortController();
    try {
      video.hidden = false;
      const started = await startCamera(video, startup.signal, (code) => {
        // The sheet is often still in view when "Scan share cards" is pressed; loading it again
        // would close the camera before a card could be held up.
        if (generation === scanGeneration && forCards && isLoadedSheet(code)) {
          askForNext("That is the sheet.");
          return;
        }
        // add() stops the camera, and so moves the generation on, once there is nothing left to scan.
        if (generation !== scanGeneration || !add(code, "camera")) return;
        if (generation !== scanGeneration) return;
        askForNext("Scanned.");
      });
      // Stopped, cleared or hidden while permission was pending: give the camera straight back.
      if (generation !== scanGeneration) {
        started.stop();
        video.hidden = true;
        return;
      }
      camera = started;
      scanButton.textContent = "Stop camera";
      refresh();
    } catch {
      if (generation !== scanGeneration) return;
      stopCamera();
      replace(
        inputMessage,
        notice(
          "error",
          "The camera is not available here. Type the numbered lines, or choose a photo of the sheet's QR code. Do not photograph share cards: a photo stays in your photo library and in any cloud backup of it.",
        ),
      );
    } finally {
      starting = false;
      startup = null;
      scanButton.disabled = false;
    }
  };
  scanButton.addEventListener("click", () => {
    if (camera) {
      stopCamera();
      refresh();
    } else void scan();
  });
  scanCardsButton.addEventListener("click", () => {
    loadCard.scrollIntoView({ block: "start" });
    void scan(true);
  });
  photo.addEventListener("change", async () => {
    const file = photo.files?.[0];
    photo.value = "";
    if (!file) return;
    const generation = ++photoGeneration;
    try {
      const text = await decodePhoto(file);
      if (generation !== photoGeneration) return;
      if (text === null)
        replace(
          inputMessage,
          notice(
            "error",
            "No QR code found in that photo. Try a sharper, well-lit, straight-on picture.",
          ),
        );
      else add(text, "photo");
    } catch {
      if (generation !== photoGeneration) return;
      replace(inputMessage, notice("error", "That file could not be read as an image."));
    }
  });

  /** True if anything worth forgetting is loaded, typed or on screen. */
  const holdsSomething = () =>
    sheet !== null ||
    shares.size > 0 ||
    passphrase.value !== "" ||
    input.value !== "" ||
    resultBox.childElementCount > 0;

  /** (Re)starts the idle countdown; any activity on the tab calls this. */
  const armIdle = () => {
    clearTimeout(clearTimer);
    if (!busy && holdsSomething()) clearTimer = setTimeout(wipeEverything, IDLE_CLEAR_MS);
  };
  for (const event of ["keydown", "pointerdown", "pointermove", "touchstart", "focusin", "input"]) {
    root.addEventListener(event, armIdle, { passive: true });
  }

  /** Forgets everything sensitive: the secret, the typed passphrase, the shares and the sheet. */
  const wipeEverything = () => {
    wipes++;
    clearTimeout(clearTimer);
    replace(resultBox);
    replace(inputMessage);
    passphrase.value = "";
    passphrase.type = "password";
    reveal.textContent = "Show";
    input.value = "";
    shares.clear();
    sheet = null;
    stopCamera();
    refresh();
  };

  const showSecret = (text: string, sheetId: string, method: string) => {
    const pre = h("pre", { class: "secret" }, text);
    const hide = h("button", { type: "button" }, "Hide");
    const copy = h("button", { type: "button" }, "Copy");
    const clear = h("button", { type: "button", class: "danger" }, "Clear");
    hide.addEventListener("click", () => {
      pre.hidden = !pre.hidden;
      hide.textContent = pre.hidden ? "Show" : "Hide";
    });
    copy.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(text);
        copy.textContent = "Copied";
      } catch {
        // No clipboard permission (common on file://): select the text so Ctrl/Cmd-C works. Text
        // that is hidden cannot be selected, so show it first.
        pre.hidden = false;
        hide.textContent = "Hide";
        const range = document.createRange();
        range.selectNodeContents(pre);
        getSelection()?.removeAllRanges();
        getSelection()?.addRange(range);
        copy.textContent = "Selected: press copy";
      }
    });
    clear.addEventListener("click", wipeEverything);
    armIdle();
    replace(
      resultBox,
      h("h3", {}, `The secret (sheet ${sheetId})`),
      h("p", { class: "hint opened-with" }, method),
      pre,
      h("div", { class: "actions" }, hide, copy, clear),
      h(
        "p",
        { class: "hint" },
        "Clear also forgets the passphrase, shares and sheet, and so does five minutes without touching this page. Neither can clear your clipboard.",
      ),
    );
  };

  const runDecrypt = async () => {
    if (!sheet || busy) return;
    clearTimeout(clearTimer);
    replace(resultBox);
    const rebuilt = sharePassphrase();
    const typed = rebuilt.value ?? passphrase.value;
    // Said with the result, so a rehearsal cannot pass on typed words and be credited to the cards.
    const cards = [...shares.keys()]
      .filter((index) => !rebuilt.inconsistent.includes(index))
      .sort((a, b) => a - b);
    const method =
      rebuilt.value !== null
        ? `Opened with share cards ${cards.join(", ")}.`
        : shares.size > 0
          ? "Opened with the typed words, NOT with the share cards loaded."
          : "Opened with the typed words.";
    const wipedAt = wipes;
    // Taken now: the sheet on screen must be the one that is opened, even if a link arrives later.
    const { bytes: payload, fingerprint: sheetId } = sheet;
    busy = true;
    refresh();
    const progress = progressBlock("Deriving the key (memory-hard, takes a few seconds)…");
    replace(resultBox, progress.root);
    await nextPaint();
    try {
      const opened =
        rebuilt.value !== null
          ? { text: await decrypt(payload, typed, progress.set), corrected: 0 }
          : await openTyped(payload, typed, progress.set, () => wipedAt !== wipes);
      if (opened === null || wipedAt !== wipes) return;
      const { text, corrected } = opened;
      const receipt =
        corrected === 0
          ? ""
          : ` ${plural(corrected, "word")} not on the list ${corrected === 1 ? "was" : "were"} read as the closest list word: check your written copy.`;
      showSecret(text, sheetId, method + receipt);
    } catch (error) {
      if (wipedAt !== wipes) return;
      const message = error instanceof CryptError ? error.message : String(error);
      replace(
        resultBox,
        notice("error", message),
        // The words are named only by the live hint, which follows Hide and corrections.
        rebuilt.value === null && unknownWords(typed).length > 0
          ? notice(
              "warn",
              "Some of what you typed is not on the word list: see the note under the passphrase.",
            )
          : null,
      );
    } finally {
      busy = false;
      refresh();
      armIdle();
    }
  };
  decryptButton.addEventListener("click", () => void runDecrypt());
  const clearAll = h("button", { type: "button", class: "danger" }, "Clear everything");
  clearAll.addEventListener("click", wipeEverything);

  const loadCard = h(
    "section",
    { class: "card step" },
    h("h2", {}, "1. Load the sheet"),
    input,
    h("div", { class: "actions" }, addButton, scanButton, photoButton, clearAll),
    h(
      "p",
      { class: "hint" },
      "Everything here is forgotten after five minutes without touching the page, or when you leave it. Type or scan share cards rather than photographing them.",
    ),
    video,
    inputMessage,
    loadedStatus,
  );
  const passphraseCard = h(
    "section",
    { class: "card step" },
    h("h2", {}, "2. Passphrase"),
    nextStep,
    h("div", { class: "row" }, passphrase, reveal),
    passphraseHint,
    h(
      "p",
      { class: "hint" },
      "Spaces, hyphens between words and capitals do not matter. If the passphrase was split, load the share cards instead.",
    ),
    h("div", { class: "actions" }, decryptButton, scanCardsButton),
    resultBox,
  );
  replace(root, h("div", { class: "split" }, loadCard, passphraseCard));
  refresh();

  return {
    add(text: string, fromLink = false) {
      add(text, fromLink ? "link" : "typed");
    },
    stop() {
      stopCamera();
      refresh();
    },
    wipe: wipeEverything,
  };
}
