// The Decrypt tab: load a sheet (and shares), supply the passphrase, read the secret.
//
// One input accepts everything a person can have: a pasted link, the bare code, the printed
// lines, a camera scan or a photo of the QR code. What it recognises is sorted into "the
// sheet" or "a share", so someone in a hurry never has to say which is which.

import { CryptError, decrypt, formatId, parseHeader } from "../core/format.ts";
import { InputError, parseInput } from "../core/input.ts";
import { combineShares, type Share, ShareError } from "../core/shamir.ts";
import { normalizePassphrase, unknownWords } from "../core/words.ts";
import { h, plural, replace } from "./dom.ts";
import { type CameraScan, decodePhoto, startCamera } from "./scan.ts";
import { nextPaint, notice, progressBlock } from "./widgets.ts";

const AUTO_CLEAR_MS = 5 * 60 * 1000;

interface Loaded {
  bytes: Uint8Array;
  fingerprint: string;
}

export interface DecryptTab {
  /** Feeds text (a link, code or lines) into the tab, as if pasted. */
  add(text: string): void;
}

/** Mounts the Decrypt tab into `root`. */
export function mountDecrypt(root: HTMLElement): DecryptTab {
  let sheet: Loaded | null = null;
  const shares = new Map<number, Share>();
  let camera: CameraScan | null = null;
  let clearTimer: ReturnType<typeof setTimeout> | undefined;

  const input = h("textarea", {
    rows: 5,
    spellcheck: "false",
    autocomplete: "off",
    autocapitalize: "off",
    placeholder: "Paste the link, the code, or the numbered lines from the sheet…",
  });
  const inputMessage = h("div", { "aria-live": "polite" });
  const loadedStatus = h("div", { class: "status" });
  const passphrase = h("input", {
    type: "password",
    spellcheck: "false",
    autocomplete: "off",
    autocapitalize: "off",
    placeholder: "The passphrase words",
  });
  const passphraseHint = h("p", { class: "hint" });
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
  const scanButton = h("button", { type: "button" }, "Scan with camera");
  const photoButton = h("button", { type: "button" }, "Choose a photo of the QR code");
  const addButton = h("button", { type: "button" }, "Add");

  /** The passphrase to use: rebuilt from shares when enough are loaded, else what was typed. */
  const sharePassphrase = (): { value: string | null; problem: string | null; needed: number } => {
    const first = [...shares.values()][0];
    if (!first) return { value: null, problem: null, needed: 0 };
    if (shares.size < first.threshold)
      return { value: null, problem: null, needed: first.threshold };
    try {
      return {
        value: new TextDecoder().decode(combineShares([...shares.values()])),
        problem: null,
        needed: first.threshold,
      };
    } catch (error) {
      return {
        value: null,
        problem: error instanceof ShareError ? error.message : String(error),
        needed: first.threshold,
      };
    }
  };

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
    if (first) {
      const have = [...shares.keys()].sort((a, b) => a - b).join(", ");
      const rebuilt = sharePassphrase();
      const mismatch =
        sheet && formatId(first.setId) !== sheet.fingerprint
          ? ` These shares belong to sheet ${formatId(first.setId)}, not the sheet loaded (${sheet.fingerprint}).`
          : "";
      if (rebuilt.problem) rows.push(notice("error", rebuilt.problem));
      else if (rebuilt.value)
        rows.push(
          notice(mismatch ? "warn" : "ok", `Shares ${have}: passphrase rebuilt.${mismatch}`),
        );
      else
        rows.push(
          notice("info", `Shares ${have}: ${shares.size} of ${rebuilt.needed} needed.${mismatch}`),
        );
      const clear = h("button", { type: "button" }, "Remove shares");
      clear.addEventListener("click", () => {
        shares.clear();
        refresh();
      });
      rows.push(h("div", { class: "actions" }, clear));
    }
    replace(loadedStatus, ...rows);

    const fromShares = sharePassphrase().value !== null;
    passphrase.disabled = fromShares;
    reveal.disabled = fromShares;
    decryptButton.disabled =
      !sheet || (!fromShares && normalizePassphrase(passphrase.value) === "");
    replace(passphraseHint, fromShares ? "Using the passphrase rebuilt from shares." : "");
    const unknown = unknownWords(passphrase.value);
    if (unknown.length > 0 && !fromShares) {
      replace(passphraseHint, `Not on the EFF word list (typo?): ${unknown.join(", ")}`);
    }
  };

  /** Interprets text and files it as the sheet or a share. Returns true if it was understood. */
  const add = (text: string): boolean => {
    replace(inputMessage);
    try {
      const parsed = parseInput(text);
      if (parsed.kind === "ciphertext") {
        sheet = { bytes: parsed.bytes, fingerprint: parsed.fingerprint };
      } else {
        shares.set(parsed.share.index, parsed.share);
      }
      input.value = "";
      refresh();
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
      if (input.value.trim() !== "") add(input.value);
    }, 0);
  });
  addButton.addEventListener("click", () => add(input.value));

  reveal.addEventListener("click", () => {
    const hidden = passphrase.type === "password";
    passphrase.type = hidden ? "text" : "password";
    reveal.textContent = hidden ? "Hide" : "Show";
  });
  passphrase.addEventListener("input", refresh);
  passphrase.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !decryptButton.disabled) decryptButton.click();
  });

  const stopCamera = () => {
    camera?.stop();
    camera = null;
    video.hidden = true;
    scanButton.textContent = "Scan with camera";
  };
  scanButton.addEventListener("click", async () => {
    if (camera) {
      stopCamera();
      return;
    }
    replace(inputMessage);
    try {
      video.hidden = false;
      camera = await startCamera(video, (code) => {
        if (add(code))
          replace(inputMessage, notice("ok", "Scanned. Scan the next code, or stop the camera."));
      });
      scanButton.textContent = "Stop camera";
    } catch {
      stopCamera();
      replace(
        inputMessage,
        notice(
          "error",
          "The camera is not available here. Choose a photo of the QR code, or type the lines.",
        ),
      );
    }
  });
  photoButton.addEventListener("click", () => photo.click());
  photo.addEventListener("change", async () => {
    const file = photo.files?.[0];
    photo.value = "";
    if (!file) return;
    try {
      const text = await decodePhoto(file);
      if (text === null)
        replace(
          inputMessage,
          notice(
            "error",
            "No QR code found in that photo. Try a sharper, well-lit, straight-on picture.",
          ),
        );
      else add(text);
    } catch {
      replace(inputMessage, notice("error", "That file could not be read as an image."));
    }
  });

  const showSecret = (text: string) => {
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
        // No clipboard permission (common on file://): select the text so Ctrl/Cmd-C works.
        const range = document.createRange();
        range.selectNodeContents(pre);
        getSelection()?.removeAllRanges();
        getSelection()?.addRange(range);
        copy.textContent = "Selected: press copy";
      }
    });
    const wipe = () => {
      clearTimeout(clearTimer);
      replace(resultBox);
    };
    clear.addEventListener("click", wipe);
    clearTimer = setTimeout(wipe, AUTO_CLEAR_MS);
    replace(
      resultBox,
      h("h3", {}, "The secret"),
      pre,
      h("div", { class: "actions" }, hide, copy, clear),
      h("p", { class: "hint" }, "This clears itself after five minutes."),
    );
  };

  decryptButton.addEventListener("click", async () => {
    if (!sheet) return;
    replace(resultBox);
    const typed = sharePassphrase().value ?? passphrase.value;
    decryptButton.disabled = true;
    const progress = progressBlock("Deriving the key (memory-hard, takes a few seconds)…");
    replace(resultBox, progress.root);
    await nextPaint();
    try {
      showSecret(await decrypt(sheet.bytes, typed, progress.set));
    } catch (error) {
      const message = error instanceof CryptError ? error.message : String(error);
      const bad = unknownWords(typed);
      replace(
        resultBox,
        notice("error", message),
        bad.length > 0
          ? notice("warn", `Check these words, they are not on the list: ${bad.join(", ")}`)
          : null,
      );
    } finally {
      refresh();
    }
  });

  replace(
    root,
    h(
      "div",
      { class: "split" },
      h(
        "section",
        { class: "card" },
        h("h2", {}, "1. Load the sheet"),
        input,
        h("div", { class: "actions" }, addButton, scanButton, photoButton, photo),
        video,
        inputMessage,
        loadedStatus,
      ),
      h(
        "section",
        { class: "card" },
        h("h2", {}, "2. Passphrase"),
        h("div", { class: "row" }, passphrase, reveal),
        passphraseHint,
        h(
          "p",
          { class: "hint" },
          "Spaces, hyphens and capitals do not matter. If the passphrase was split, load the shares above instead.",
        ),
        h("div", { class: "actions" }, decryptButton),
        resultBox,
      ),
    ),
  );
  refresh();

  return {
    add(text: string) {
      add(text);
    },
  };
}
