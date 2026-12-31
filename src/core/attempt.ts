// Opening a sheet with typed words that may contain slips: which readings to try, in what order.

import { CryptError, decrypt, type Progress } from "./format.ts";
import { correctPassphrase } from "./words.ts";

export interface Opened {
  text: string;
  /** How many typed words were read as their closest list word; 0 if it opened exactly as typed. */
  corrected: number;
}

/**
 * Tries the corrected reading first (the likelier one), then the words as typed, so a passphrase
 * that is not from the list still opens its sheet. Returns null if `cancelled` says so between the
 * two. Throws the CryptError of the last attempt if neither opens it.
 */
export async function openTyped(
  payload: Uint8Array,
  typed: string,
  onProgress: Progress,
  cancelled: () => boolean,
  attempt: typeof decrypt = decrypt,
): Promise<Opened | null> {
  const { corrections, passphrase } = correctPassphrase(typed);
  if (passphrase === null) return { text: await attempt(payload, typed, onProgress), corrected: 0 };
  try {
    const text = await attempt(payload, passphrase, (done) => onProgress(done / 2));
    return { text, corrected: corrections.length };
  } catch (error) {
    if (!(error instanceof CryptError && error.kind === "auth")) throw error;
  }
  if (cancelled()) return null;
  const text = await attempt(payload, typed, (done) => onProgress(0.5 + done / 2));
  return { text, corrected: 0 };
}
