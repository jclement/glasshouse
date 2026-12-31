// Diceware passphrases from the EFF large word list (7776 words, 5 dice each).
//
// A passphrase can come from the computer's CSPRNG or from physical dice the user rolled and
// typed in. Either way the words are the whole secret: the key is derived from the normalized
// text, so `normalizePassphrase` is part of the file format, not a UI nicety.

import { randomBytes } from "@noble/hashes/utils.js";
import rawList from "../vendor/eff_large_wordlist.txt";

export const WORD_COUNT = 7776;
/** log2(7776): bits of entropy contributed by each word. */
export const BITS_PER_WORD = Math.log2(WORD_COUNT);
export const MIN_WORDS = 6;
export const DEFAULT_WORDS = 8;
export const MAX_WORDS = 12;

interface WordEntry {
  dice: string;
  word: string;
}

const entries: WordEntry[] = rawList
  .split("\n")
  .map((line) => line.trim())
  .filter((line) => line.length > 0)
  .map((line) => {
    const [dice = "", word = ""] = line.split(/\s+/);
    return { dice, word };
  });

if (entries.length !== WORD_COUNT) {
  throw new Error(`EFF word list should have ${WORD_COUNT} entries, found ${entries.length}.`);
}

/** The words in dice order (11111 first, 66666 last). */
export const WORDLIST: readonly string[] = entries.map((entry) => entry.word);
const wordSet = new Set(WORDLIST);
// Four list words contain a hyphen (drop-down, felt-tip, t-shirt, yo-yo). They are single words,
// so a hyphen between two parts that form one of them must not be treated as a separator.
const hyphenatedWords = new Set(WORDLIST.filter((word) => word.includes("-")));
const wordByDice = new Map(entries.map((entry) => [entry.dice, entry.word]));

export type RandomBytes = (length: number) => Uint8Array;

/**
 * Uniform integer in [0, limit) by rejection sampling, so no word is even slightly more likely
 * than another (a plain `% 7776` would favour the low indexes).
 */
export function randomIndex(limit: number, random: RandomBytes = randomBytes): number {
  const range = 0x1_0000;
  const accepted = range - (range % limit);
  for (;;) {
    const bytes = random(2);
    const value = ((bytes[0] ?? 0) << 8) | (bytes[1] ?? 0);
    if (value < accepted) return value % limit;
  }
}

/** Picks `count` words uniformly at random. */
export function generateWords(count: number, random: RandomBytes = randomBytes): string[] {
  const words: string[] = [];
  for (let i = 0; i < count; i++) words.push(WORDLIST[randomIndex(WORD_COUNT, random)] ?? "");
  return words;
}

export class DiceError extends Error {}

/**
 * Turns typed dice rolls into words. Accepts groups of five digits 1-6 separated by anything
 * ("43521 11635 ..."), the way the EFF list is printed.
 */
export function wordsFromDice(rolls: string): string[] {
  const groups = rolls.split(/[^0-9]+/).filter((group) => group.length > 0);
  return groups.map((group, index) => {
    const word = wordByDice.get(group);
    if (!word) {
      throw new DiceError(
        `Roll group ${index + 1} ("${group}") must be five dice, each 1-6, like 43521.`,
      );
    }
    return word;
  });
}

// "tshirt" and "felttip" read as the list word with its hyphen. "yoyo" is itself a list word, so it
// is left alone.
const squashedHyphenated = new Map(
  [...hyphenatedWords]
    .map((word) => [word.replace("-", ""), word] as const)
    .filter(([squashed]) => !wordSet.has(squashed)),
);

/**
 * The canonical form that is fed to the key derivation: the words, lowercase, as spelled in the EFF
 * list, joined by single spaces. People type separators freely (spaces, commas, dots, underscores,
 * hyphens and the dashes a phone or word processor substitutes), so all of those are accepted.
 * The four list words that contain a hyphen ("t-shirt") are kept whole however they were typed
 * ("t-shirt", "t shirt", "t\u2013shirt", "tshirt"); the first half of each is not a word of its
 * own, so two list words can never be mistaken for one.
 */
export function normalizePassphrase(input: string): string {
  const parts = input
    .normalize("NFKC")
    .toLowerCase()
    .replace(/[\u2010-\u2015\u2212]/g, "-")
    .split(/[\s,._-]+/)
    .filter((part) => part.length > 0);
  const words: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i] ?? "";
    const joined = `${part}-${parts[i + 1]}`;
    if (hyphenatedWords.has(joined)) {
      words.push(joined);
      i++;
    } else {
      words.push(squashedHyphenated.get(part) ?? part);
    }
  }
  return words.join(" ");
}

/** Words in a passphrase that are not on the EFF list, which usually means a typo. */
export function unknownWords(passphrase: string): string[] {
  const normalized = normalizePassphrase(passphrase);
  if (normalized === "") return [];
  return normalized.split(" ").filter((word) => !wordSet.has(word));
}

/** Swapped neighbours, a missing, extra or wrong letter each cost one. */
function editDistance(a: string, b: string): number {
  const rows = [Array.from({ length: b.length + 1 }, (_, j) => j)];
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    for (let j = 1; j <= b.length; j++) {
      const at = (r: number, c: number) => rows[r]?.[c] ?? 0;
      let best = Math.min(
        at(i - 1, j) + 1,
        (row[j - 1] ?? 0) + 1,
        at(i - 1, j - 1) + (a[i - 1] === b[j - 1] ? 0 : 1),
      );
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        best = Math.min(best, at(i - 2, j - 2) + 1);
      }
      row.push(best);
    }
    rows.push(row);
  }
  return rows[a.length]?.[b.length] ?? 0;
}

/** The list words nearest to a mistyped one: one slip away, or two if the word is long enough. */
function closestWords(word: string): string[] {
  const limit = word.length >= 6 ? 2 : 1;
  let nearest = limit;
  let found: string[] = [];
  for (const candidate of WORDLIST) {
    if (Math.abs(candidate.length - word.length) > nearest) continue;
    const distance = editDistance(word, candidate);
    if (distance > nearest) continue;
    if (distance < nearest) found = [];
    nearest = distance;
    found.push(candidate);
  }
  return found;
}

export interface Correction {
  typed: string;
  /** The nearest list words. Exactly one means it can be corrected without asking. */
  candidates: string[];
}

export interface Corrected {
  corrections: Correction[];
  /** The passphrase with every unknown word replaced, or null if any has no single nearest word. */
  passphrase: string | null;
}

/**
 * Suggests list words for the ones that are not on the list. This is a convenience for the person
 * typing and deliberately NOT part of `normalizePassphrase`, which defines the key: a suggestion
 * is only ever another passphrase to try, and the cipher's tag decides whether it was right.
 */
export function correctPassphrase(input: string): Corrected {
  const words = normalizePassphrase(input).split(" ");
  // No sheet has more words than this; without a ceiling a pasted page would stall the browser.
  if (words.length > MAX_WORDS) return { corrections: [], passphrase: null };
  const corrections: Correction[] = [];
  const fixed = words.map((word) => {
    if (word === "" || wordSet.has(word)) return word;
    const candidates = closestWords(word);
    corrections.push({ typed: word, candidates });
    return candidates.length === 1 ? candidates[0] : null;
  });
  const usable = corrections.length > 0 && !fixed.includes(null);
  return { corrections, passphrase: usable ? fixed.join(" ") : null };
}
