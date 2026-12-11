import { describe, expect, test } from "bun:test";
import {
  BITS_PER_WORD,
  DiceError,
  generateWords,
  normalizePassphrase,
  randomIndex,
  unknownWords,
  WORDLIST,
  wordsFromDice,
} from "../../src/core/words.ts";

describe("word list", () => {
  test("is the EFF large list: 7776 distinct words, endpoints as published", () => {
    expect(WORDLIST.length).toBe(7776);
    expect(new Set(WORDLIST).size).toBe(7776);
    expect(WORDLIST[0]).toBe("abacus");
    expect(WORDLIST[7775]).toBe("zoom");
  });

  test("entropy per word is log2(7776)", () => {
    expect(BITS_PER_WORD).toBeCloseTo(12.925, 3);
  });
});

describe("generation", () => {
  test("randomIndex rejects the biased tail", () => {
    // 65535 % 7776 = 3231 > 0, so 0xFFFF must be rejected and the next draw used.
    const draws = [new Uint8Array([0xff, 0xff]), new Uint8Array([0x00, 0x05])];
    let call = 0;
    expect(randomIndex(7776, () => draws[call++] ?? new Uint8Array(2))).toBe(5);
    expect(call).toBe(2);
  });

  test("is uniform enough over many draws (chi-square sanity, 10 buckets)", () => {
    const buckets = new Array(10).fill(0);
    for (let i = 0; i < 20000; i++) buckets[randomIndex(10)]++;
    const expected = 2000;
    const chi = buckets.reduce((sum, n) => sum + (n - expected) ** 2 / expected, 0);
    expect(chi).toBeLessThan(40); // df=9, p=0.00001 is about 33
  });

  test("generateWords returns real words", () => {
    const words = generateWords(8);
    expect(words.length).toBe(8);
    expect(unknownWords(words.join(" "))).toEqual([]);
  });
});

describe("dice", () => {
  test("maps rolls to the published words", () => {
    expect(wordsFromDice("11111 66666")).toEqual(["abacus", "zoom"]);
  });
  test("rejects a roll that is not five dice", () => {
    expect(() => wordsFromDice("11117")).toThrow(DiceError);
    expect(() => wordsFromDice("1111")).toThrow(DiceError);
  });
});

describe("hyphenated list words", () => {
  const hyphenated = WORDLIST.filter((word) => word.includes("-"));

  test("the list has exactly the four hyphenated words the printed spec names", () => {
    expect(hyphenated).toEqual(["drop-down", "felt-tip", "t-shirt", "yo-yo"]);
  });

  test("every word on the list normalizes to itself and is known", () => {
    for (const word of WORDLIST) {
      expect(normalizePassphrase(word)).toBe(word);
      expect(unknownWords(word)).toEqual([]);
    }
  });

  test("a passphrase containing them keeps them whole, however it is separated", () => {
    const expected = "able t-shirt acid yo-yo drop-down felt-tip acorn";
    for (const input of [
      "able t-shirt acid yo-yo drop-down felt-tip acorn",
      "ABLE T-Shirt, acid  Yo-Yo drop-down felt-tip acorn",
      "able-t-shirt-acid-yo-yo-drop-down-felt-tip-acorn",
    ]) {
      expect(normalizePassphrase(input)).toBe(expected);
    }
    expect(unknownWords(expected)).toEqual([]);
  });

  test("also reads them typed with a space, with no separator, or with a phone's dashes", () => {
    const expected = "able t-shirt acid yo-yo drop-down felt-tip acorn";
    for (const input of [
      "able t shirt acid yo yo drop down felt tip acorn",
      "able tshirt acid yo-yo dropdown felttip acorn",
      "able t\u2013shirt acid yo\u2014yo drop\u2010down felt\u2212tip acorn",
    ]) {
      expect(normalizePassphrase(input)).toBe(expected);
    }
  });

  test("never merges two real words, and leaves the list word yoyo alone", () => {
    expect(normalizePassphrase("down shirt tip")).toBe("down shirt tip");
    expect(normalizePassphrase("yoyo")).toBe("yoyo");
    expect(unknownWords("yoyo")).toEqual([]);
    // Every adjacent pair of list words stays two words: the first half of each hyphenated word
    // is not itself a word.
    for (const word of hyphenated) {
      const [first = ""] = word.split("-");
      expect(WORDLIST.includes(first)).toBe(false);
    }
  });

  test("a generated passphrase never raises a false typo warning", () => {
    for (let i = 0; i < 300; i++) {
      expect(unknownWords(generateWords(8).join(" "))).toEqual([]);
    }
  });
});

describe("normalization", () => {
  test("any common separator and case give the same key text", () => {
    const canonical = "abacus abdomen zoom";
    for (const input of [
      "Abacus Abdomen ZOOM",
      "abacus-abdomen-zoom",
      " abacus,abdomen. zoom ",
      "abacus_abdomen\nzoom",
    ]) {
      expect(normalizePassphrase(input)).toBe(canonical);
    }
  });
  test("flags words not on the list", () => {
    expect(unknownWords("abacus abdomne zoom")).toEqual(["abdomne"]);
  });
});
