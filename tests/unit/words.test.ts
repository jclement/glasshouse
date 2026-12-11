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
