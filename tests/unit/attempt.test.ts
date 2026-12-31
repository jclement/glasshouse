import { describe, expect, test } from "bun:test";
import { openTyped } from "../../src/core/attempt.ts";
import { CryptError } from "../../src/core/format.ts";

const payload = new Uint8Array(1);
const none = () => {};

/** A stand-in for decrypt that opens for one phrase only and records every phrase tried. */
function lock(opensWith: string, onTry: () => void = none) {
  const tried: string[] = [];
  const open = async (_: Uint8Array, phrase: string) => {
    tried.push(phrase);
    onTry();
    if (phrase !== opensWith) throw new CryptError("auth", "Wrong passphrase");
    return "secret";
  };
  return { tried, open };
}

describe("opening with typed words", () => {
  test("the corrected reading is tried first, and is enough when it is right", async () => {
    const { tried, open } = lock("abacus abdomen");
    const opened = await openTyped(payload, "abacus abdomne", none, () => false, open);
    expect(opened).toEqual({ text: "secret", corrected: 1 });
    expect(tried).toEqual(["abacus abdomen"]);
  });

  test("the words as typed get their turn when the correction is wrong", async () => {
    const { tried, open } = lock("abacus abdomne");
    const opened = await openTyped(payload, "abacus abdomne", none, () => false, open);
    expect(opened).toEqual({ text: "secret", corrected: 0 });
    expect(tried).toEqual(["abacus abdomen", "abacus abdomne"]);
  });

  test("with nothing to correct there is one attempt, and its failure is reported", async () => {
    const { tried, open } = lock("something else");
    await expect(openTyped(payload, "abacus zoom", none, () => false, open)).rejects.toThrow(
      "Wrong passphrase",
    );
    expect(tried).toEqual(["abacus zoom"]);
  });

  test("cleared during the first attempt: no second one", async () => {
    let cleared = false;
    const { tried, open } = lock("abacus abdomne", () => {
      cleared = true;
    });
    expect(await openTyped(payload, "abacus abdomne", none, () => cleared, open)).toBeNull();
    expect(tried.length).toBe(1);
  });

  test("an error that is not a wrong passphrase is not retried", async () => {
    let tries = 0;
    const open = async () => {
      tries++;
      throw new CryptError("format", "damaged");
    };
    await expect(openTyped(payload, "abdomne", none, () => false, open)).rejects.toThrow("damaged");
    expect(tries).toBe(1);
  });
});
