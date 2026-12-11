import { expect, test } from "bun:test";
import { runSelfTests } from "../../src/core/selftest.ts";

test("every in-browser self-test passes in the test runtime too", async () => {
  const results = await runSelfTests();
  expect(results.length).toBeGreaterThanOrEqual(6);
  for (const result of results)
    expect({ name: result.name, detail: result.detail }).toEqual({
      name: result.name,
      detail: "ok",
    });
});
