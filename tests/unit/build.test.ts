// The inputs that change the published bytes.

import { expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { build } from "../../scripts/build.ts";

test("an empty CRYPT_SITE builds the same bytes as an unset one", async () => {
  const dir = mkdtempSync(join(tmpdir(), "crypt-build-"));
  const before = process.env.CRYPT_SITE;
  try {
    delete process.env.CRYPT_SITE;
    const unset = await build({ outDir: dir });
    process.env.CRYPT_SITE = "";
    const empty = await build({ outDir: dir });
    expect(empty.sha256).toBe(unset.sha256);
  } finally {
    if (before === undefined) delete process.env.CRYPT_SITE;
    else process.env.CRYPT_SITE = before;
    rmSync(dir, { recursive: true, force: true });
  }
});
