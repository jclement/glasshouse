// Reproducibility check: build twice, from scratch, into separate directories, and require the
// outputs to be byte-identical. If they are not, something nondeterministic has crept into the
// build, and the published hash would not be something anyone else could reproduce.

import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const ROOT = resolve(import.meta.dir, "..");
const FILES = ["crypt.html", "index.html", "SHA256SUMS", "_headers"];

// The second build runs from a different working directory on purpose: the output must not depend
// on where the build was started.
async function buildInto(dir: string, cwd: string): Promise<void> {
  const proc = Bun.spawn(["bun", join(ROOT, "scripts/build.ts")], {
    cwd,
    env: { ...process.env, CRYPT_OUT: dir },
    stdout: "ignore",
    stderr: "inherit",
  });
  if ((await proc.exited) !== 0) throw new Error("build failed");
}

const a = mkdtempSync(join(tmpdir(), "crypt-repro-a-"));
const b = mkdtempSync(join(tmpdir(), "crypt-repro-b-"));
try {
  await buildInto(a, ROOT);
  await buildInto(b, tmpdir());
  let different = 0;
  for (const name of FILES) {
    const same = Buffer.compare(readFileSync(join(a, name)), readFileSync(join(b, name))) === 0;
    console.log(`${same ? "same     " : "DIFFERENT"}  ${name}`);
    if (!same) different++;
  }
  if (different > 0) process.exit(1);
  console.log("reproducible: two independent builds are byte-identical");
} finally {
  rmSync(a, { recursive: true, force: true });
  rmSync(b, { recursive: true, force: true });
}
