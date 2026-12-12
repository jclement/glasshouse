// Deploys dist/ to Cloudflare with wrangler, but only from a clean, committed tree.
//
// The deployed hash must correspond to a commit anyone can check out and rebuild, so a dirty
// tree is refused outright. Releases normally go through CI (see .github/workflows/release.yml),
// which also attests the build; this is the by-hand path.

import { resolve } from "node:path";
import { build } from "./build.ts";

const ROOT = resolve(import.meta.dir, "..");

// These change the bytes, so a deploy made with them could not be rebuilt from its commit.
for (const name of ["CRYPT_COMMIT", "CRYPT_SITE"]) {
  if (process.env[name]) {
    console.error(`${name} is set; unset it. The published site is built from the commit alone.`);
    process.exit(1);
  }
}

const result = await build({ requireClean: true });
console.log(`deploying v${result.version} commit ${result.commit.slice(0, 12)}`);
console.log(`sha256 ${result.sha256}`);

const proc = Bun.spawn(["wrangler", "deploy"], { cwd: ROOT, stdout: "inherit", stderr: "inherit" });
process.exit(await proc.exited);
