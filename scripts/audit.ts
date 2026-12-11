// Static no-network audit of the source tree and the built file. The logic is in audit-lib.ts
// (and tested against hostile fixtures); this runs it over the real project.

import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { checkBuilt, scanSource } from "./audit-lib.ts";

const ROOT = resolve(import.meta.dir, "..");

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? walk(path) : [path];
  });
}

const findings = walk(join(ROOT, "src"))
  .filter((path) => path.endsWith(".ts") && !path.endsWith(".d.ts"))
  .flatMap((path) => scanSource(relative(ROOT, path), readFileSync(path, "utf8")));

try {
  findings.push(
    ...checkBuilt(
      readFileSync(join(ROOT, "dist/crypt.html"), "utf8"),
      readFileSync(join(ROOT, "dist/_headers"), "utf8"),
    ),
  );
} catch {
  findings.push({
    where: "dist",
    message: "dist/crypt.html or dist/_headers is missing: run `mise run build` first",
  });
}

if (findings.length > 0) {
  console.error("AUDIT FAILED");
  for (const finding of findings) console.error(`  - ${finding.where}: ${finding.message}`);
  process.exit(1);
}
console.log(
  "audit passed: no network or navigation APIs outside the probe and download helper, only allowlisted URLs, CSP intact and matching the file",
);
