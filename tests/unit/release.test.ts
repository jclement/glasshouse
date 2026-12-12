// The release task is a shell script inside TOML with a JavaScript one-liner inside it. Quoting
// there once turned "\\n" into a real line break, which only the second release would have met.

import { expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const ROOT = resolve(import.meta.dir, "../..");

async function releaseScript(): Promise<string> {
  const config = Bun.TOML.parse(readFileSync(join(ROOT, "mise.toml"), "utf8")) as {
    tasks: { release: { run: string } };
  };
  return config.tasks.release.run;
}

test("the release script is valid bash", async () => {
  const proc = Bun.spawn(["bash", "-n"], {
    stdin: new TextEncoder().encode(await releaseScript()),
    stderr: "pipe",
  });
  expect(await new Response(proc.stderr).text()).toBe("");
  expect(await proc.exited).toBe(0);
});

test("its version bump rewrites package.json and nothing else in it", async () => {
  const program = /node -e '([^']+)'/.exec(await releaseScript())?.[1] ?? "";
  const dir = mkdtempSync(join(tmpdir(), "crypt-release-"));
  try {
    writeFileSync(join(dir, "package.json"), '{\n  "name": "x",\n  "version": "0.1.0"\n}\n');
    const proc = Bun.spawn(["node", "-e", program, "0.1.1"], { cwd: dir, stderr: "pipe" });
    expect(await new Response(proc.stderr).text()).toBe("");
    expect(await proc.exited).toBe(0);
    expect(readFileSync(join(dir, "package.json"), "utf8")).toBe(
      '{\n  "name": "x",\n  "version": "0.1.1"\n}\n',
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
