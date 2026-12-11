// Dev server: serves dist/ on $PORT (default 5173) and rebuilds when anything in src/ changes.
// Refresh the browser after a rebuild. Run it in its own terminal tab, never in the background.

import { watch } from "node:fs";
import { join, resolve } from "node:path";
import { build } from "./build.ts";

const ROOT = resolve(import.meta.dir, "..");
const port = Number(process.env.PORT ?? 5173);

async function rebuild(): Promise<void> {
  try {
    const result = await build();
    console.log(`rebuilt ${result.sha256.slice(0, 12)}`);
  } catch (error) {
    console.error(`build failed: ${error instanceof Error ? error.message : error}`);
  }
}

await rebuild();
let timer: ReturnType<typeof setTimeout> | undefined;
watch(join(ROOT, "src"), { recursive: true }, () => {
  clearTimeout(timer);
  timer = setTimeout(rebuild, 150);
});

const server = Bun.serve({
  port,
  async fetch(request) {
    const path = new URL(request.url).pathname;
    const file = Bun.file(join(ROOT, "dist", path === "/" ? "index.html" : path));
    if (!(await file.exists())) return new Response("not found", { status: 404 });
    return new Response(file, { headers: { "Cache-Control": "no-store" } });
  },
});
console.log(`crypt dev server: http://localhost:${server.port}/`);
