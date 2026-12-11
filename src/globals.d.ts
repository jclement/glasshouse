// Ambient declarations: text imports handled by the bundler, and constants the build injects.

declare module "*.txt" {
  const text: string;
  export default text;
}

/** Replaced at build time by scripts/build.ts (esbuild `define`). */
declare const __CRYPT_VERSION__: string;
declare const __CRYPT_COMMIT__: string;
declare const __CRYPT_SITE__: string;
declare const __CRYPT_REPO__: string;
