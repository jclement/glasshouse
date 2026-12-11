// Build-time constants, with fallbacks so unit tests (which are not bundled) can import the core.

export const VERSION: string =
  typeof __CRYPT_VERSION__ === "string" ? __CRYPT_VERSION__ : "0.0.0-test";
export const COMMIT: string = typeof __CRYPT_COMMIT__ === "string" ? __CRYPT_COMMIT__ : "unknown";

/** Where the decryptor lives; QR codes and sheets point here. */
export const SITE_URL: string =
  typeof __CRYPT_SITE__ === "string" ? __CRYPT_SITE__ : "https://crypt.owg.me/";

export const REPO_URL: string =
  typeof __CRYPT_REPO__ === "string" ? __CRYPT_REPO__ : "https://github.com/jclement/glasshouse";
