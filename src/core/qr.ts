// QR encoding for sheets and shares.
//
// The QR holds a link: the site URL, then '#', then the base32 payload. Everything after the
// '#' never leaves the phone or laptop (browsers do not send fragments to servers), and a plain
// camera app can open it. The '#' is not in the QR alphanumeric set, so the URL prefix goes in a
// byte segment and the payload in an alphanumeric segment: base32 costs 5.5 bits per character
// that way instead of 8, about a third smaller than encoding the whole link as bytes.

import { qrcodegen } from "../vendor/qrcodegen.ts";
import { SITE_URL } from "./constants.ts";

export type EccLevel = "L" | "M" | "Q";

export interface QrMatrix {
  /** Modules per side, excluding the quiet zone. */
  size: number;
  /** QR version 1-40; higher means denser and harder to scan from paper. */
  version: number;
  /** True where the module is dark; indexed [row][column]. */
  modules: boolean[][];
}

/** How comfortable a code is to scan from a printed page. */
export type Density = "ok" | "dense" | "too-large";

const ECC = {
  L: qrcodegen.QrCode.Ecc.LOW,
  M: qrcodegen.QrCode.Ecc.MEDIUM,
  Q: qrcodegen.QrCode.Ecc.QUARTILE,
} as const;

// Versions up to 25 (117 modules) scan readily from a letter-size print on any phone. Beyond 35
// the modules are under a millimetre and the camera needs good light and a steady hand, so
// the UI says so rather than letting someone discover it during an emergency.
const COMFORTABLE_MAX_VERSION = 25;
const DENSE_MAX_VERSION = 35;

export const QUIET_ZONE_MODULES = 4;

/** The text a QR code carries for a given base32 payload. */
export function payloadUrl(code: string, site: string = SITE_URL): string {
  return `${site}#${code}`;
}

/**
 * Builds the QR matrix for a base32 payload, or throws RangeError if it cannot fit.
 *
 * With `asLink` (a sheet) the code is the link `site#code`, so a phone camera opens the decryptor.
 * Without it (a passphrase share) the code is the bare base32 text: a camera app only shows text
 * and opens nothing, so a share never lands in a browser's address bar or synced history. Shares
 * are read with the decryptor's own Scan button.
 */
export function buildQr(
  code: string,
  ecc: EccLevel,
  asLink = true,
  site: string = SITE_URL,
): QrMatrix {
  const prefix = new TextEncoder().encode(`${site}#`);
  const segments = [
    ...(asLink ? [qrcodegen.QrSegment.makeBytes(Array.from(prefix))] : []),
    ...(code === "" ? [] : [qrcodegen.QrSegment.makeAlphanumeric(code)]),
  ];
  const qr = qrcodegen.QrCode.encodeSegments(segments, ECC[ecc], 1, 40, -1, false);
  const modules: boolean[][] = [];
  for (let y = 0; y < qr.size; y++) {
    const row: boolean[] = [];
    for (let x = 0; x < qr.size; x++) row.push(qr.getModule(x, y));
    modules.push(row);
  }
  return { size: qr.size, version: qr.version, modules };
}

/** Classifies a version for the capacity indicator. */
export function densityOf(version: number): Density {
  if (version <= COMFORTABLE_MAX_VERSION) return "ok";
  if (version <= DENSE_MAX_VERSION) return "dense";
  return "too-large";
}

/** Renders the matrix (with quiet zone) to a monochrome bitmap for decoding checks. */
export function rasterize(qr: QrMatrix, scale: number): ImageData {
  const cells = qr.size + QUIET_ZONE_MODULES * 2;
  const side = cells * scale;
  const pixels = new Uint8ClampedArray(side * side * 4).fill(255);
  for (let y = 0; y < qr.size; y++) {
    for (let x = 0; x < qr.size; x++) {
      if (!qr.modules[y]?.[x]) continue;
      for (let dy = 0; dy < scale; dy++) {
        for (let dx = 0; dx < scale; dx++) {
          const px = (QUIET_ZONE_MODULES + x) * scale + dx;
          const py = (QUIET_ZONE_MODULES + y) * scale + dy;
          const at = (py * side + px) * 4;
          pixels[at] = 0;
          pixels[at + 1] = 0;
          pixels[at + 2] = 0;
        }
      }
    }
  }
  return { data: pixels, width: side, height: side, colorSpace: "srgb" } as ImageData;
}
