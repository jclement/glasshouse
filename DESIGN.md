# Design

## Goal and non-goals

A person pastes a small secret, gets a printable sheet, and can restore the secret years later
from the sheet and a passphrase, with no server, account or network. The tool must be small
enough to audit and its network silence must be checkable, not promised.

Not goals: large files (a QR holds about a kilobyte comfortably), key rotation, accounts, sync, or
protecting a compromised computer.

## Architecture

```
src/
  main.ts            page chrome, tabs, #fragment routing, network self-probe
  core/              pure logic; imported by tests directly, no DOM
    format.ts        the encrypted payload (scrypt + XChaCha20-Poly1305)
    base32.ts        Crockford base32 + per-line checksums (printed text format)
    words.ts         EFF Diceware: generation, dice input, passphrase normalization
    shamir.ts        GF(256) secret sharing + share container
    input.ts         pasted/typed/scanned text -> sheet or share
    qr.ts            QR build (mixed segments), density bands, rasterize for self-check
    draw.ts          display list: the one description of a printed page
    sheet.ts         layout of the sheet and share cards into the display list
    pdf.ts           hand-written PDF writer for the display list
    selftest.ts      known-answer tests run in the user's browser
  ui/                DOM code: encrypt, decrypt, about(verify), scan, preview(SVG), widgets
  vendor/            verbatim upstream files (see its README)
scripts/             build, audit, repro, dev, deploy
tools/reference-decrypt.py   independent decryptor written from the printed spec
tests/unit, tests/e2e
```

Data flow, encrypt: text -> `encrypt` -> payload bytes -> base32 -> QR + numbered lines ->
display list -> SVG preview and PDF. Decrypt reverses it. The passphrase is only ever a string in
memory; the key is zeroed after use.

## The format (crypt/1)

Payload bytes: `01 | 01 | log2N | r | p | salt[16] | nonce[24] | ciphertext | tag[16]`. Key is
`scrypt(utf8(normalized passphrase), salt, N=2^log2N, r, p, 32)`. Cipher is XChaCha20-Poly1305 with
the 45 header bytes as associated data. Default cost: N=2^17, r=8, p=1 (128 MiB). The printed sheet
repeats this so the format survives the website.

Share bytes: `81 | k | n | x | setId[4] | check[4] | y...`, where `setId` is the first four bytes of
the payload's SHA-256 (so shares can be matched to their sheet) and `check` is the first four
bytes of the SHA-256 of the secret (so "wrong shares" is distinguishable from "wrong passphrase").

## Key decisions

1. **One HTML file, vanilla TypeScript, no framework.** The house default is React + Tailwind;
   here the shipped file is the audit surface, and a framework would be most of it. Dependencies:
   two small `@noble` libraries, `jsqr`, and two vendored files.
2. **CSP computed from the file.** `build.ts` hashes the exact inlined script and style and puts
   `connect-src 'none'`, `default-src 'none'` in a `<meta>` (works from `file://`) and in `_headers`.
   The page then tries to break its own policy (selfcheck.ts) and shows the result. Only that file,
   and the audit allowlist, may use `fetch` or `Image`.
3. **Not minified.** Someone verifying the shipped file should be able to read it.
4. **scrypt, not Argon2.** Memory-hard, in `@noble/hashes`, in Python's standard library, so the
   reference decryptor needs nothing installed. Parameters travel in the header, bounded on read
   (a crafted link must not be able to demand gigabytes).
5. **XChaCha20-Poly1305.** 192-bit random nonces are safe without a counter, and the construction
   is simple enough to reimplement from the spec (the Python reference is 60 lines of it).
6. **Passphrase never in the ciphertext sheet by default.** Printed passphrases would put the key
   through the same printer memory the encryption is meant to make harmless. Handwriting it on the
   sheet is allowed, with a warning, because it is a legitimate trade for some uses.
7. **Shamir over the passphrase, not the secret.** The sheet stays one artifact; shares are small
   and the QR/text path is shared with the sheet.
8. **Base32 under the QR, mixed-mode QR.** The URL prefix is a byte segment, the payload an
   alphanumeric segment (5.5 bits/char), roughly a third smaller than all-bytes. `#` keeps the
   payload in the URL fragment, which browsers never send to servers.
9. **Line checksums.** A typo is reported as "line 07", not as a generic decryption failure.
10. **Retype-to-verify.** PDF and print stay locked until the person retypes the passphrase and a
    real decryption succeeds, since a miscopied passphrase is the usual way these sheets fail.
11. **Own PDF writer.** A few hundred lines for rectangles and standard fonts, deterministic and
    with a vector QR. The preview is the same display list as the PDF.
12. **Deterministic build.** No timestamps; the commit id is the only variable, so the same commit
    always gives the same bytes. `deploy` refuses a dirty tree.

## Threat model

Protects: the secret from anyone who gets the sheet but not the passphrase (including a printer's
memory, a burglar, a cloud backup of the PDF), assuming a random passphrase of 6+ Diceware words.
Detects: tampering and typos (authenticated encryption, per-line checks).

Does not protect: a compromised browser or computer; anyone with sheet **and** passphrase;
passphrase loss (no recovery by design); the length of the secret (ciphertext length is visible);
the label text (printed in the clear). A hostile copy of the site could ship different code, which
is exactly what the CSP, the published hashes and the reproducible build exist to make detectable;
keeping a verified local copy removes the dependency altogether.

## Known limitations

- Not independently audited.
- One QR only: about 1 KB of secret at a comfortable scan density, 2 KB at a dense one. Larger
  secrets are refused rather than split.
- PDF text is Latin-1 (standard fonts); other characters in the label print as `?`, and the UI says so.
- Printing shares or a sheet exposes them to the printer; the UI says that handwriting is safer.
- Camera scanning needs a secure context; from `file://` some browsers will not allow it. The
  photo upload and typed lines are the fallbacks.
- Bundled `jsqr` is the largest dependency (the browser's `BarcodeDetector` is used first where it
  exists).
