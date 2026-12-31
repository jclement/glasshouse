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
    attempt.ts       which readings of a mistyped passphrase to try, in order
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
the 45 header bytes as associated data. Default cost: N=2^17, r=8, p=1 (128 MiB). On read the
parameters are bounded (log2N 10-18, r 1-8, p 1, and log2N < 16r as scrypt itself requires), so a
crafted link cannot demand gigabytes. The
printed sheet repeats this so the format survives the website.

The normalized passphrase is the words, lowercase, **as spelled in the EFF list**, joined by single
spaces. Four list words contain a hyphen (`drop-down`, `felt-tip`, `t-shirt`, `yo-yo`) and stay
whole; a hyphen between words is accepted as a separator when typing. The sheet prints this rule.

Printed text: Crockford base32 in lines `NN/TT  groups  CC`, where NN is the line, TT the total, and
CC the first 10 bits of SHA-256(`N/T:data`). Carrying the total means a lost trailing line is
reported as "lines missing", not as a wrong passphrase.

Share bytes: `81 | k | n | x | setId[4] | y[128]`, where `setId` is the first four bytes of the
payload's SHA-256 (so shares can be matched to their sheet). What is split is a fixed 128-byte
container: `len | passphrase | zero padding | check`, with `check` the first four bytes of the
SHA-256 of the preceding 124 bytes. The check lives INSIDE the split secret, so a single share
carries no hash of the passphrase and no length that depends on it (an earlier design stored a
hash in the clear in each share, which let a share holder test guesses at SHA-256 speed, skipping
scrypt). A mistyped share is still caught, once k shares are combined. The share format, field and
container are printed on every share card, and `tools/reference-decrypt.py shares …` rebuilds a
passphrase without the app.

## Key decisions

1. **One HTML file, vanilla TypeScript, no framework.** The house default is React + Tailwind;
   here the shipped file is the audit surface, and a framework would be most of it. Dependencies:
   two small `@noble` libraries, `jsqr`, and two vendored files.
2. **CSP computed from the file.** `build.ts` hashes the exact inlined script and style and puts
   `connect-src 'none'`, `default-src 'none'` in a `<meta>` (works from `file://`) and in `_headers`.
   The page then tries to break its own policy (selfcheck.ts), reads the policy text back and
   requires the strict directives exactly (`default-src 'none'`, `connect-src 'none'`,
   `img-src data:`, and no other source anywhere), and shows the result. Blocking one request is
   not enough: a policy that allows a named collector blocks `probe.invalid` too. CSP cannot stop navigation (`location.href = …?secret`), so the audit also forbids
   navigation APIs and programmatic clicks outside the download helper. The audit is a pattern
   tripwire over our code and our dependencies (it catches the obvious forms, not every
   possible one), not a proof; the proof of "no requests" is the browser
   enforcing the policy, which the end-to-end tests observe.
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
   and the text path is shared with the sheet. Share QR codes are the bare base32 text, not a
   link: a phone camera app then shows text instead of opening a browser, so a share never lands
   in the address bar or synced history. Shares are read with the decryptor's own Scan button.
   Sheet QR codes are links (they hold only ciphertext), and the page removes the fragment from
   the address bar once it has read it.
8. **Base32 under the QR, mixed-mode QR.** The URL prefix is a byte segment, the payload an
   alphanumeric segment (5.5 bits/char), roughly a third smaller than all-bytes. `#` keeps the
   payload in the URL fragment, which browsers never send to servers.
9. **Line checksums.** A typo is reported as "line 07", not as a generic decryption failure.
10. **Retype-to-verify is optional, never a gate.** Typing the words back runs a real decryption,
    which catches a miscopied passphrase, but it only checks the copy you typed from the screen.
    When the words will be handwritten onto the printed sheet the meaningful check is a restore
    from the paper, so PDF and print are never locked behind it. "Start over" needs a second click
    because the words are shown once.
11. **Own PDF writer.** A few hundred lines for rectangles and standard fonts, deterministic and
    with a vector QR. The preview is the same display list as the PDF.
12. **Deterministic build.** No timestamps and no dependence on the working directory. The bytes
    depend on the commit and on two overrides, `CRYPT_SITE` and `CRYPT_COMMIT`; published builds use
    neither (`deploy` refuses them), and the Verify tab's rebuild recipe names the site. `mise run
    repro` builds from two directories. `deploy` refuses a dirty tree; releases tag
    `v<package.json version>`, which `mise run release` writes and CI enforces. CI deploys only after
    the release files are published, and compares the live site's hash to the build.
13. **Shares are never bundled.** There is no "download all shares" file, and Ctrl/Cmd+P prints only
    the sheet: a share card prints only from its own button. Printing and saving still put a share
    through a printer or a Downloads folder, which the UI says.
14. **Decrypting forgets.** Clear, and five minutes without keyboard, pointer or touch activity
    anywhere on the Decrypt tab (counted from the last activity, and armed as soon as anything is
    loaded or typed), wipe the secret, the typed passphrase, the shares and the loaded sheet. One
    key derivation runs at a time on the Decrypt tab (Encrypt and "Check my copy" can each run
    their own). Pasted input is size-capped before it is split or hashed. A link may load a sheet
    but never a share, and the typo hint does not spell out a masked passphrase.
    A shown secret is labelled with its sheet id and leaves the screen when another sheet loads, and a
    camera or photo result that arrives after Stop, Clear or a tab change is dropped, as is a photo
    overtaken by something loaded since.
15. **The sheet prefers a saved copy.** Step 1 on a sheet is "open your saved crypt.html"; scanning
    the QR (which opens the live site) is the convenience, with a warning to check the address.
    A sheet cannot print the hash of the app that made it (a page cannot know its own hash), so the
    saved copy is matched to a release by `SHA256SUMS`, not by the paper.
16. **Format compatibility.** Output made before the first review round (commit `c597342`, live
    for about an hour on 2026-12-11) used a different line label, share layout and
    hyphenated-word rule under the same version bytes, and is unsupported: if you printed one in
    that window, make it again. From this point a format change must change the version byte.
17. **A result belongs to the input that made it.** If the form changes after encrypting, the sheet
    on screen is marked as the earlier version and cannot be saved or printed until the form matches
    or a new one is made (also while that new one is being derived), including by Ctrl/Cmd+P (emptying an unedited secret box does not count;
    emptying an edited one does not undo the edit). The "check my copy" verdict is
    cleared by any edit to what was checked.
18. **A read sheet goes straight to the passphrase.** However it arrived (camera, photo, the QR code's
    link, typing), the page closes the camera, says so beside the passphrase box, and scrolls to and
    focuses that box, which on a phone is otherwise below the fold. Part-way through share cards the
    camera stays on for the next card, and a scan that lands while the person is typing in the box
    above does not take the cursor. (iOS does not open the keyboard until the box is tapped: the
    page may focus it, not summon the keyboard.)
19. **Typos are corrected by trying, not by redefining.** `normalizePassphrase` is the format and never
    corrects anything. If every typed word that is not on the list has exactly one nearest list word
    (one slip away, or two for words of six letters or more), Decrypt tries that reading first and
    then the words as typed (`attempt.ts`), so a passphrase that is not from the list still works.
    If any unknown word has none or several, nothing is corrected. A tie of two to four words
    is named for the person to choose from, only while the passphrase is shown; a larger tie names
    just the typed word. Phrases over twelve
    words get no suggestions. The list is public and each try costs a
    full key derivation, so this gives an attacker nothing; the authentication tag decides whether a
    guess was right. The result says a correction was made, because the written copy may be wrong.
    A slip that lands on another list word cannot be seen (about 1 in 200 single-letter slips), and
    "Check my copy" does not correct, since finding slips is its purpose.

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
- **A browser extension can read the page.** The security policy governs the page's own requests,
  not extensions, and an extension with page access can see what you type. For real secrets use a
  clean browser profile or a private window with extensions off, or the saved local copy opened that
  way. This is the most likely real-world leak, and nothing here can prevent it.
- The clipboard is not cleared by Clear, and the OS or a clipboard manager may keep what you copied.
- One QR only: about 1 KB of secret at a comfortable scan density, 2 KB at a dense one. Larger
  secrets are refused rather than split.
- PDF text is Latin-1 (standard fonts); other characters in the label print as `?`, and the UI says so.
- Printing shares or a sheet exposes them to the printer; the UI says that handwriting is safer.
- Camera scanning needs a secure context; from `file://` some browsers will not allow it. The
  photo upload and typed lines are the fallbacks.
- Bundled `jsqr` is the largest dependency (the live camera uses the browser's `BarcodeDetector`
  first where it exists; photos always use `jsqr`).
- The audit is a pattern scan. The deploy job installs `wrangler` from npm without a lockfile for
  its transitive dependencies while holding the Cloudflare token; it is version-pinned only. The
  build and check jobs switch it off (`MISE_DISABLE_TOOLS`), so it never runs beside the attestation.
- Scanning a share with a phone's camera app (rather than the decryptor's Scan button) can offer
  "search the web" or "copy" for the text; the card says not to.
