# Glasshouse

Turn a small secret into a printable **break-glass sheet**: a QR code plus typeable text that only
a random Diceware passphrase can open. Static, offline, and verifiable: the whole app is **one
HTML file** that the browser forbids from touching the network.

**https://crypt.owg.me**

```
secret ──► scrypt + XChaCha20-Poly1305 ──► QR + checksummed text ──► PDF ──► paper
                     ▲
        8 random Diceware words (kept OFF the sheet, or split into shares)
```

## Why

Recovery codes, a seed phrase, the safe combination: things you need in an emergency, on the one
day your password manager, phone and cloud are not there. Paper survives all of that. Encrypted
paper survives it even if the printer keeps a copy or a burglar finds the drawer.

- **Printing is safe**: the sheet holds only ciphertext. The passphrase is never printed unless you
  choose to handwrite it on the sheet.
- **Restoring works offline**: open your saved `crypt.html` and paste or type the sheet's lines.
  (Scanning the QR with a phone opens the live website, which is a convenience: a website can
  change owners, and a saved file cannot.) The sheet prints the full format spec, and
  `tools/reference-decrypt.py` is an independent decryptor, so it still opens even if this website
  is gone; its `shares` command reads passphrase shares from standard input. (Passing them as
  arguments still works, but puts them in your shell history, and it says so.)
- **Passphrase handling is your call**: keep it separately, handwrite it on the sheet (simplest,
  weakest), or split it into Shamir shares (any _k_ of _n_) printed as separate cards.
- **Physical dice supported**: type your own rolls instead of trusting the computer's randomness.

## Verifying it does not phone home

A web page cannot prove its own honesty, so the checks are layered, each independent:

1. **The browser enforces it.** The page carries `Content-Security-Policy: default-src 'none';
   connect-src 'none'; …` with hashes of the exact inlined script and style. The **Verify** tab
   tries to make requests and shows the browser refusing them, and the header pill says so.
2. **A static audit** (`mise run audit`) is a tripwire over our code and dependencies: it fails the
   build on the usual network and navigation patterns (fetch, sockets, WebRTC, `location`
   assignments, `open()`, synthetic clicks, markup injection) appearing outside the probe and the
   download helper, on a URL that is not allowlisted, or on a loosened CSP. It catches the obvious
   forms, not every possible one: it is a pattern scan, not a data-flow analysis, and its own tests
   feed it hostile code and require it to fail. (CSP cannot stop a page navigating away with data
   in the URL, so that is covered here and by the open source, not by the browser.)
3. **Browser tests** open the built file, use it end to end, and assert nothing non-local was
   allowed out, on every page it opens, restores included (`mise run test:e2e`, Chromium only).
4. **Reproducible builds**: `mise run repro` builds twice and requires identical bytes. A tagged
   release (`v*`) publishes `SHA256SUMS` and a GitHub build attestation, so you can rebuild a tag
   and compare (the footer of the page names the commit it was built from, which you can also
   check out and rebuild with `CRYPT_SITE=https://crypt.owg.me/`, since the site address is part of
   the file; `export MISE_DISABLE_TOOLS=npm:wrangler` first skips the deploy tool, which a rebuild does
   not need):

   ```
   curl -fsSLO https://crypt.owg.me/crypt.html
   shasum -a 256 crypt.html
   gh attestation verify crypt.html --repo jclement/glasshouse
   ```
5. **Keep your own copy.** Download `crypt.html` once, verify it, store it with the sheet. It runs
   from disk with no network, ever.

**Browser extensions can read the page.** The policy above governs the page, not your extensions;
one with page access can see what you type. For real secrets use a clean profile or a private
window with extensions disabled (and a saved local copy of `crypt.html`).

See `DESIGN.md` for the format and the threat model, and what this does **not** protect against.

## Develop

```
mise run setup      # install dependencies
mise run dev        # rebuild on change, serve dist/ on :5173 (run in its own terminal tab)
mise run check      # the gate: typecheck, lint, unit tests, audit, repro, browser tests
```

| Task                       | What it does                                                                                  |
| -------------------------- | --------------------------------------------------------------------------------------------- |
| `setup`                    | `bun install --frozen-lockfile`                                                               |
| `build`                    | build `dist/` (`crypt.html`, `index.html`, `SHA256SUMS`, `_headers`)                          |
| `dev`                      | rebuild on change and serve `dist/` on `$PORT` (default 5173)                                 |
| `test`                     | unit tests: crypto, formats, Shamir, QR decode round trips, PDF structure, Python cross-check |
| `test:e2e`                 | Playwright against the built file: encrypt, PDF, scan, restore, shares, dice, no-network      |
| `typecheck`, `lint`, `fmt` | `tsc`, `biome check`, `biome check --write`                                                   |
| `audit`                    | static no-network audit of source and built file                                              |
| `repro`                    | build twice, require byte-identical output                                                    |
| `check`                    | all of the above                                                                              |
| `deploy`                   | deploy `dist/` to Cloudflare (clean tree only)                                                |
| `release`                  | interactive: bump the version, tag, push (CI builds, attests, deploys)                        |
| `dev:reset`                | remove `dist/`, `.wrangler/`, `test-results/`                                                 |

Browser tests use Playwright's Chromium (`CRYPT_CHROMIUM` overrides the path). They also need
`pdftoppm` and `pdftotext` (poppler) to turn the PDF back into pixels and text.

There are no environment variables and no secrets. Build-time overrides: `CRYPT_SITE` (the URL put
in QR codes, default `https://crypt.owg.me/`), `CRYPT_COMMIT`, `CRYPT_OUT`. The first two change the
bytes, so `mise run deploy` refuses to run with either set.

## Deployment

Cloudflare Workers static assets, no Worker code: `wrangler.toml` serves `dist/` at
`crypt.owg.me`. The `_headers` file carries the same CSP as the page. `mise run deploy` refuses a
dirty tree, so the deployed hash always matches a commit. Tagged releases deploy from CI, and only
after the release files have been published.

## Status

Not independently audited. It uses audited, widely used primitives (`@noble/*`) in a deliberately
plain construction, and is cross-checked against an independent implementation, but treat it as you
would any new crypto tool: test a restore before relying on a sheet, and keep the passphrase safe.

## Licence

MIT, (C) 2026 Jeff Clement. Third-party notices: `NOTICES.md`.
