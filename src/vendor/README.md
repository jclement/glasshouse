# Vendored files

Everything in here is copied verbatim from upstream, so it can be diffed against the source.

| File | Upstream | Pinned | SHA-256 (as downloaded) |
|---|---|---|---|
| `eff_large_wordlist.txt` | https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt (EFF, CC BY 3.0 US) | n/a | `addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e` |
| `qrcodegen.ts` | https://github.com/nayuki/QR-Code-generator `typescript-javascript/qrcodegen.ts` (MIT) | commit `9a217d443937f60cc56c1458c39a211d7f2d3af5` | `239c01a99206650266402e8fe5dd34739e7d4e7190df215412fa0d3e2365afa2` |

Two local changes to `qrcodegen.ts`, nothing else: a `// @ts-nocheck` first line (upstream is not
written for `noUncheckedIndexedAccess`) and a last line `export { qrcodegen };` so the bundler can
import the namespace. To verify, drop those two lines and compare the hash above (a unit test does
this too):

```sh
sed '1d;$d' src/vendor/qrcodegen.ts | shasum -a 256
```

The other bundled code comes from npm, pinned in `bun.lock`: `@noble/hashes` and `@noble/ciphers`
(Paul Miller, audited, zero dependencies) and `jsqr` (QR decoding, used only for the in-app
"does my QR scan back to the same data" check and the camera/photo scanner).
