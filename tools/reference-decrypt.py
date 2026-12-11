#!/usr/bin/env python3
"""Independent decryptor for crypt sheets, written from the spec printed on every sheet.

Pure Python 3 standard library (hashlib.scrypt needs an OpenSSL build with scrypt, which is
nearly all of them). It shares no code with the web app, so if this and the app agree, the
printed spec is complete, and if the website is ever gone you can still open your sheet:

    python3 reference-decrypt.py            # then paste the sheet's lines or link, end with Ctrl-D
    python3 reference-decrypt.py LINK_OR_CODE
    python3 reference-decrypt.py shares SHARE SHARE ...   # rebuild a split passphrase, then use it above

Each SHARE is one share's printed lines (or its code) in quotes. The rebuilt passphrase is printed
so you can type it into the prompt above.

The passphrase is read with a hidden prompt (or from $CRYPT_PASSPHRASE for testing).

Format version 1 (see DESIGN.md): header 45 bytes = version 01, kdf 01 (scrypt), log2N, r, p,
salt[16], nonce[24]; then ciphertext and a 16-byte Poly1305 tag. Key = scrypt(UTF-8 of the
passphrase words, lowercase, spelled as in the EFF list and joined by single spaces, salt, N, r, p,
32 bytes). Cipher = XChaCha20-Poly1305 with the 45 header bytes as associated data.
"""

import getpass
import hashlib
import os
import re
import struct
import sys
import unicodedata

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def base32_decode(text):
    text = text.upper().replace("I", "1").replace("L", "1").replace("O", "0")
    text = re.sub(r"\s+", "", text)
    bits, value, out = 0, 0, bytearray()
    for char in text:
        if char not in ALPHABET:
            raise ValueError(f"'{char}' is not a valid character in this code")
        value = (value << 5) | ALPHABET.index(char)
        bits += 5
        if bits >= 8:
            out.append((value >> (bits - 8)) & 255)
            bits -= 8
            value &= (1 << bits) - 1
    if bits >= 5 or value != 0:
        raise ValueError("the end of the code is damaged or incomplete")
    return bytes(out)


def line_check(number, total, data):
    digest = hashlib.sha256(f"{number}/{total}:{data}".encode()).digest()
    top = ((digest[0] << 8) | digest[1]) >> 6
    return ALPHABET[top >> 5] + ALPHABET[top & 31]


def extract_code(text):
    """Accepts a link, a bare code, or the printed lines "01/14  ABCD ... XY"."""
    text = text.strip()
    if "#" in text:
        text = text.rsplit("#", 1)[1]
    rows = [row.split() for row in text.splitlines() if row.strip()]
    if rows and len(rows[0]) >= 3 and re.fullmatch(r"\d{2,3}/\d{2,3}", rows[0][0]):
        parts, total = {}, 0
        for row in rows:
            if not re.fullmatch(r"\d{2,3}/\d{2,3}", row[0]) or len(row) < 3:
                raise ValueError(f"'{' '.join(row)[:24]}' is not a line of the code")
            number, line_total = (int(n) for n in row[0].split("/"))
            data = "".join(row[1:-1]).upper().replace("I", "1").replace("L", "1").replace("O", "0")
            if line_check(number, line_total, data) != row[-1].upper().replace("O", "0").replace("I", "1").replace("L", "1"):
                raise ValueError(f"line {row[0].split('/')[0]} has a typo: its check does not match")
            total = total or line_total
            if line_total != total:
                raise ValueError(f"line {row[0]} belongs to a different code")
            parts[number] = data
        missing = [n for n in range(1, total + 1) if n not in parts]
        if missing:
            raise ValueError("lines missing: " + ", ".join(f"{n:02d}" for n in missing))
        return "".join(parts[n] for n in sorted(parts))
    return text


def rotl(value, count):
    return ((value << count) & 0xFFFFFFFF) | (value >> (32 - count))


def quarter(state, a, b, c, d):
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = rotl(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = rotl(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = rotl(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = rotl(state[b] ^ state[c], 7)


def chacha_rounds(state):
    working = list(state)
    for _ in range(10):
        quarter(working, 0, 4, 8, 12)
        quarter(working, 1, 5, 9, 13)
        quarter(working, 2, 6, 10, 14)
        quarter(working, 3, 7, 11, 15)
        quarter(working, 0, 5, 10, 15)
        quarter(working, 1, 6, 11, 12)
        quarter(working, 2, 7, 8, 13)
        quarter(working, 3, 4, 9, 14)
    return working


CONSTANTS = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]


def hchacha20(key, nonce16):
    state = CONSTANTS + list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))
    out = chacha_rounds(state)
    return struct.pack("<8I", *(out[0:4] + out[12:16]))


def chacha20_block(key, counter, nonce12):
    state = (
        CONSTANTS
        + list(struct.unpack("<8I", key))
        + [counter]
        + list(struct.unpack("<3I", nonce12))
    )
    out = chacha_rounds(state)
    return struct.pack("<16I", *[(o + s) & 0xFFFFFFFF for o, s in zip(out, state)])


def chacha20_xor(key, counter, nonce12, data):
    out = bytearray()
    for offset in range(0, len(data), 64):
        block = chacha20_block(key, counter + offset // 64, nonce12)
        out.extend(b ^ k for b, k in zip(data[offset : offset + 64], block))
    return bytes(out)


def poly1305(key, message):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    prime = (1 << 130) - 5
    acc = 0
    for offset in range(0, len(message), 16):
        chunk = message[offset : offset + 16]
        acc = ((acc + int.from_bytes(chunk + b"\x01", "little")) * r) % prime
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def pad16(data):
    return b"\x00" * (-len(data) % 16)


def xchacha20_poly1305_open(key, nonce24, aad, sealed):
    subkey = hchacha20(key, nonce24[:16])
    nonce12 = b"\x00\x00\x00\x00" + nonce24[16:]
    ciphertext, tag = sealed[:-16], sealed[-16:]
    one_time_key = chacha20_block(subkey, 0, nonce12)[:32]
    mac_input = (
        aad + pad16(aad) + ciphertext + pad16(ciphertext) + struct.pack("<QQ", len(aad), len(ciphertext))
    )
    expected = poly1305(one_time_key, mac_input)
    # Constant-time comparison is not needed for a local, offline tool, but it costs nothing.
    diff = 0
    for a, b in zip(expected, tag):
        diff |= a ^ b
    if diff != 0 or len(tag) != 16:
        raise ValueError("wrong passphrase, or the code is damaged")
    return chacha20_xor(subkey, 1, nonce12, ciphertext)


# Four words of the EFF large list contain a hyphen and are single words.
HYPHENATED = {"drop-down", "felt-tip", "t-shirt", "yo-yo"}


def normalize_passphrase(text):
    """Lowercase words joined by single spaces; separators are space , . _ and hyphens between words."""
    words = []
    for token in (t for t in re.split(r"[\s,._]+", unicodedata.normalize("NFKC", text).lower()) if t):
        parts = [p for p in token.split("-") if p]
        i = 0
        while i < len(parts):
            if i + 1 < len(parts) and f"{parts[i]}-{parts[i + 1]}" in HYPHENATED:
                words.append(f"{parts[i]}-{parts[i + 1]}")
                i += 2
            else:
                words.append(parts[i])
                i += 1
    return " ".join(words)


def decrypt(payload, passphrase):
    if len(payload) < 45 + 16 or payload[0] != 1 or payload[1] != 1:
        raise ValueError("not a version 1 crypt payload")
    log_n, r, p = payload[2], payload[3], payload[4]
    if not (10 <= log_n <= 18 and 1 <= r <= 8 and p == 1):
        raise ValueError("key-derivation settings outside the range this format allows")
    salt, nonce = payload[5:21], payload[21:45]
    key = hashlib.scrypt(
        normalize_passphrase(passphrase).encode("utf-8"),
        salt=salt,
        n=2**log_n,
        r=r,
        p=p,
        maxmem=2**31 - 1,
        dklen=32,
    )
    return xchacha20_poly1305_open(key, nonce, payload[:45], payload[45:]).decode("utf-8")


# ---- passphrase shares (Shamir over GF(256)) ----


def gf_mul(a, b):
    """Multiply in GF(2^8) modulo x^8+x^4+x^3+x+1 (0x11b), by shift and xor."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return result


def gf_inv(a):
    """a^254 is the inverse of a in GF(256)."""
    result = 1
    exponent = 254
    base = a
    while exponent:
        if exponent & 1:
            result = gf_mul(result, base)
        base = gf_mul(base, base)
        exponent >>= 1
    return result


def combine_shares(texts):
    """Rebuilds the passphrase from share codes. Share bytes: 81 | k | n | x | set[4] | y[128]."""
    shares = []
    for text in texts:
        raw = base32_decode(extract_code(text))
        if len(raw) != 8 + 128 or raw[0] != 0x81:
            raise ValueError("not a Glasshouse share")
        shares.append({"k": raw[1], "n": raw[2], "x": raw[3], "set": raw[4:8], "y": raw[8:]})
    if not shares:
        raise ValueError("no shares given")
    first = shares[0]
    if any(s["set"] != first["set"] or s["k"] != first["k"] for s in shares):
        raise ValueError("these shares are from different sets")
    distinct = {s["x"]: s for s in shares}
    if len(distinct) < first["k"]:
        raise ValueError(f"need {first['k']} different shares, have {len(distinct)}")
    used = list(distinct.values())[: first["k"]]
    secret = bytearray(128)
    for position in range(128):
        total = 0
        for share in used:
            basis = 1
            for other in used:
                if other is share:
                    continue
                basis = gf_mul(basis, gf_mul(other["x"], gf_inv(share["x"] ^ other["x"])))
            total ^= gf_mul(share["y"][position], basis)
        secret[position] = total
    length = secret[0]
    check = hashlib.sha256(bytes(secret[:124])).digest()[:4]
    if bytes(secret[124:]) != check or not 1 <= length <= 123:
        raise ValueError("these shares do not combine: one has a typo or is from another set")
    return bytes(secret[1 : 1 + length]).decode("utf-8")


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "shares":
        try:
            print(combine_shares(sys.argv[2:]))
        except ValueError as error:
            sys.exit(f"error: {error}")
        return
    text = " ".join(sys.argv[1:]) if len(sys.argv) > 1 else sys.stdin.read()
    try:
        payload = base32_decode(extract_code(text))
    except ValueError as error:
        sys.exit(f"error: {error}")
    passphrase = os.environ.get("CRYPT_PASSPHRASE") or getpass.getpass("Passphrase: ")
    try:
        sys.stdout.write(decrypt(payload, passphrase))
        sys.stdout.write("\n")
    except ValueError as error:
        sys.exit(f"error: {error}")


if __name__ == "__main__":
    main()
