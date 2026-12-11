#!/usr/bin/env python3
"""Independent decryptor for crypt sheets, written from the spec printed on every sheet.

Pure Python 3 standard library (hashlib.scrypt needs an OpenSSL build with scrypt, which is
nearly all of them). It shares no code with the web app, so if this and the app agree, the
printed spec is complete, and if the website is ever gone you can still open your sheet:

    python3 reference-decrypt.py            # then paste the sheet's lines or link, end with Ctrl-D
    python3 reference-decrypt.py LINK_OR_CODE

The passphrase is read with a hidden prompt (or from $CRYPT_PASSPHRASE for testing).

Format version 1 (see DESIGN.md): header 45 bytes = version 01, kdf 01 (scrypt), log2N, r, p,
salt[16], nonce[24]; then ciphertext and a 16-byte Poly1305 tag. Key = scrypt(UTF-8 of the
lowercase words joined by single spaces, salt, N, r, p, 32 bytes). Cipher = XChaCha20-Poly1305
with the 45 header bytes as associated data.
"""

import getpass
import hashlib
import os
import re
import struct
import sys

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def base32_decode(text):
    text = text.upper().replace("I", "1").replace("L", "1").replace("O", "0")
    text = re.sub(r"\s+", "", text)
    bits, value, out = 0, 0, bytearray()
    for char in text:
        value = (value << 5) | ALPHABET.index(char)
        bits += 5
        if bits >= 8:
            out.append((value >> (bits - 8)) & 255)
            bits -= 8
            value &= (1 << bits) - 1
    return bytes(out)


def extract_code(text):
    text = text.strip()
    if "#" in text:
        text = text.rsplit("#", 1)[1]
    rows = [row.split() for row in text.splitlines() if row.strip()]
    if rows and len(rows[0]) >= 3 and re.fullmatch(r"\d{2,3}", rows[0][0]):
        # Printed lines: "01  ABCD EFGH ... XY". Drop the line number and the check.
        return "".join("".join(row[1:-1]) for row in rows)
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


def normalize_passphrase(text):
    words = [w for w in re.split(r"[\s,._\-]+", text.lower()) if w]
    return " ".join(words)


def decrypt(payload, passphrase):
    if len(payload) < 45 + 16 or payload[0] != 1 or payload[1] != 1:
        raise ValueError("not a version 1 crypt payload")
    log_n, r, p = payload[2], payload[3], payload[4]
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


def main():
    text = " ".join(sys.argv[1:]) if len(sys.argv) > 1 else sys.stdin.read()
    payload = base32_decode(extract_code(text))
    passphrase = os.environ.get("CRYPT_PASSPHRASE") or getpass.getpass("Passphrase: ")
    try:
        sys.stdout.write(decrypt(payload, passphrase))
        sys.stdout.write("\n")
    except ValueError as error:
        sys.exit(f"error: {error}")


if __name__ == "__main__":
    main()
