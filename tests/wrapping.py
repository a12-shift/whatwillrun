"""Builds the envelopes that the tests open. The content is always inert."""

import base64
import gzip
import hashlib
import hmac

from whatwillrun.aes import SBOX, expand_key


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _encrypt_block(block, round_keys):
    state = [b ^ k for b, k in zip(block, round_keys[0], strict=True)]
    for number, key in enumerate(round_keys[1:], 1):
        state = [SBOX[b] for b in state]
        state = [state[(i + 4 * (i % 4)) % 16] for i in range(16)]
        if number < len(round_keys) - 1:
            mixed = []
            for c in range(0, 16, 4):
                a = state[c : c + 4]
                total = a[0] ^ a[1] ^ a[2] ^ a[3]
                mixed += [a[i] ^ total ^ _xtime(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
            state = mixed
        state = [b ^ k for b, k in zip(state, key, strict=True)]
    return bytes(state)


def encrypt_cbc(key, iv, data):
    keys, out = expand_key(key), b""
    for start in range(0, len(data), 16):
        block = bytes(a ^ b for a, b in zip(data[start : start + 16], iv, strict=True))
        iv = _encrypt_block(block, keys)
        out += iv
    return out


def psobfuscator(script, rounds=1):
    """Same envelope as the script of a real campaign: AES-256, HMAC, gzip, key included."""
    data = script.encode()
    for n in range(rounds):
        key, mac_key, iv = (hashlib.sha256(f"{label}{n}".encode()).digest() for label in "kmi")
        iv = iv[:16]
        body = b"\x00" + gzip.compress(data, mtime=0)
        pad = 16 - len(body) % 16
        cipher = encrypt_cbc(key, iv, body + bytes([pad]) * pad)
        data = key + mac_key + iv + hmac.digest(mac_key, iv + cipher, "sha256") + cipher
    return base64.b64encode(data).decode()
