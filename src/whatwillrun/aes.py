"""AES-CBC decryption (FIPS 197), to open envelopes that carry their own key.

The standard library has no AES. This is slow and only meant for small scripts.
"""

from __future__ import annotations


def _tables() -> tuple[bytes, bytes]:
    box = [0] * 256
    p = q = 1
    while True:
        p ^= ((p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        for shift in (1, 2, 4):
            q ^= (q << shift) & 0xFF
        if q & 0x80:
            q ^= 0x09
        turned = [((q << n) | (q >> (8 - n))) & 0xFF for n in range(1, 5)]
        box[p] = q ^ turned[0] ^ turned[1] ^ turned[2] ^ turned[3] ^ 0x63
        if p == 1:
            break
    box[0] = 0x63
    inverse = [0] * 256
    for index, value in enumerate(box):
        inverse[value] = index
    return bytes(box), bytes(inverse)


SBOX, INVERSE = _tables()


def _multiply(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1
        b >>= 1
    return result


_M9, _M11, _M13, _M14 = (bytes(_multiply(x, n) for x in range(256)) for n in (9, 11, 13, 14))


def expand_key(key: bytes) -> list[bytes]:
    size = len(key) // 4
    if len(key) not in (16, 24, 32):
        raise ValueError("AES keys are 16, 24 or 32 bytes long")
    words = [key[i : i + 4] for i in range(0, len(key), 4)]
    constant = 1
    while len(words) < 4 * (size + 7):
        word = words[-1]
        if len(words) % size == 0:
            word = bytes(SBOX[b] for b in word[1:] + word[:1])
            word = bytes([word[0] ^ constant]) + word[1:]
            constant = _multiply(constant, 2)
        elif size > 6 and len(words) % size == 4:
            word = bytes(SBOX[b] for b in word)
        words.append(bytes(a ^ b for a, b in zip(words[-size], word, strict=True)))
    return [b"".join(words[i : i + 4]) for i in range(0, len(words), 4)]


_UNSHIFT = [(i - 4 * (i % 4)) % 16 for i in range(16)]


def _decrypt_block(block: bytes, keys: list[bytes]) -> bytes:
    state = [a ^ b for a, b in zip(block, keys[-1], strict=True)]
    for number in range(len(keys) - 2, -1, -1):
        key = keys[number]
        state = [INVERSE[state[_UNSHIFT[i]]] ^ key[i] for i in range(16)]
        if number:
            mixed = []
            for c in (0, 4, 8, 12):
                a, b, d, e = state[c : c + 4]
                mixed += (
                    _M14[a] ^ _M11[b] ^ _M13[d] ^ _M9[e],
                    _M9[a] ^ _M14[b] ^ _M11[d] ^ _M13[e],
                    _M13[a] ^ _M9[b] ^ _M14[d] ^ _M11[e],
                    _M11[a] ^ _M13[b] ^ _M9[d] ^ _M14[e],
                )
            state = mixed
    return bytes(state)


def decrypt_cbc(key: bytes, iv: bytes, data: bytes) -> bytes:
    keys, out = expand_key(key), bytearray()
    for start in range(0, len(data) - len(data) % 16, 16):
        block = data[start : start + 16]
        out += bytes(a ^ b for a, b in zip(_decrypt_block(block, keys), iv, strict=True))
        iv = block
    return bytes(out)
