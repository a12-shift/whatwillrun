"""Open code hidden inside a script: base64, compression, and envelopes with their own key."""

from __future__ import annotations

import base64
import binascii
import hmac
import re
import zlib
from dataclasses import dataclass

from .aes import decrypt_cbc

MAX_SIZE = 16 * 1024 * 1024
MAX_ENCRYPTED = 1024 * 1024
_BASE64 = re.compile(r"[A-Za-z0-9+/\s]+={0,2}\s*")


@dataclass(frozen=True)
class Layer:
    text: str
    encrypted: bool = False


def _inflate(data: bytes) -> bytes | None:
    """gzip, zlib or bare deflate, whichever fits."""
    for wbits in (31, 15, -15):
        engine = zlib.decompressobj(wbits)
        try:
            out = engine.decompress(data, MAX_SIZE)
        except zlib.error:
            continue
        if engine.eof and out:
            return out
    return None


def readable(data: bytes) -> str | None:
    """The bytes as text, or None when they are not text."""
    if len(data) >= 4 and data[1::2].count(0) > len(data) * 0.4:
        encodings = ("utf-16-le", "utf-8")
    else:
        encodings = ("utf-8",)
    for encoding in encodings:
        try:
            text = data.decode(encoding)
        except UnicodeDecodeError:
            continue
        odd = sum(1 for c in text if ord(c) < 32 and c not in "\t\r\n\f\x1b")
        if text.strip() and odd <= len(text) * 0.01:
            return text
    return None


def _open_envelope(data: bytes) -> bytes | None:
    """PSObfuscator: key, signing key, start vector, signature, then AES-256-CBC.

    The signature proves that the format is the right one.
    """
    if not 128 <= len(data) <= MAX_ENCRYPTED or (len(data) - 112) % 16:
        return None
    key, mac_key, iv, signature = data[:32], data[32:64], data[64:80], data[80:112]
    if not hmac.compare_digest(hmac.digest(mac_key, iv + data[112:], "sha256"), signature):
        return None
    plain = decrypt_cbc(key, iv, data[112:])
    plain = plain[: -plain[-1]]
    if len(plain) < 2:
        return None
    return _inflate(plain[1:])


def open_bytes(data: bytes) -> Layer | None:
    encrypted = False
    for _ in range(12):
        inner = _open_envelope(data)
        if inner is None:
            break
        data, encrypted = inner, True
    text = readable(data)
    if text is None:
        inflated = _inflate(data)
        text = readable(inflated) if inflated else None
    return Layer(text, encrypted) if text else None


def open_blob(text: str) -> Layer | None:
    """The text hidden in a long base64 string, or None."""
    if not _BASE64.fullmatch(text):
        return None
    packed = "".join(text.split())
    try:
        data = base64.b64decode(packed + "=" * (-len(packed) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    return open_bytes(data) if data else None
