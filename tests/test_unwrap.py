import base64
import gzip
import zlib

from wrapping import encrypt_cbc, psobfuscator

from whatwillrun.aes import decrypt_cbc
from whatwillrun.unwrap import open_blob

SCRIPT = "Invoke-WebRequest https://a.example/1.zip -OutFile 1.zip # é\n" * 4


def b64(data):
    return base64.b64encode(data).decode()


def test_aes_matches_the_published_vectors():
    # NIST SP 800-38A, F.2.5 (CBC-AES256)
    key = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    iv = bytes(range(16))
    cipher = bytes.fromhex("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d")
    plain = bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
    assert decrypt_cbc(key, iv, cipher) == plain
    # NIST SP 800-38A, F.2.1 (CBC-AES128)
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    cipher = bytes.fromhex("7649abac8119b246cee98e9b12e9197d")
    assert decrypt_cbc(key, iv, cipher) == plain[:16]


def test_the_test_encryption_is_the_inverse():
    key, iv = bytes(range(32)), bytes(range(16))
    assert decrypt_cbc(key, iv, encrypt_cbc(key, iv, b"0123456789abcdef")) == b"0123456789abcdef"


def test_plain_and_utf16_base64():
    assert open_blob(b64(SCRIPT.encode())).text == SCRIPT
    assert open_blob(b64(SCRIPT.encode("utf-16-le"))).text == SCRIPT


def test_compressed_base64():
    raw = zlib.compressobj(wbits=-15)
    deflated = raw.compress(SCRIPT.encode()) + raw.flush()
    for data in (gzip.compress(SCRIPT.encode()), zlib.compress(SCRIPT.encode()), deflated):
        layer = open_blob(b64(data))
        assert layer.text == SCRIPT
        assert not layer.encrypted


def test_encrypted_envelope_with_its_own_key():
    for rounds in (1, 3):
        layer = open_blob(psobfuscator(SCRIPT, rounds=rounds))
        assert layer.text == SCRIPT
        assert layer.encrypted


def test_a_modified_envelope_is_not_opened():
    data = bytearray(base64.b64decode(psobfuscator(SCRIPT)))
    data[-1] ^= 1
    assert open_blob(b64(bytes(data))) is None


def test_things_that_are_not_code_are_ignored():
    assert open_blob("a" * 400) is None
    assert open_blob(b64(bytes(range(256)) * 4)) is None
    assert open_blob("https://a.example/" + "x" * 300) is None


def test_a_compression_bomb_is_refused():
    assert open_blob(b64(gzip.compress(b"a" * 40_000_000))) is None
