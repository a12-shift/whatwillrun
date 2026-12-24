"""Open archives, installers and packed programs, level after level, without running them."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import struct
import time
import zlib
from collections.abc import Iterator
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from . import kinds
from .case import plain
from .run import run

MOST_FILES, MOST_BYTES, DEEPEST = 20_000, 3_000_000_000, 5
READ = 300_000_000  # a bigger file is only hashed and searched at its start


RUNNABLE = ("windows_program", "linux_program", "mac_program", "msi", "script", "shortcut", "jar", "apk", "web_shortcut", "help", "wasm")  # fmt: skip


@dataclass
class Item:
    """A file met on the way."""

    number: int
    name: str  # its path, as the archive writes it
    kind: str
    size: int
    sha256: str
    path: str  # my copy, whose name cannot be started by a double click
    parent: int = 0
    depth: int = 0
    disguises: list[str] = field(default_factory=list)
    notes: dict[str, str] = field(default_factory=dict)

    @property
    def data(self) -> bytes:
        kept = self.__dict__.get(
            "kept"
        )  # small files are read once: Windows scans a file each time it is opened
        if kept is not None:
            return bytes(kept)
        with open(self.path, "rb") as stream:
            return stream.read(min(READ, _size(stream)))

    @property
    def runs(self) -> bool:
        """Whether a double click would start it: what it is, or what the end of its name tells Windows to do with it."""
        if self.kind in ("text", "web_page", "unknown", "image", "sound", "video", "font", "database"):
            return kinds.extension(self.name) in kinds.RUNS
        return self.kind in RUNNABLE


def _size(stream: BinaryIO) -> int:
    """Never ask for more than the file holds: Python reserves all that is asked, even for a file of 2 kB. An installer
    holds thousands of them, and lost minutes this way."""
    return os.fstat(stream.fileno()).st_size


def fingerprint(path: Path) -> tuple[str, bytes]:
    """The SHA-256 of a file, and its start. In one reading: Windows scans a file each time that it is opened."""
    digest, start = hashlib.sha256(), b""
    with open(path, "rb") as stream:
        most = min(50_000_000, _size(stream) + 1)
        while chunk := stream.read(most):
            digest.update(chunk)
            start = start or chunk
    return digest.hexdigest(), start


@dataclass
class Listed:
    name: str
    size: int
    locked: bool
    link: bool = False  # it only points to another file


def contents(seven: str, path: str, password: str = "") -> tuple[str, list[Listed]]:
    """What 7-Zip sees inside: the format, and each file."""
    asked = run([seven, "l", "-slt", "-sccUTF-8", f"-p{password or 'x'}", "--", path], 60)
    top, _, rows = asked.text.partition("\n----------")
    form = re.search(r"(?m)^Type = (.+)$", top)
    found = []
    for block in rows.split("\n\n"):
        told = dict(re.findall(r"(?m)^(\w[\w ]*) = (.*?)\r?$", block))
        size = told.get("Size", "")
        folder = told.get("Folder") == "+" or "D" in told.get("Attributes", "")[:1]
        hides = (
            folder and form and form[1].strip() == "zip" and size.strip("0")
        )  # a folder that holds bytes is a file
        if told.get("Path") and (not folder or hides):
            found.append(
                Listed(
                    told["Path"],
                    int(size) if size.isdigit() else 0,
                    told.get("Encrypted") == "+",
                    bool(told.get("Symbolic Link") or told.get("Hard Link")),
                )
            )
    # Some formats, such as the help files of Windows, do not say which lines are folders.
    folders = {one.name.rpartition(mark)[0] for one in found for mark in "\\/" if mark in one.name}
    found = [one for one in found if one.size or one.name not in folders]
    locked = "Cannot open encrypted archive" in asked.text or b"encrypted" in asked.err
    return ("locked" if locked and not found else form[1].strip() if form else ""), found


@dataclass
class Out:
    """What 7-Zip took out. `whole`: nothing was refused, damaged or left behind."""

    count: int
    whole: bool
    too_much: bool = False
    wrong_password: bool = False
    failed: frozenset[str] = frozenset()  # what it could not take out whole, by name
    only_links: bool = (
        False  # Windows refused to create the links of an archive made on Linux, and nothing else was lost
    )


def extract(seven: str, path: str, folder: Path, password: str = "", only: list[str] | None = None,
            room: int = MOST_BYTES) -> Out:  # fmt: skip
    """`room`: how many bytes may be written. The sizes that an archive announces are not to be trusted."""
    folder.mkdir(parents=True, exist_ok=True)
    command = [seven, "x", "-y", "-aou", "-bd", "-sccUTF-8", f"-p{password or 'x'}", f"-o{folder}"]
    if only:
        names = folder.with_suffix(".txt")
        names.write_text("\n".join(only), "utf-8")
        command.append(f"-i@{names}")
    free, stopped = shutil.disk_usage(folder).free, False

    def too_much() -> bool:
        nonlocal stopped
        used = free - shutil.disk_usage(folder).free
        stopped = used > room and sum(one.stat().st_size for one in folder.rglob("*") if one.is_file()) > room
        return stopped

    done = run([*command, "--", path], 180, too_much=too_much)
    count = sum(one.is_file() for one in folder.rglob("*"))
    said = done.err.decode("utf-8", "replace")
    failed = re.findall(r"(?m)^ERROR: [^:\r\n]+ : (.+?)\r?$", said)
    errors = re.findall(r"(?m)^ERRORS?:.*$", said)
    links = bool(errors) and all(_LINK.match(one) for one in errors)
    size = re.search(rb"(?m)^Tail Size = (\d+)", done.out)
    whole = done.code in (0, 1) and not (size and _behind(path, int(size[1])))
    return Out(count, whole, stopped, b"Wrong password" in done.err, frozenset(failed), links)


_LINK = re.compile(r"ERROR: (?:Cannot create (?:symbolic|hard) link|Dangerous link path was ignored)")
_ARCHIVES = (b"PK\3\4", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\7", b"\x1f\x8b", b"MZ")


def _behind(path: str, size: int) -> bool:
    """Whether another archive stands behind the first one, which is all that 7-Zip reads. Windows shows the last one.

    An honest file can have a line, some zeros or a signature there.
    """
    with suppress(OSError), open(path, "rb") as stream:
        stream.seek(-min(size, _size(stream)), os.SEEK_END)
        tail = stream.read(READ).lstrip(b"\0\r\n ")
        return b"PK\5\6" in tail or tail.startswith(_ARCHIVES) or tail[257:262] == b"ustar"
    return False


def asar(data: bytes) -> Iterator[tuple[str, bytes]]:
    """The code of an Electron application. Its format: a JSON table, then the files one after the other."""
    size = struct.unpack_from("<I", data, 12)[0]
    table = json.loads(data[16 : 16 + size])
    start = 8 + struct.unpack_from("<I", data, 4)[0]

    def walk(node: dict[str, object], path: str) -> Iterator[tuple[str, bytes]]:
        for name, entry in node.items():
            if "files" in entry:
                yield from walk(entry["files"], f"{path}{name}/")
            elif "offset" in entry:
                here = start + int(entry["offset"])
                yield f"{path}{name}", data[here : here + int(entry["size"])]

    yield from walk(table["files"], "")


def is_asar(name: str, data: bytes) -> bool:
    return name.lower().endswith(".asar") and data[:4] == b"\x04\0\0\0" and data[16:17] == b"{"


_FRAME = b"\x28\xb5\x2f\xfd"
SMALLEST = 4_096  # a shorter one is more often a constant of the code than a file


PATIENCE = 20  # seconds to look for them in one program


def frames(data: bytes, until: float = float("inf")) -> Iterator[tuple[int, int]]:
    """Where the zstd archives start and end inside a program: installers written in Rust keep their files so.

    The four bytes of the start are also found in the code of every program that reads zstd. So each one is
    followed, block after block, down to its last block. Nothing is decompressed here.
    """
    at = data.find(_FRAME)
    while at >= 0 and time.monotonic() < until:
        end = _end_of_frame(data, at)
        if end - at >= SMALLEST:
            yield at, end
        at = data.find(_FRAME, max(end, at + 4))


_OTHER = re.compile(rb"[^\0]")


def _end_of_frame(data: bytes, at: int) -> int:
    """The format is described in RFC 8878. 0: this is not a whole frame."""
    if at + 5 >= len(data) or data[at + 4] & 0x08:
        return 0
    told = data[at + 4]
    single, checksum = told >> 5 & 1, told >> 2 & 1
    here = at + 5 + (1 - single) + (0, 1, 2, 4)[told & 3] + (single, 2, 4, 8)[told >> 6]
    while here + 3 <= len(data):
        block = int.from_bytes(data[here : here + 3], "little")
        last, form, size = block & 1, block >> 1 & 3, block >> 3
        if form == 3 or size > 131_072:
            return 0
        if not block:  # thousands of marks can lead to the same millions of zeros
            other = _OTHER.search(data, here)
            if not other:
                return 0
            here += (other.start() - here) // 3 * 3
            continue
        here += 3 + (1 if form == 1 else size)
        if last:
            here += 4 * checksum
            return here if here <= len(data) else 0
    return 0


_MACHINES = (0x14C, 0x8664, 0xAA64)


def programs(data: bytes) -> Iterator[tuple[int, int]]:
    """Where whole Windows programs start and end inside another file, kept there as they are.

    An installer can hold its real program in a constant of its code: neither its resources nor 7-Zip show it.
    """
    at = data.find(b"MZ", 1)
    while at >= 0:
        end = _end_of_program(data, at)
        if end:
            yield at, end
        at = data.find(b"MZ", end or at + 2)


def _end_of_program(data: bytes, at: int) -> int:
    """0: these two letters start no program, or one that is cut."""
    if at + 0x40 > len(data):
        return 0
    head = at + struct.unpack_from("<I", data, at + 0x3C)[0]
    if not at + 0x40 <= head <= at + 0x2000 or data[head : head + 4] != b"PE\0\0" or head + 0x108 > len(data):
        return 0
    machine, count, _, _, _, more, _ = struct.unpack_from("<2H3I2H", data, head + 4)
    magic = struct.unpack_from("<H", data, head + 24)[0]
    if machine not in _MACHINES or not 0 < count <= 96 or magic not in (0x10B, 0x20B):
        return 0
    table = head + 24 + more
    if table + 40 * count > len(data):
        return 0
    rows = (struct.unpack_from("<2I", data, table + 40 * number + 16) for number in range(count))
    end = max(size + start for size, start in rows)
    place, size = struct.unpack_from("<2I", data, head + 24 + (112 if magic == 0x20B else 96) + 32)
    if end <= place <= end + 16 and size < 1_000_000:  # its signature comes after it
        end = place + size
    return at + end if end > 0x400 and at + end <= len(data) else 0


_USUAL = re.compile(
    rb"\d+ (?:(?:[acm]time|path|linkpath|size|[ug]id|[ug]name)=[^\n]*|comment=[0-9a-f]{40,64})\n"
)


def only_files(path: Path) -> bool:
    """Whether a tar holds nothing besides its files. Data can hide after its end, between two files or in its notes."""
    try:
        with path.open("rb") as file:
            at = 0
            while (head := file.read(512)).strip(b"\0"):
                size, kind = _octal(head[124:136]), head[156:157]
                if kind in b"xg" and (size > 65_536 or _USUAL.sub(b"", file.read(size))):
                    return False
                file.seek(at + 512 + size)
                padding = file.read(-size % 512)
                if len(padding) != -size % 512 or padding.strip(b"\0"):
                    return False
                at += 512 + size + len(padding)
            rest = file.read(1_000_001)
            return len(head) == 512 and len(rest) <= 1_000_000 and not rest.strip(b"\0")
    except (OSError, ValueError, IndexError):
        return False


def _octal(field: bytes) -> int:
    return int.from_bytes(field[1:], "big") if field[0] & 0x80 else int(field.strip(b"\0 ") or b"0", 8)


_COOKIE = b"MEI\014\013\012\013\016"


def pyinstaller(data: bytes) -> Iterator[tuple[str, bytes]]:
    """The Python code of a program made with PyInstaller: a table at the end of the file, then a zip of modules."""
    at = data.rfind(_COOKIE)
    if at < 0:
        return
    length, table, table_size, _ = struct.unpack_from(">IIII", data, at + 8)
    tail = 88 if data[at + 24 : at + 88].lower().find(b"python") >= 0 else 24
    start = at + tail - length
    here, end = start + table, start + table + table_size
    while start >= 0 and here + 18 <= end:
        size, offset, packed, _, squeezed, code = struct.unpack_from(">IIIIBc", data, here)
        if size < 18:
            return
        name = data[here + 18 : here + size].rstrip(b"\0").decode("utf-8", "replace")
        body = data[start + offset : start + offset + packed]
        if squeezed:
            try:
                body = zlib.decompressobj().decompress(body, READ)
            except zlib.error:
                body = b""
        label = {b"s": "start/", b"z": "modules/", b"Z": "modules/", b"m": "modules/", b"M": "modules/"}.get(
            code, ""
        )
        yield f"{label}{name}{'.pyc' if code == b's' else ''}", body
        here += size


def pyz(data: bytes) -> list[str]:
    """The names of the modules that a PyInstaller program carries, enough to know what it is able to do.

    The table is in the marshal format of Python, which must never be loaded from a stranger: I only read its words.
    """
    if data[:4] != b"PYZ\0":
        return []
    table = data[struct.unpack_from(">I", data, 8)[0] :]
    words = re.findall(rb"[zZaAu](?:[\x01-\xff]|[\x01-\xff]\0\0\0)([A-Za-z_][\w.]{1,80})", table)
    return sorted({word.decode() for word in words})


def describe(number: int, path: Path, name: str, parent: int = 0, depth: int = 0) -> Item:
    sha256, start = fingerprint(path)
    real = kinds.kind(start, name)
    item = Item(number, plain(name), real, path.stat().st_size, sha256, str(path), parent, depth,
                kinds.disguises(Path(name.replace("\\", "/")).name, real))  # fmt: skip
    if item.size == len(start) < 500_000:
        item.__dict__["kept"] = start
    return item
