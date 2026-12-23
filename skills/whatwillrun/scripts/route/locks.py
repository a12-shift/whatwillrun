"""Open the lock that a protector puts around a program, without running it.

VMProtect does two things. It compresses the code and the data, and the program unfolds them in memory when it starts:
the disk only shows empty places. It also turns some chosen functions into a language of its own. The first part opens
here, in seconds: the pieces are ordinary LZMA streams, and a table says where each one goes. The second part stays
closed, and this counts it, so that nobody takes what was read for the whole.

The table is described by VMPUnpacker (oureveryday), VMPStaticUnpacker (YuroGod) and VMPStatic (notsnakesilent, MIT).
It works up to 3.10, according to them. In newer ones it may only exist while the program runs: then nothing is found
here, and the route says so.
"""

from __future__ import annotations

import lzma
import re
import struct
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pefile

from .run import run

PATIENCE = 40  # seconds, for all of one program: it can be made only to keep this busy
MOST = 300_000_000  # bytes of a program once it is open: a bigger one is not read whole by the other steps
_USUAL = b"\x5d\0\0\0\x04"  # the settings of LZMA when the file does not write them
_CODE, _DATA, _EMPTY, _RUNS = 0x20, 0x40, 0x80, 0x20000000
_IMPORT, _RESOURCE, _EXCEPTION, _RELOCATION, _IAT = 1, 2, 3, 5, 12
_OWN = re.compile(r"(?i)\.?(text|code|itext|textbss|orpc|init|page\w*|rdata|data|bss|[ipxe]data|rsrc|reloc|tls|crt|gfids|00cfg)$")  # fmt: skip


@dataclass
class Opened:
    """A program as it is in memory once its lock has opened itself."""

    data: bytes  # a program that the other tools can read. It could not run
    by: str
    size: int = 0  # bytes that came out
    kept: int = 0  # functions that stay in the language of the protector
    functions: int = 0  # how many there are in all, when the program tells it
    hidden: int = 0  # calls to Windows whose name the protector hides
    cut: bool = False  # the count was stopped: there are more of them
    whole: bool = False  # nothing stays closed


@dataclass
class _Section:
    name: str
    start: int
    size: int  # in memory
    place: int
    stored: int  # on the disk
    flags: int

    @property
    def runs(self) -> bool:
        return bool(self.flags & _RUNS)

    @property
    def hollow(self) -> bool:
        """Something will be there once the program runs, and the disk has nothing."""
        return bool(self.size and not self.stored and self.flags & (_CODE | _DATA | _RUNS))


def _sections(pe: Any) -> list[_Section]:
    return [_Section(one.Name.rstrip(b"\0").decode("latin-1"), one.VirtualAddress, one.Misc_VirtualSize, one.PointerToRawData,
                     one.SizeOfRawData, one.Characteristics) for one in pe.sections]  # fmt: skip


def hollow(data: bytes) -> bool:
    """Whether a program has code that the disk does not show. Only its first bytes are needed."""
    try:
        return any(one.runs and one.hollow and one.name != ".textbss" for one in _sections(pefile.PE(data=data, fast_load=True)))  # fmt: skip
    except (pefile.PEFormatError, AttributeError):
        return False


def shaped(data: bytes) -> bool:
    """Whether a program has the shape that VMProtect gives: code missing on the disk, or a second place for code."""
    try:
        pe = pefile.PE(data=data, fast_load=True)
        sections = _sections(pe)
        running = [one for one in sections if one.runs]
        start = pe.OPTIONAL_HEADER.AddressOfEntryPoint  # type: ignore[attr-defined]
        # Names prove nothing: the person who locks a program chooses them.
        return len(running) != 1 or running[0].hollow or not running[0].start <= start < running[0].start + running[0].size  # fmt: skip
    except (pefile.PEFormatError, AttributeError):
        return True


def vmprotect(data: bytes) -> Opened | None:
    """None: this is not the compression of VMProtect, or one that only opens in memory."""
    try:
        pe = pefile.PE(data=data, fast_load=True)
        head: Any = pe.OPTIONAL_HEADER
        sections = _sections(pe)
        empty = [one for one in sections if one.hollow]
        if (
            not empty
            or not any(one.runs for one in empty)
            or head.SizeOfImage > MOST
            or sum(one.size for one in empty) > MOST
        ):
            return None  # fmt: skip
        until = time.monotonic() + PATIENCE
        found = next(_tables(data, sections, empty, until), None)
        return _rebuild(pe, sections, *found, until) if found else None
    except (pefile.PEFormatError, struct.error, AttributeError):
        return None


# UPX only compresses, and its own program undoes it: nothing stays closed


def squeezed(start: bytes, end: bytes = b"") -> bool:
    """Whether UPX packed it. The mark is written near the start, and again at the end of programs for Linux."""
    return b"UPX!" in start[:4_096] or b"UPX0" in start[:4_096] or b"UPX!" in end[-4_096:]


def upx(tool: str, path: Path, to: Path, room: int) -> Opened | str:
    """The program as it was before UPX, written in `to`. Otherwise why not: changed, other, late or big."""
    ran = run([tool, "-d", "--no-color", "--no-progress", "-o", str(to), "--", str(path)], PATIENCE,
              too_much=lambda: to.is_file() and to.stat().st_size > min(room, MOST))  # fmt: skip
    if ran.late:
        to.unlink(missing_ok=True)
        return "big" if room < MOST else "late"
    if ran.code not in (0, 2) or not to.is_file():  # 2: done, with a warning
        to.unlink(missing_ok=True)
        return "other" if b"NotPackedException" in ran.err + ran.out else "changed"
    data = to.read_bytes()
    to.unlink()
    return Opened(data, "UPX", len(data), whole=True)


# Find the table, and unfold the pieces


def _turn(value: int, by: int) -> int:
    by &= 31
    return (value << by | value >> (32 - by)) & 0xFFFFFFFF


def _tables(
    data: bytes, sections: list[_Section], empty: list[_Section], until: float
) -> Iterator[tuple[int, dict[int, bytes]]]:
    """Where the table is, and what goes in each empty section.

    One row for each of them: where the piece is, then where it goes. Since 3.9.5 the second number is masked by a key
    that turns by 7 bits at each row, and the key is known as soon as one row is guessed. Zero is the old way.
    """
    places = {one.start: one for one in empty}
    failed: set[tuple[int, bytes, int]] = set()  # what was tried once is not tried again
    highest = max(one.start + one.stored for one in sections) >> 24
    row = b"...[\\x00-" + re.escape(bytes([min(highest, 0x7F)])) + b"]...."
    for number, match in enumerate(re.finditer(b"(?!\\0\\0\\0\\0)(?=" + row * len(empty) + b")", data, re.DOTALL)):  # fmt: skip
        if number % 4_096 == 4_095 and time.monotonic() > until:
            return
        at = match.start()
        words = struct.unpack_from(f"<{2 * len(empty)}I", data, at)
        sources = [_on_disk(sections, one) for one in words[::2]]
        if not all(
            one is not None and data[one : one + 1] == b"\0" for one in sources
        ):  # each stream starts with a zero
            continue
        for guess in empty:
            key = words[1] ^ guess.start
            goes = [word ^ _turn(key, 7 * turn) for turn, word in enumerate(words[1::2])]
            if set(goes) != set(places):
                continue
            for settings in _settings(data, sections, at):
                pieces: dict[int, bytes] = {}
                # The small ones first: a trap costs less.
                for source, to in sorted(
                    zip(sources, goes, strict=True), key=lambda one: places[one[1]].size
                ):
                    if time.monotonic() > until:
                        return
                    tried = (source or 0, settings, to)
                    body = b"" if tried in failed else _unfold(data, source or 0, settings, places[to].size)
                    if len(body) < (
                        places[to].size * 9 // 10 if places[to].runs else 1
                    ):  # a real code fills its place
                        failed.add(tried)
                        break
                    pieces[to] = body
                else:
                    yield at, pieces
                    break


def _on_disk(sections: list[_Section], start: int) -> int | None:
    return next((one.place + start - one.start for one in sections if one.start <= start < one.start + one.stored), None)  # fmt: skip


def _settings(data: bytes, sections: list[_Section], at: int) -> Iterator[bytes]:
    """The five bytes that LZMA needs. The table starts with their address, and their size in the old way."""
    for before in (4, 8):
        place = _on_disk(sections, struct.unpack_from("<I", data, at - before)[0]) if at >= before else None
        if place is not None and len(data) >= place + 5 and data[place] < 225:
            yield data[place : place + 5]
    yield _USUAL


def _unfold(data: bytes, at: int, settings: bytes, size: int) -> bytes:
    """One piece, never longer than the place that waits for it. Empty: this is not one."""
    first, window = settings[0], struct.unpack_from("<I", settings, 1)[0]
    how = {"id": lzma.FILTER_LZMA1, "lc": first % 9, "lp": first // 9 % 5, "pb": first // 45, "dict_size": min(max(window, 4096), 1 << 28)}  # fmt: skip
    room = size + 0x2000  # the sections are rounded up
    try:
        reader = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[how])
        if len(reader.decompress(data[at : at + 4096], 256)) == 0:
            return b""
        reader = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[how])
        body = reader.decompress(memoryview(data)[at:], room)
    except (lzma.LZMAError, ValueError, MemoryError):
        return b""
    return body if reader.eof and len(body) >= min(size // 2, 16) else b""


# Write a program that the other tools can read


def _rebuild(
    pe: Any, sections: list[_Section], at: int, pieces: dict[int, bytes], until: float
) -> Opened | None:
    """The program without the parts of the protector: they weigh fifty times more, and hold nothing of its author."""
    data, head = pe.__data__, pe.OPTIONAL_HEADER
    keeper = next((one for one in sections if one.place <= at < one.place + one.stored), None)
    if not keeper or sum(len(pieces.get(one.start, b"")) or one.stored for one in sections) > MOST:
        return None  # a table outside of every place, or places that all show the same bytes
    first = next(one for one in sections if one.runs)
    theirs = [one for one in sections if one is keeper or (one.runs and one is not first and not _OWN.match(one.name))]  # fmt: skip
    own = {one.start: pieces.get(one.start) or bytes(data[one.place : one.place + one.stored]) for one in sections if one not in theirs}  # fmt: skip
    code = own.get(first.start, b"")
    functions = _functions(pe, first)
    tables, imports = _imports(pe, keeper.start)
    exceptions = b"".join(struct.pack("<3I", *one) for one in functions)

    header = bytearray(data[: head.SizeOfHeaders])
    base = pe.sections[0].get_file_offset()
    body, place = bytearray(), (len(header) + 0x1FF) // 0x200 * 0x200
    for number, one in enumerate(sections):
        row = base + 40 * number
        content = tables + exceptions if one is keeper else own.get(one.start, b"")
        content += b"\0" * (-len(content) % 0x200)
        if one in theirs:
            struct.pack_into("<I", header, row + 8, max(len(content), 0x1000))
        struct.pack_into("<2I", header, row + 16, len(content), place + len(body) if content else 0)
        body += content
    optional = head.get_file_offset()
    struct.pack_into(
        "<I", header, optional + 16, _entry(code, first.start, head.Magic == 0x20B) or first.start
    )
    struct.pack_into("<I", header, optional + 36, 0x200)
    where = head.DATA_DIRECTORY[0].get_file_offset() if head.DATA_DIRECTORY else 0
    for number, one in enumerate(head.DATA_DIRECTORY):
        told = (one.VirtualAddress, one.Size)
        inside = any(part.start <= told[0] < part.start + part.size for part in theirs)
        if number == _IMPORT:
            told = (keeper.start, imports)
        elif number == _EXCEPTION:
            told = (keeper.start + len(tables), len(exceptions)) if exceptions else (0, 0)
        elif inside or number not in (0, _RESOURCE, _RELOCATION, _IAT):
            told = (0, 0)
        struct.pack_into("<2I", header, where + 8 * number, *told)
    header += b"\0" * (place - len(header))

    # Every other place that runs counts as the one of the protector, whatever its name.
    away = [
        (one.start, one.start + one.size)
        for one in sections
        if one is keeper or (one.runs and one is not first)
    ]
    jumps = {target for _, target in _leaving(code, first.start, rb"\xe9", away, until)}
    enters = {target for _, target in _leaving(code, first.start, rb"\x68....\xe8", away, until)}
    calls = sum(1 for _ in _leaving(code, first.start, rb"\xe8", away, until))
    return Opened(
        bytes(header + body),
        "VMProtect",
        sum(map(len, pieces.values())),
        len(jumps | enters),
        len(functions),
        max(0, calls - len(enters)),
        time.monotonic() > until,
    )


def _leaving(
    code: bytes, start: int, way: bytes, away: list[tuple[int, int]], until: float
) -> Iterator[tuple[int, int]]:
    """The jumps and the calls that go from the program to its protector."""
    for number, match in enumerate(re.finditer(way + rb"(?=(....))", code, re.DOTALL)):
        if number % 65_536 == 65_535 and time.monotonic() > until:
            return
        target = start + match.end() + 4 + struct.unpack("<i", match[1])[0]
        if any(low <= target < high for low, high in away):
            yield start + match.start(), target


def _functions(pe: Any, code: _Section) -> list[tuple[int, int, int]]:
    """Programs of 64 bits carry the list of their functions. VMProtect moves it, and does not hide it."""
    head = pe.OPTIONAL_HEADER
    if (
        head.Magic != 0x20B
        or len(head.DATA_DIRECTORY) <= _EXCEPTION
        or not head.DATA_DIRECTORY[_EXCEPTION].Size
    ):
        return []
    table = head.DATA_DIRECTORY[_EXCEPTION]
    try:
        raw = pe.get_data(table.VirtualAddress, table.Size)
    except pefile.PEFormatError:
        return []
    rows = (struct.unpack_from("<3I", raw, at) for at in range(0, len(raw) - 11, 12))
    return [one for one in rows if code.start <= one[0] < one[1] <= code.start + code.size]


def _imports(pe: Any, start: int) -> tuple[bytes, int]:
    """The functions of Windows that the locked program still names, written again. Its own list goes with the protector."""
    pe.parse_data_directories([_IMPORT])
    wide = pe.OPTIONAL_HEADER.Magic == 0x20B
    size, flag = (8, 1 << 63) if wide else (4, 1 << 31)
    libraries = [one for one in getattr(pe, "DIRECTORY_ENTRY_IMPORT", ()) if one.imports][:2_000]
    rows, rest = bytearray(), bytearray()
    first = start + 20 * (len(libraries) + 1)
    for one in libraries:
        names = []
        for told in one.imports:
            if told.name:
                names.append(first + len(rest))
                rest += b"\0\0" + told.name + b"\0" * (2 - len(told.name) % 2)
            else:
                names.append(flag | (told.ordinal or 0) & 0xFFFF)
        library = first + len(rest)
        rest += (one.dll or b"?") + b"\0"
        rest += b"\0" * (-len(rest) % 8)
        listed = first + len(rest)
        rest += b"".join(number.to_bytes(size, "little") for number in (*names, 0))
        rows += struct.pack("<5I", listed, 0, 0, library, one.struct.FirstThunk)
    rows += b"\0" * 20
    tables = bytes(rows + rest)
    return tables + b"\0" * (-len(tables) % 8), len(rows)


# What the compiler of Microsoft writes at the very start of a program, 64 then 32 bits.
_STARTS = (
    rb"\x48\x83\xec\x28\xe8....(?:\x48\x83\xc4\x28\xe9|\xe8....\x48\x83\xc4\x28\xc3)",
    rb"\xe8(....)\xe9(....)",
)


def _entry(code: bytes, start: int, wide: bool) -> int:
    """Where the program really begins: the header only leads to the protector. 0 when it is not recognised."""
    for match in re.finditer(_STARTS[0] if wide else _STARTS[1], code, re.DOTALL):
        if wide:
            return start + match.start()
        near = [
            match.start() + step + struct.unpack("<i", match[turn])[0] for turn, step in ((1, 5), (2, 10))
        ]
        if all(0 <= one < len(code) for one in near):
            return start + match.start()
    return 0
