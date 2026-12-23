"""Read the code of a program at the places that matter, when it cannot be read whole. Nothing of it is run.

capa reads a program from one end to the other, and gives no answer after 15 MB. Here the way is the other one: from a
text or a function of Windows that matters, find the code that uses it, and write that code with the names of what it
calls. It took 4 seconds for 75 MB, where a whole analysis of 52 MB was not over after half an hour.

A code that is locked (VMProtect, Themida) stays unreadable: its instructions are not there, and this says so.
"""

from __future__ import annotations

import re
import struct
import time
from bisect import bisect_right
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

import pefile

MOST_FUNCTIONS, MOST_LINES = 24, 320
PATIENCE = 40  # seconds: a program can be made only to keep this busy
CUT = "The reading was stopped after the time that is allowed: other places may use these words.\n\n"
NEAR = 200  # bytes: programs in Rust or Go write their texts one after the other, and point at the start of a row
_EXPORT, _IMPORT, _EXCEPTION, _DELAY = 0, 1, 3, 13
# The functions of Windows that decide. A program that has one is not malicious for that: its code says what for.
TELLING = (
    "CryptUnprotectData", "SetWindowsHookEx", "GetRawInputData", "GetAsyncKeyState", "GetClipboardData", "BitBlt", "capCreateCaptureWindow",
    "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "SetThreadContext", "QueueUserAPC", "ReadProcessMemory", "MiniDumpWriteDump",
    "URLDownloadToFile", "WinHttpSendRequest", "HttpSendRequest", "InternetReadFile", "CreateService", "NtLoadDriver", "ShellExecute", "ShellExecuteEx", "WinExec",
    "CreateProcess", "AdjustTokenPrivileges", "BCryptEncrypt", "CryptEncrypt", "RegSetValueEx", "DeviceIoControl",
)  # fmt: skip


@dataclass
class Function:
    start: int  # from the base of the program
    end: int
    cites: list[str] = field(default_factory=list)


class Code:
    """A Windows program for Intel processors, 32 or 64 bits."""

    def __init__(self, data: bytes):
        self.data = data
        self.pe = pefile.PE(data=data, fast_load=True)
        head: Any = self.pe.OPTIONAL_HEADER
        self.pe.parse_data_directories([_EXPORT, _IMPORT, _DELAY])
        self.base, self.wide = head.ImageBase, head.Magic == 0x20B
        self.readable = self.pe.FILE_HEADER.Machine in (0x14C, 0x8664)
        self.code = [(one.VirtualAddress, one.get_data()) for one in self.pe.sections if one.Characteristics & 0x20000000]  # fmt: skip
        self.names: dict[int, str] = {}  # where the address of each function of Windows is written
        for entry in (*getattr(self.pe, "DIRECTORY_ENTRY_IMPORT", ()), *getattr(self.pe, "DIRECTORY_ENTRY_DELAY_IMPORT", ())):  # fmt: skip
            library = (entry.dll or b"?").decode("latin-1").rpartition(".")[0].lower()
            for one in entry.imports:
                if one.address:
                    self.names[one.address - self.base] = f"{library}!{one.name.decode('latin-1') if one.name else one.ordinal}"  # fmt: skip
        self.bounds = self._bounds(head)
        self._starts = [start for start, _ in self.bounds]
        self.through: dict[int, str] = {}  # small jumps that lead to a function of Windows
        self.until, self.cut = time.monotonic() + PATIENCE, False

    def _bounds(self, head: Any) -> list[tuple[int, int]]:
        """Programs of 64 bits carry the list of their functions, for the errors that they catch."""
        if not self.wide or len(head.DATA_DIRECTORY) <= _EXCEPTION:
            return []
        place = head.DATA_DIRECTORY[_EXCEPTION]
        table = self.pe.get_data(place.VirtualAddress, place.Size) if place.Size else b""
        rows = {struct.unpack_from("<2I", table, at) for at in range(0, len(table) - 11, 12)}
        return sorted((start, end) for start, end in rows if 0 < start < end)

    # Find

    def using(self, words: Iterable[str]) -> list[Function]:
        """The functions that use one of these texts or of these functions of Windows, the ones that use the most first."""
        words = [word for word in dict.fromkeys(words) if len(word) >= 3]
        texts = self._texts(words)
        calls = {
            place: name
            for place, name in self.names.items()
            if any(re.fullmatch(rf"(?i){re.escape(word)}[AW]?", name.partition("!")[2]) for word in words)
        }
        found: dict[int, Function] = {}
        start = end = 0
        for at, cited in sorted(self._references(texts, calls)):
            if not start <= at < end:
                if self._late():
                    break
                start, end = self.around(at)
            one = found.setdefault(start, Function(start, end))
            if cited not in one.cites:
                one.cites.append(cited)
        return sorted(found.values(), key=lambda one: (-len(one.cites), one.end - one.start))

    def _late(self) -> bool:
        self.cut = self.cut or time.monotonic() > self.until
        return self.cut

    def _texts(self, words: list[str]) -> dict[int, str]:
        """Where these words are written, in the two ways of Windows."""
        found, low = (
            {},
            self.data.lower(),
        )  # once: looking for each word in any case took 45 seconds for 89 MB
        for word in words:
            for shape in (
                word.encode("utf-8", "replace").lower(),
                word.encode("utf-16-le", "replace").lower(),
            ):
                at = low.find(shape)
                for _ in range(200):
                    if at < 0:
                        break
                    place = self.pe.get_rva_from_offset(at)
                    if place:
                        found[place] = word
                    at = low.find(shape, at + 1)
        return found

    def _references(self, texts: dict[int, str], calls: dict[int, str]) -> list[tuple[int, str]]:
        """Each place of the code that points at one of them. A text is often a part of a longer one."""
        places, near = sorted(texts), []
        found: list[tuple[int, str]] = []

        def met(at: int, target: int) -> None:
            if target in calls:
                found.append((at, calls[target]))
                return
            after = bisect_right(places, target - 1)
            if after < len(places) and places[after] - target <= NEAR:
                near.append((places[after], target, at))

        for start, code in self.code:
            if self.wide:
                # The way in which 64 bits name a place: how far it is from the next instruction.
                for number, match in enumerate(re.finditer(rb"[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](?=....)", code, re.DOTALL)):  # fmt: skip
                    if number % 65_536 == 65_535 and self._late():
                        break
                    at = match.end()
                    away = struct.unpack_from("<i", code, at)[0]
                    if code[at - 2 : at] == b"\xff\x25" and start + at + 4 + away in calls:
                        self.through[start + at - 2] = calls[start + at + 4 + away]
                    for more in (4, 5, 8):  # a constant can follow it
                        met(start + at, start + at + more + away)
            else:
                low, high = self.base, self.base + self.pe.OPTIONAL_HEADER.SizeOfImage  # type: ignore[attr-defined]
                top = bytes([high >> 24 & 0xFF, low >> 24 & 0xFF])
                for number, match in enumerate(re.finditer(b"(?=...[" + re.escape(bytes([min(top)])) + b"-" + re.escape(bytes([max(top)])) + b"])", code, re.DOTALL)):  # fmt: skip
                    if number % 65_536 == 65_535 and self._late():
                        break
                    at = match.start()
                    value = struct.unpack_from("<I", code, at)[0]
                    if low <= value < high:
                        if code[at - 2 : at] == b"\xff\x25" and value - low in calls:
                            self.through[start + at - 2] = calls[value - low]
                        met(start + at, value - low)
        closest: dict[int, int] = {}
        for place, target, _ in near:
            closest[place] = max(closest.get(place, 0), target)
        found += [(at, texts[place]) for place, target, at in near if closest[place] == target]
        if self.through:  # compilers other than the one of Microsoft go through them
            for start, code in self.code:
                for number, match in enumerate(re.finditer(rb"[\xe8\xe9](?=....)", code, re.DOTALL)):
                    if number % 65_536 == 65_535 and self._late():
                        break
                    target = start + match.end() + 4 + struct.unpack_from("<i", code, match.end())[0]
                    if target in self.through:
                        found.append((start + match.start(), self.through[target]))
        return [one for one in found if one[0] - 2 not in self.through and one[0] not in self.through]

    def around(self, at: int) -> tuple[int, int]:
        """The function that holds this place."""
        number = bisect_right(self._starts, at) - 1
        if number >= 0 and self.bounds[number][0] <= at < self.bounds[number][1]:
            return self.bounds[number]
        for start, code in self.code:
            if start <= at < start + len(code):
                here = at - start
                marks = [match.end() for match in re.finditer(rb"(?:\xcc|\xc3|\xc2..|\x90)(?=\x55\x8b\xec|\x55\x89\xe5|\x48[\x83\x89\x8b]|\x40[\x53-\x57]|[\x53\x56\x57]\x8b)",
                                                              code[max(0, here - 0x2000) : here], re.DOTALL)]  # fmt: skip
                first = max(0, here - 0x2000) + marks[-1] if marks else max(0, here - 0x100)
                last = re.search(
                    rb"(?:\xc3|\xc2..)(?:\xcc|\x90|\x55\x8b\xec)", code[here : here + 0x4000], re.DOTALL
                )
                return start + first, start + min(len(code), here + (last.start() + 1 if last else 0x400))
        return at, at + 0x100

    def callers(self, function: Function) -> list[Function]:
        """The functions that call this one: what it is used for is often written there."""
        found: dict[int, Function] = {}
        for start, code in self.code:
            for match in re.finditer(rb"[\xe8\xe9](?=....)", code, re.DOTALL):
                if start + match.end() + 4 + struct.unpack_from("<i", code, match.end())[0] == function.start:
                    first, last = self.around(start + match.start())
                    found.setdefault(first, Function(first, last, [f"sub_{function.start:x}"]))
        return list(found.values())

    # Write

    def listing(self, function: Function, most: int = MOST_LINES) -> str:
        """The code of a function, with the names and the texts that it uses. A long one keeps only the lines that tell."""
        import capstone

        reader = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if self.wide else capstone.CS_MODE_32)
        reader.skipdata = True
        body = self._bytes(function.start, min(function.end - function.start, 60_000))
        lines, telling = [], []
        for one in reader.disasm(body, function.start):
            told = self._told(one)
            line = f"  {one.address:x}  {one.mnemonic} {one.op_str}{f'   ; {told}' if told else ''}"
            lines.append(line)
            if told or one.mnemonic in ("ret", "syscall", "int"):
                telling.append(line)
        cut = len(lines) > most
        shown = telling[:most] if cut else lines
        head = f"sub_{function.start:x}, {function.end - function.start} bytes, uses: {', '.join(function.cites) or '?'}"
        return "\n".join([head + (f" ({len(lines)} instructions, only the ones that tell are here)" if cut else ""), *shown])  # fmt: skip

    def _bytes(self, start: int, size: int) -> bytes:
        return next((code[start - first :][:size] for first, code in self.code if first <= start < first + len(code)), b"")  # fmt: skip

    def _told(self, one: Any) -> str:
        """The name of what an instruction points at: a function of Windows, one of the program, or a text."""
        near = re.search(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]", one.op_str)
        if near:
            place = one.address + one.size + int(near[2], 0) * (1 if near[1] == "+" else -1)
        else:
            far = re.search(r"(?<![\w-])0x([0-9a-f]{4,16})\b", one.op_str)
            if not far:
                return ""
            place = int(far[1], 16)
            if "[" in one.op_str or one.mnemonic not in ("call", "jmp"):
                place -= self.base  # a jump is counted from here, a place of the memory is written whole
        if place in self.names or place in self.through:
            return self.names.get(place) or self.through[place]
        return "" if one.mnemonic == "call" else self._text(place)

    def _text(self, place: int) -> str:
        try:
            raw = self.pe.get_data(place, 400)
        except pefile.PEFormatError:
            return ""
        plain = re.match(rb"[\x20-\x7e\t]{4,}", raw)
        wide = re.match(rb"(?:[\x20-\x7e]\0){4,}", raw)
        text = wide[0].decode("utf-16-le") if wide else plain[0].decode("ascii") if plain else ""
        return f'"{text[:160]}"' if text else ""


def read(data: bytes, words: Iterable[str], most: int = MOST_FUNCTIONS) -> tuple[list[Function], str]:
    """The functions that use these words, and their code as a text. Nothing when this program is of another kind."""
    code = Code(data)
    if not code.readable:
        return [], ""
    found = code.using(words)[:most]
    text = "\n\n".join(code.listing(one) for one in found)
    return found, (CUT if code.cut else "") + text
