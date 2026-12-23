"""Read a Windows program without running it: what it asks Windows for, what it hides, what it contains."""

from __future__ import annotations

import math
import re
from collections import Counter
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import pefile

MANIFEST, VERSION, ICON = 24, 16, 14

# What a group of functions allows, in the order of the report. A program that has one is not malicious for that.
ABILITIES: dict[str, tuple[str, ...]] = {
    "network": ("InternetOpen", "InternetConnect", "HttpSendRequest", "WinHttpOpen", "WinHttpSendRequest", "WSAStartup",
                "WSASocket", "connect", "getaddrinfo", "DnsQuery_"),
    "download": ("URLDownloadToFile", "URLDownloadToCacheFile", "URLOpenBlockingStream"),
    "inject": ("WriteProcessMemory", "CreateRemoteThread", "NtWriteVirtualMemory", "NtUnmapViewOfSection",
               "ZwUnmapViewOfSection", "SetThreadContext", "QueueUserAPC", "NtCreateThreadEx", "RtlCreateUserThread"),
    "read_other_programs": ("ReadProcessMemory", "NtReadVirtualMemory", "MiniDumpWriteDump"),
    "decrypt_browser": ("CryptUnprotectData",),
    "keyboard": ("SetWindowsHookEx", "GetRawInputData", "GetAsyncKeyState", "GetKeyboardState"),
    "screenshot": ("BitBlt", "GdipSaveImageToFile", "PrintWindow"),
    "clipboard": ("GetClipboardData", "AddClipboardFormatListener"),
    "service": ("CreateService", "ChangeServiceConfig"),
    "driver": ("NtLoadDriver", "ZwLoadDriver", "FilterLoad"),
    "privileges": ("AdjustTokenPrivileges", "DuplicateTokenEx", "ImpersonateLoggedOnUser", "RtlAdjustPrivilege"),
    "run_programs": ("CreateProcess", "ShellExecute", "WinExec", "system", "_popen", "_wsystem"),
    "encrypt_files": ("CryptEncrypt", "BCryptEncrypt"),
}  # fmt: skip


@dataclass
class Section:
    name: str
    size: int
    entropy: float
    writable_code: bool


@dataclass
class Program:
    kind: str = "exe"  # exe, dll or driver
    bits: int = 0
    dotnet: bool = False
    built: str = ""
    symbols: str = ""  # the path of the project on the computer of its author
    admin: str = ""  # what the manifest asks for
    told: dict[str, str] = field(default_factory=dict)  # name, company and version that it gives itself
    imports: dict[str, list[str]] = field(default_factory=dict)
    abilities: dict[str, list[str]] = field(default_factory=dict)
    sections: list[Section] = field(default_factory=list)
    inside: list[tuple[str, bytes]] = field(default_factory=list)  # files kept in its resources
    overlay: int = 0  # bytes added after the program
    overlay_at: int = 0
    packed: list[str] = field(default_factory=list)  # reasons to think that the real code is not readable
    broken: str = ""


def entropy(data: bytes) -> float:
    """From 0 to 8. One byte out of three, five or more is enough for a big section, and counting them all took 14 s for
    200 MB. The step is odd, because what programs hold is aligned on even places."""
    if not data:
        return 0.0
    data = data[:: len(data) // 4_000_000 | 1]
    size = len(data)
    return -sum(count / size * math.log2(count / size) for count in Counter(data).values())


def read(data: bytes) -> Program:
    found = Program()
    try:
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError as error:
        found.broken = str(error)
        return found
    wanted = ("IMPORT", "DELAY_IMPORT", "RESOURCE")
    pe.parse_data_directories([pefile.DIRECTORY_ENTRY[f"IMAGE_DIRECTORY_ENTRY_{name}"] for name in wanted])
    with suppress(
        AttributeError
    ):  # pefile breaks on some notes of the compiler, which must not hide the rest
        pe.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"]])
    header: Any = pe.OPTIONAL_HEADER
    found.kind = "driver" if header.Subsystem == 1 else "dll" if pe.is_dll() else "exe"
    found.bits = 64 if header.Magic == 0x20B else 32
    found.dotnet = len(header.DATA_DIRECTORY) > 14 and header.DATA_DIRECTORY[14].Size > 0
    found.built = _date(pe.FILE_HEADER.TimeDateStamp)
    _imports(pe, found)
    _sections(pe, found, data)
    _debug(pe, found)
    _resources(pe, found)
    _names(pe, found)
    start = pe.get_overlay_data_start_offset()
    security = header.DATA_DIRECTORY[4] if len(header.DATA_DIRECTORY) > 4 else None
    signature = security.Size if security and security.VirtualAddress else 0
    if start is not None and len(data) - start > signature + 16:
        found.overlay, found.overlay_at = len(data) - start - signature, start
    _packed(found, data)
    return found


def _date(stamp: int) -> str:
    """Some compilers write a number that is not a date: then there is none."""
    try:
        when = datetime.fromtimestamp(stamp, UTC)
    except (OverflowError, OSError, ValueError):
        return ""
    return f"{when:%Y-%m-%d %H:%M}" if datetime(1998, 1, 1, tzinfo=UTC) < when <= datetime.now(UTC) else ""


def _imports(pe: Any, found: Program) -> None:
    for entry in [
        *getattr(pe, "DIRECTORY_ENTRY_IMPORT", ()),
        *getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", ()),
    ]:
        library = (entry.dll or b"?").decode("latin-1").lower()
        names = [one.name.decode("latin-1") if one.name else f"#{one.ordinal}" for one in entry.imports]
        found.imports.setdefault(library, []).extend(names)
    called = {name for names in found.imports.values() for name in names}
    for ability, starts in ABILITIES.items():
        used = sorted(
            name for name in called if any(re.fullmatch(rf"{start}(Ex)?[AW]?", name) for start in starts)
        )
        if ability == "network" and "ws2_32.dll" in found.imports and not used:
            used = ["ws2_32.dll"]
        if used:
            found.abilities[ability] = used


def _sections(pe: Any, found: Program, data: bytes) -> None:
    for section in pe.sections:
        flags = section.Characteristics
        found.sections.append(Section(
            section.Name.rstrip(b"\0").decode("latin-1"), section.SizeOfRawData,
            round(entropy(data[section.PointerToRawData :][: section.SizeOfRawData]), 2),
            bool(flags & 0x20000000 and flags & 0x80000000),
        ))  # fmt: skip


def _debug(pe: Any, found: Program) -> None:
    for entry in getattr(pe, "DIRECTORY_ENTRY_DEBUG", ()):
        path = getattr(entry.entry, "PdbFileName", b"") if entry.entry else b""
        if path:
            found.symbols = path.rstrip(b"\0").decode("utf-8", "replace")


def _resources(pe: Any, found: Program) -> None:
    for kind in getattr(getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None), "entries", ()):
        for name in getattr(getattr(kind, "directory", None), "entries", ()):
            for language in getattr(getattr(name, "directory", None), "entries", ()):
                where = language.data.struct
                try:
                    data = pe.get_data(where.OffsetToData, where.Size)
                except pefile.PEFormatError:
                    continue
                if kind.id == MANIFEST:
                    asked = re.search(rb"requestedExecutionLevel[^>]*level\s*=\s*['\"](\w+)", data)
                    found.admin = asked[1].decode() if asked else found.admin
                elif data[:2] == b"MZ" or data[:4] in (b"PK\x03\x04", b"7z\xbc\xaf", b"Rar!", b"MSCF"):
                    label = str(name.name or name.id)
                    found.inside.append((f"resource {kind.name or kind.id}/{label}", data))


def _names(pe: Any, found: Program) -> None:
    for group in getattr(pe, "FileInfo", None) or ():
        for info in group:
            for table in getattr(info, "StringTable", ()):
                for key, value in table.entries.items():
                    text = value.decode("utf-8", "replace").strip()
                    if text:
                        found.told[key.decode("utf-8", "replace")] = text[:120]


def _packed(found: Program, data: bytes) -> None:
    """Reasons that hold for any packer. The name of the packer comes from Detect It Easy."""
    code = [section for section in found.sections if section.size]
    if not found.dotnet and sum(map(len, found.imports.values())) <= 10 and len(data) > 20_000:
        found.packed.append("few_imports")
    if any(section.entropy > 7.2 and section.name.lower() not in (".rsrc", ".reloc") for section in code):
        found.packed.append("random_code")
    if any(section.writable_code for section in found.sections):
        found.packed.append("writable_code")
    if any(section.name.startswith(".text") and not section.size for section in found.sections):
        found.packed.append("empty_code")
