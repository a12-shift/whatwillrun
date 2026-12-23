"""Tell what a file really is, whatever its name says, and what an archive holds."""

from __future__ import annotations

import io
import re
import struct
import tarfile
import zipfile
import zlib
from collections.abc import Iterable
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any

from .fetch import decode

MAX_MEMBERS = 5_000
MAX_MEMBER = 60_000_000
PROGRAMS = {"windows_program", "linux_program", "mac_program", "msi", "java_program", "android_app"}
ARCHIVES = {"zip", "tar", "7z", "rar", "gzip", "zstd", "xz"}

_STARTS = (
    (b"\x7fELF", "linux_program"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "msi"),
    (b"%PDF", "pdf"),
    (b"\x89PNG", "image"),
    (b"\xff\xd8\xff", "image"),
    (b"GIF8", "image"),
    (b"BZh", "tar"),
    (b"\xfd7zXZ\0", "xz"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"!<arch>\ndebian", "linux_package"),
    (b"\xed\xab\xee\xdb", "linux_package"),
    (b"L\0\0\0\x01\x14\x02\0", "shortcut"),
    (b"ITSF", "help_file"),
)
_MAC = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce")


@dataclass(frozen=True)
class Member:
    name: str
    size: int
    encrypted: bool = False


def file_kind(data: bytes) -> str:
    if not data:
        return "empty"
    for start, kind in _STARTS:
        if data.startswith(start):
            return kind
    if data[:2] == b"MZ":
        return "windows_program"
    if data[:4] in _MAC:
        return "mac_program"
    if data[:4] == b"\xca\xfe\xba\xbe" and len(data) >= 8:
        return "mac_program" if struct.unpack(">I", data[4:8])[0] < 0x20 else "java_class"
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        names = {member.name for member in list_archive(data)}
        if "AndroidManifest.xml" in names:
            return "android_app"
        return "java_program" if "META-INF/MANIFEST.MF" in names else "zip"
    if data[:2] == b"\x1f\x8b":
        return "tar" if _is_tar(data) else "gzip"
    if data[257:262] == b"ustar":
        return "tar"
    text = decode(data)
    if text is None:
        return "unknown"
    if re.match(r"(?i)<(!doctype html|html|head|body)\b", _past_comments(text[:4000])):
        return "html"
    return "text"


def _past_comments(text: str) -> str:
    """Where a page starts. A loop, and not a pattern: a page made of comments would hold it for good."""
    text = text.lstrip()
    while text.startswith("<!--") and "-->" in text[4:]:
        text = text[4:].partition("-->")[2].lstrip()
    return text


def _is_tar(data: bytes) -> bool:
    try:
        return zlib.decompressobj(31).decompress(data, 1024)[257:262] == b"ustar"
    except zlib.error:
        return False


_LINES = {
    "powershell": r"(?im)^[ \t]*(param\s*\(|\$\w+\s*=|function\s+\w+-\w+|\[CmdletBinding|write-host\b|#requires)"
    r"|\b(invoke-(webrequest|expression|restmethod)|new-object|\$env:|start-process|set-strictmode)\b",
    "batch": r"(?im)^[ \t]*@?(echo off|setlocal|rem\s|goto\s+:?\w+|set\s+\"?\w+=)|%~dp0|%[a-z]+%",
    "shell": r"(?m)^[ \t]*(set -[eux]+|fi|done|esac|then|export \w+=|\w+\(\)\s*\{)\s*|\$\{\w+[:}]|\[\[? -\w ",
}
_ENDINGS = {
    "ps1": "powershell", "psm1": "powershell", "psd1": "powershell", "bat": "batch", "cmd": "batch",
    "sh": "shell", "bash": "shell", "zsh": "shell", "command": "shell", "py": "python", "js": "javascript",
    "mjs": "javascript", "vbs": "vbscript", "hta": "html", "rb": "ruby", "pl": "perl", "php": "php",
}  # fmt: skip


def script_language(text: str, hint: str = "") -> str:
    """The language of a script, from its first line, its name, then its content."""
    first = re.match(r"#!\s*\S*?(?:env\s+(?:-S\s+)?)?([\w.]+)(?:\s|$)", text)
    if first:
        program = first[1].rsplit("/", 1)[-1]
        program = "python" if program.startswith("python") else program
        return {"node": "javascript", "pwsh": "powershell", "python": "python", "ruby": "ruby",
                "perl": "perl", "php": "php", "osascript": "applescript"}.get(program, "shell")  # fmt: skip
    name = re.split(r"[?#]", hint)[0].rsplit("/", 1)[-1]
    ending = _ENDINGS.get(name.rsplit(".", 1)[-1].lower()) if "." in name else None
    if ending:
        return ending
    scores = {language: len(re.findall(pattern, text[:200_000])) for language, pattern in _LINES.items()}
    best = max(scores, key=lambda language: scores[language])
    return best if scores[best] else ""


def list_archive(data: bytes) -> list[Member]:
    try:
        if data[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                return [Member(i.filename, i.file_size, bool(i.flag_bits & 1))
                        for i in archive.infolist()[:MAX_MEMBERS] if not i.is_dir()]  # fmt: skip
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            found = []
            for info in archive:
                if info.isfile():
                    found.append(Member(info.name.removeprefix("./"), info.size))
                if len(found) >= MAX_MEMBERS:
                    break
            return found
    except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, ValueError, zlib.error):
        return []


def read_member(data: bytes, name: str, password: str = "", limit: int = MAX_MEMBER) -> bytes | None:
    """One file of an archive, kept in memory. `limit` protects against files made to fill it."""
    wanted = name.replace("\\", "/").strip("/").lower()
    try:
        if data[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                entry = _find(archive.infolist(), wanted, "filename")
                if entry is None or entry.file_size > limit:
                    return None
                with archive.open(entry, pwd=password.encode() or None) as stream:
                    return stream.read(limit)
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            found = _find((info for info in archive if info.isfile()), wanted, "name")
            stream = archive.extractfile(found) if found and found.size <= limit else None
            return stream.read(limit) if stream else None
    except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, ValueError, RuntimeError, zlib.error):
        return None  # RuntimeError: a password is needed


def find_member(data: bytes, name: str) -> Member | None:
    return _find(list_archive(data), name.replace("\\", "/").strip("/").lower(), "name")


def _find(entries: Iterable[Any], wanted: str, name: str) -> Any:
    """The file that a script asks for. Its name can be shorter there, after `tar --strip-components`, or have
    a star in place of a folder. Then only one file may match: with two, nobody knows which one would run."""
    near = []
    for entry in entries:
        path = getattr(entry, name).replace("\\", "/").removeprefix("./").lower()
        if path == wanted:
            return entry
        starred = "*" in wanted and path.count("/") == wanted.count("/") and fnmatchcase(path, wanted)
        if starred or path.endswith("/" + wanted):
            near.append(entry)
    return near[0] if len(near) == 1 else None
