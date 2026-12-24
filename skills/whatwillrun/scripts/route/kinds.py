"""What a file really is, whatever its name says, and the tricks that hide it."""

from __future__ import annotations

import re
import struct
import unicodedata
import zipfile
from io import BytesIO
from pathlib import PurePosixPath

from whatwillrun.sniff import script_language

# What Windows runs or opens with a program when somebody double-clicks on it.
RUNS = {
    "exe", "scr", "com", "pif", "cpl", "msi", "msix", "appx", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf",
    "wsh", "hta", "lnk", "url", "jar", "reg", "msc", "chm", "sys", "dll", "ocx", "appref-ms", "application", "gadget",
    "iso", "img", "vhd", "vhdx", "one", "xll", "library-ms", "search-ms", "settingcontent-ms", "ahk", "py", "pyw",
}  # fmt: skip
SCRIPTS = {
    "ps1": "powershell", "psm1": "powershell", "bat": "batch", "cmd": "batch", "vbs": "vbscript", "vbe": "vbscript",
    "js": "javascript", "jse": "javascript", "mjs": "javascript", "cjs": "javascript", "ts": "javascript",
    "wsf": "javascript", "hta": "html", "sh": "shell", "bash": "shell", "command": "shell", "py": "python",
    "pyw": "python", "lua": "lua", "luau": "lua", "ahk": "autohotkey", "rb": "ruby", "pl": "perl", "php": "php",
    "reg": "registry",
}  # fmt: skip
OPENS = {  # what 7-Zip can open to show what is inside
    "zip", "7z", "rar", "cab", "gzip", "bzip2", "xz", "zstd", "tar", "iso", "disk", "installer", "msi", "dmg", "deb",
    "rpm", "apk", "jar", "extension", "vsix", "help", "archive",
}  # fmt: skip
# The ends of names that promise an archive. When nothing inside can be seen, that is not "a single file".
ARCHIVES = {"zip", "7z", "rar", "tar", "gz", "tgz", "bz2", "tbz2", "xz", "txz", "zst", "lzma", "cab", "iso", "cpio", "lzh", "lha", "arj", "wim"}  # fmt: skip
_STARTS: tuple[tuple[bytes, str], ...] = (
    (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "rar"), (b"MSCF", "cab"), (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"), (b"\xfd7zXZ\0", "xz"), (b"\x28\xb5\x2f\xfd", "zstd"), (b"%PDF", "pdf"), (b"{\\rt", "rtf"),
    (b"L\0\0\0\x01\x14\x02\0", "shortcut"), (b"ITSF", "help"), (b"\x7fELF", "linux_program"),
    (b"!<arch>\ndebian", "deb"), (b"\xed\xab\xee\xdb", "rpm"), (b"Cr24", "extension"), (b"KDMV", "disk"),
    (b"MSWIM\0\0\0", "disk"), (b"\x60\xea", "archive"), (b"\x1f\x9d", "archive"), (b"xar!", "archive"),
    (b"070701", "archive"), (b"vhdxfile", "disk"), (b"conectix", "disk"), (b"\x89PNG", "image"), (b"\xff\xd8\xff", "image"),
    (b"GIF8", "image"), (b"BM", "image"), (b"ID3", "sound"), (b"OggS", "sound"), (b"fLaC", "sound"),
    (b"\0asm", "wasm"), (b"wOF2", "font"), (b"wOFF", "font"), (b"OTTO", "font"), (b"\0\1\0\0\0", "font"),
    (b"SQLite format 3\0", "database"), (b"MEI\014\013\012\013\016", "pyinstaller"),
    (b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d", "onenote"),
)  # fmt: skip
_TAG = re.compile(rb"(?i)<(?:!doctype|html|head|body|script|meta|iframe|svg)\b")
_MACS = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce")


def kind(data: bytes, name: str = "") -> str:
    """`data`: the file, or at least its first 40 000 bytes."""
    if not data:
        return "empty"
    ending = extension(name)
    if data[:2] == b"MZ":
        return "windows_program"
    if data[:4] in _MACS or (data[:4] == b"\xca\xfe\xba\xbe" and struct.unpack(">I", data[4:8])[0] < 0x20):
        return "mac_program"
    if data[:2] == b"PK" and (zipped := _zip(data, ending)):
        return zipped
    # Windows chooses what runs a script by the end of its name: "BM>nul" or a zero in a comment changes nothing.
    if ending in SCRIPTS and ending not in {"hta", "ts"}:
        return "script"
    # A browser does the same: "BM" before the page makes no picture of it. An archive under this name is still opened.
    if ending in ("hta", "html", "htm", "xhtml") and (_TAG.search(data) or not _opens(data)):
        return "web_page"
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "msi" if ending in ("msi", "msp", "mst") else "ole"
    for start, name_of_kind in _STARTS:
        if data.startswith(start):
            return name_of_kind
    if data[257:262] == b"ustar":
        return "tar"
    if data[0x8001:0x8006] in (b"CD001", b"BEA01"):
        return "iso"
    if data[7:14] == b"**ACE**" or re.match(rb"-l[hz][\dsd]-", data[2:7]):
        return "archive"
    if ending in ("vhd", "img", "ima", "vfd") and data[510:512] == b"\x55\xaa":
        return "disk"
    if data[4:8] == b"ftyp":
        return "video"
    if data[:4] == b"RIFF":
        return "image" if data[8:12] == b"WEBP" else "video"
    if ending == "pdf" and b"%PDF-" in data[:1024]:  # readers accept a few bytes before
        return "pdf"
    if b"\0" in data[:4096] and data[:2] not in (b"\xff\xfe", b"\xfe\xff") and not _nearly_text(data[:4096]):
        return "unknown"
    head = data[:6000].decode("utf-8", "replace").lstrip("\ufeff \r\n\t")
    if ending in SCRIPTS and ending != "hta":
        return "script"
    if head.startswith("<"):
        head = _after_prolog(data[:2_000_000].decode("utf-8", "replace"))
    head = head[:6000].lower()
    if head.startswith("<svg"):
        return "svg"
    if ending in ("hta", "html", "htm", "xhtml") or re.match(r"<(!--|!doctype html|html|head|script)", head):
        return "web_page"
    if ending == "url" or head.startswith("[internetshortcut]"):
        return "web_shortcut"
    if ending == "eml" or re.match(
        r"(received|return-path|delivered-to|mime-version|from|message-id): ", head
    ):
        return "mail"
    if head.startswith("#!"):
        return "script"
    return "text"


def _opens(data: bytes) -> bool:
    return data[257:262] == b"ustar" or any(
        data.startswith(start) and name in OPENS for start, name in _STARTS
    )


def _nearly_text(data: bytes) -> bool:
    """A text with one zero in it is still read by the programs that open it."""
    try:
        data[:-4].decode("utf-8")
    except UnicodeDecodeError:
        return False
    return data.count(0) * 50 < len(data)


_SPACE = re.compile("[\ufeff \r\n\t]*")


def _after_prolog(text: str) -> str:
    """A page without what may stand before its first tag: comments, the line of XML, and a DOCTYPE with its entities."""
    at = 0
    while True:
        at = _SPACE.match(text, at).end()  # type: ignore[union-attr]
        start = text[at : at + 14].lower()
        if start.startswith("<!--"):
            end = text.find("-->", at + 4) + 3
        elif start.startswith("<?"):
            end = text.find("?>", at) + 2
        elif start.startswith("<!doctype") and not start.startswith("<!doctype html"):
            opened, end = text.find("[", at), text.find(">", at) + 1
            if 0 <= opened < end:
                end = text.find(">", text.find("]", opened)) + 1 if "]" in text[opened:] else 0
        else:
            return text[at:]
        if end <= at:  # it never ends
            return text[at:]
        at = end


def _zip(data: bytes, ending: str) -> str:
    try:
        with zipfile.ZipFile(BytesIO(data)) as archive:
            names = set(archive.namelist())
    except (zipfile.BadZipFile, ValueError, OSError):
        names = set()
    if "AndroidManifest.xml" in names:
        return "apk"
    if "[Content_Types].xml" in names and names & {"word/document.xml", "xl/workbook.xml", "xl/workbook.bin",
                                                   "ppt/presentation.xml"}:  # fmt: skip
        return "ooxml"
    if "extension.vsixmanifest" in names:
        return "vsix"
    if "manifest.json" in names and ending in ("xpi", "crx", "zip"):
        return "extension"
    if "META-INF/MANIFEST.MF" in names and any(name.endswith(".class") for name in names):
        return "jar"
    if "AppxManifest.xml" in names or ending in ("msix", "appx", "msixbundle", "appxbundle"):
        return "installer"
    return "" if not names and ending in SCRIPTS else "zip"  # PK=1 is also the start of a script


_TEXTS = {
    "txt",
    "md",
    "rst",
    "log",
    "csv",
    "tsv",
    "json",
    "xml",
    "yml",
    "yaml",
    "ini",
    "cfg",
    "conf",
    "toml",
    "tex",
    "srt",
}
_CODE = re.compile(
    r"(?im)\bfunction\s*\w*\s*\(|\b(?:var|let|const)\s+[\w$]+\s*=|=>\s*\{|\beval\s*\(|\bwscript\.|\bactivexobject\b|\bcreateobject\s*\("
    r"|^[ \t]*(?:dim \w+|on error resume next|import \w[\w.]*\s*$|from \w[\w.]* import |def \w+\()"
)


def is_code(text: str, name: str) -> bool:
    """A script that lost the end of its name: "i", or a fingerprint. A name that announces a text is believed."""
    return extension(name) not in _TEXTS and bool(script_language(text, "") or _CODE.search(text[:200_000]))


# A picture or a font inside a page is announced: "base64,". The rest is written for a program, and not for a person.
_CODED = re.compile(r"(?<!base64,)(?<![A-Za-z0-9+/=,])[A-Za-z0-9+/=]{200,}")


def is_coded(text: str) -> bool:
    """A text of which a quarter or more is only long rows of letters: a piece that another program unfolds."""
    size = sum(len(one[0]) for one in _CODED.finditer(text))
    return size >= 10_000 and size >= len(text) // 4


def extension(name: str) -> str:
    return PurePosixPath(name.replace("\\", "/").rstrip(" .")).suffix.lstrip(".").lower()


_EXPECTED = {  # the kinds that an extension announces, for what people take for a document
    "pdf": {"pdf"}, "jpg": {"image"}, "jpeg": {"image"}, "png": {"image"}, "gif": {"image"}, "webp": {"image"},
    "bmp": {"image"}, "mp4": {"video"}, "mov": {"video"}, "mp3": {"sound", "unknown"}, "docx": {"ooxml", "ole"},
    "xlsx": {"ooxml", "ole"}, "pptx": {"ooxml", "ole"}, "doc": {"ole", "ooxml", "rtf"}, "xls": {"ole", "ooxml"},
    "txt": {"text", "script", "empty"}, "csv": {"text"}, "zip": {"zip", "apk", "jar", "ooxml", "vsix", "extension"},
    "rar": {"rar"}, "7z": {"7z"},
}  # fmt: skip


_PAPERS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx"}


def _joins(name: str, at: int) -> bool:
    """Persian, Hindi and emoji are written with these characters. Between two Latin letters, they only hide something."""
    if name[at] not in "\u200c\u200d\u200e\u200f":
        return False
    around = name[max(0, at - 1) : at] + name[at + 1 : at + 2]
    return bool(around) and not any(char.isascii() and char.isalnum() for char in around)


def disguises(name: str, real: str) -> list[str]:
    """Tricks of a name: invoice.pdf.exe, letters written backwards, spaces that push the end out of sight."""
    found = []
    ending = extension(name)
    stem = name.rsplit(".", 1)[0]
    before = extension(stem)
    # Git for Windows names its own release PortableGit.7z.exe, and jquery.csv.js is a library.
    if ending in RUNS and before in (
        _PAPERS if ending in {"js", "py"} else _EXPECTED.keys() - {"zip", "rar", "7z"}
    ):
        found.append("two_endings")
    if any(unicodedata.bidirectional(char) in ("RLO", "LRO", "RLE", "RLI", "LRI", "FSI") for char in name):
        found.append("backwards")
    if any(unicodedata.category(char) == "Cf" and not _joins(name, at) for at, char in enumerate(name)):
        found.append("invisible")
    if re.search(r"\s{8,}", name):
        found.append("spaces")
    if ending in _EXPECTED and real not in _EXPECTED[ending] and real not in ("unknown", "empty"):
        found.append("not_what_it_says")
    return found
