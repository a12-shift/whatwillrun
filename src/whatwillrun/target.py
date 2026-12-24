"""Tell what was pasted: a command, an address, a GitHub repository, a file or a fingerprint."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .normalize import Note, clean


@dataclass
class Target:
    kind: str  # command, url, repository, file or hash
    value: str
    language: str = ""
    notes: list[Note] = field(default_factory=list)
    pasted: bool = (
        True  # typed by the person. A script received as a file is read in the same way, and may be long
    )


_GITHUB = re.compile(
    r"(?i)^(?:https?://(?:www\.)?github\.com/|git@github\.com:)([\w.-]+)/([\w.-]+?)(?:\.git)?(/.*)?$"
)
_POWERSHELL = re.compile(
    r"(?i)(^|[\s|;(&{])(irm|iwr|iex|invoke-\w+|start-process|new-object|set-executionpolicy|add-mppreference|"
    r"set-mppreference|install-module|out-file|start-bitstransfer)\b|\$env:|\[(system\.)?(net|io|text|convert|"
    r"scriptblock|reflection)\b|(^|[\s;])\$\w+\s*=\s*[('\"\[]"
)
_BATCH = re.compile(
    r"(?i)^\s*\"?([a-z]:\\\S*\\)?(powershell|pwsh|cmd|mshta|certutil|bitsadmin|msiexec|rundll32|regsvr32|wscript|"
    r"cscript|forfiles|conhost|start|reg|schtasks|pushd|explorer|net(?=\s+use))(\.exe)?\"?(\s|$)|%\w+%"
)
_COMMANDS = re.compile(
    r"^\s*(sudo|curl|wget|bash|sh|zsh|npm|npx|pnpm|yarn|bunx?|deno|pip3?|pipx|uvx?|python3?|node|go|cargo|gem|"
    r"brew|apt(-get)?|dnf|yum|pacman|winget|scoop|choco|docker|podman|git|claude|code|make|eval|source|echo)\s"
)

_PROGRAMS = ("exe|msi|msix|scr|com|pif|dll|sys|bat|cmd|ps1|vbs|vbe|jse?|wsf|hta|lnk|jar|apk|dmg|pkg|deb|rpm|"
             "appimage|sh|py|vsix|crx|xpi")  # fmt: skip
_DOCUMENTS = ("pdf|doc[xm]?|xls[xm]?|ppt[xm]?|rtf|one|eml|msg|html?|svg|chm|url|txt|zip|rar|7z|tar|t?gz|xz|cab|"
              "iso|img|jpe?g|png|mp[34]")  # fmt: skip

PROMPTS = (
    (r"\s*PS(?: [^>\n]*)?>\s*", "powershell"),
    (r"\s*[A-Za-z]:\\[^>\n]*>\s*", "batch"),
    (r"\s*(?:[\w.-]+@[\w.-]+[^$#\n]*)?[$#%❯➜]\s+", "shell"),
)


def _without_prompt(text: str) -> tuple[str, str]:
    """Remove what the terminal shows before a command. Returns the text and the language it tells."""
    text = text.strip("\n")
    for pattern, language in PROMPTS:
        found = re.match(pattern, text)
        if found:
            lines = text[found.end() :].split("\n")
            follow = [re.sub(r"^>{1,2} ?", "", line) for line in lines[1:]]
            return "\n".join([lines[0], *follow]), language
    return text, ""


def guess_language(text: str) -> str:
    launcher = re.match(r"(?i)\s*(powershell|pwsh)(\.exe)?\s", text)
    if launcher and "'" in text and '"' not in text:
        return "powershell"  # cmd does not know these quotes
    if re.match(r"\s*&\s*\S", text):
        return "powershell"
    if _BATCH.search(text) and not re.search(r"^\s*(sudo|bash|sh)\b", text):
        return "batch"
    if _POWERSHELL.search(text):
        return "powershell"
    return "shell"


def parse(text: str, language: str = "") -> Target:
    cleaned = clean(text)
    value = cleaned.text.strip()
    notes = list(cleaned.notes)
    bare = value.strip("\"'")
    if re.fullmatch(r"[\da-fA-F]{32}|[\da-fA-F]{40}|[\da-fA-F]{64}", bare):
        return Target("hash", bare.lower(), notes=notes)
    if elsewhere(bare) and "\n" not in bare:
        return Target("command", value, language or "batch", notes)
    if "\n" not in bare and len(bare) < 1_000 and _is_file(text.strip().strip("\"'")):
        return Target("file", text.strip().strip("\"'"), notes=notes)
    if not re.search(r"\s", bare) and not language:
        found = _GITHUB.match(bare)
        if found:
            rest = found[3] or ""
            blob = re.match(r"/(?:blob|raw)/(.+)", rest)
            if blob:
                path = f"https://raw.githubusercontent.com/{found[1]}/{found[2]}/{blob[1].split('?')[0]}"
                return Target("url", path, notes=notes)
            if not re.match(r"/(releases/(download|latest/download)|archive|zipball|tarball)/", rest):
                return Target("repository", f"{found[1]}/{re.split('[?#]', found[2])[0]}", notes=notes)
        if re.match(r"(?i)https?://", bare):
            return Target("url", bare, notes=notes)
        if re.fullmatch(r"[\w-][\w.-]*/[\w-][\w.-]*", bare) and not _looks_like_host(bare.split("/")[0]):
            return Target("repository", bare, notes=notes)
        if _looks_like_host(re.split(r"[/:]", bare)[0]):
            return Target("url", "https://" + bare, notes=notes)
    notes += _staging(value)
    if {note.rule for note in notes} >= {"padding", "fake_check"}:
        value = re.sub(r"[ \t]{40,}[^|&;\n]*$", "", value)  # only there to be seen
    command, told = _without_prompt(value)
    return Target("command", command, language or told or guess_language(command), notes)


def _staging(command: str) -> list[Note]:
    """What fake "prove that you are human" pages add, so that the command looks harmless."""
    notes = []
    space = re.search(r"(?<![ \t])[ \t]{40,}(?=\S)", command)
    if space:
        notes.append(Note("padding", 1, command[space.end() : space.end() + 80]))
    message = re.search(
        r"(?i)(?:#|\brem\b|::|<#|[ \t]{40}).{0,60}?(not a robot|captcha|cloudflare|human|verif\w* (id|code|hash)).{0,60}",
        command,
    )
    if message:
        notes.append(Note("fake_check", 1, message[0].strip()))
    return notes


def missing(text: str) -> bool:
    """Somebody gave the path of a file and nothing is there. Read as a command, it would look harmless."""
    bare = text.strip().strip("\"'")
    if not bare or re.search(r"[\n|;&<>`$]", bare) or elsewhere(bare):
        return False
    if _is_file(bare) or _is_file(bare, folder=True):
        return False
    first, _, rest = bare.partition(" ")
    if not re.match(r"[A-Za-z]:[\\/]|\\\\|~[\\/]|\.{0,2}[\\/]|%\w+%[\\/]", bare):
        if rest:  # "facture (1).pdf", but not "start setup.exe"
            known = _COMMANDS.search(bare) or guess_language(bare) != "shell"
            return not known and bool(re.search(rf"(?i)\.({_DOCUMENTS})$", bare))
        return bool(re.fullmatch(rf"(?i)[^/\\:]+\.({_PROGRAMS}|{_DOCUMENTS})", bare))
    if not rest:
        return True
    run = re.search(r"\s([-/]\w|https?:)", bare) or re.search(rf"(?i)\.({_PROGRAMS})$", first)
    return not run and not re.match(r"/(usr|s?bin|opt)/", bare) and bool(re.search(r"\.\w{1,8}$", bare))


def one_word(text: str) -> bool:
    """A name alone, such as "requests": as a command it does nothing that I can see, and it may name a package."""
    return parse(text).kind == "command" and bool(re.fullmatch(r"[\w@][\w.@+-]*", text.strip()))


def elsewhere(text: str) -> bool:
    """A path on another computer. Only looking at it would send there the name and a proof of the password of the person."""
    path = text.strip().strip("\"'").replace("/", "\\").lower()
    return path.startswith("\\\\") and not re.match(r"\\\\[?.]\\[a-z]:|\\\\wsl(\.localhost|\$)\\", path)


def _is_file(text: str, folder: bool = False) -> bool:
    if elsewhere(text):
        return False
    try:
        place = Path(text).expanduser()
        return place.is_dir() if folder else place.is_file()
    except (OSError, ValueError, RuntimeError):
        return False


def _looks_like_host(text: str) -> bool:
    return bool(re.fullmatch(r"(?i)(?:[a-z0-9-]+\.)+[a-z]{2,}", text)) and not re.search(
        r"(?i)\.(exe|ps1|sh|bat|cmd|zip|msi|py|js|dll)$", text
    )
