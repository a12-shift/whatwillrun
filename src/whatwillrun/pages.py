"""A web page that asks its visitor to paste a command: the fake "prove that you are human" trick."""

from __future__ import annotations

import base64
import binascii
import html
import re

_QUOTED = r"(?P<{0}>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)"
_COPY = re.compile(
    r"(?:clipboard\s*\.\s*writeText|setData\s*\(\s*['\"]text(?:/plain)?['\"]\s*,)\s*\(?\s*"
    rf"(?:atob\s*\(\s*(?P<coded>['\"][\w+/=]+['\"])|{_QUOTED.format('text')}|(?P<name>[A-Za-z_$][\w$]*))"
)
_COMMAND = re.compile(
    r"(?i)\b(powershell|pwsh|mshta|cmd(\.exe)?\s*/|curl|wget|iwr|irm|iex|msiexec|rundll32|regsvr32|certutil|bash|zsh"
    r"|osascript|base64|conhost|finger|nslookup)\b"
)
_LURE = re.compile(
    r"(?i)(windows( key| button| logo)?|\bwin|⊞|cmd|command|⌘)\W{0,12}\+\W{0,12}(r|x|space)\b|ctrl\W{0,12}\+\W{0,12}v\b"
    r"|(verify|prove|confirm)[^.<]{0,30}\b(you are|you're|are you)\b[^.<]{0,12}\bhuman|not a robot|captcha"
)


def _written(text: str) -> str:
    signs = {"n": "\n", "t": "\t", "r": "\r"}
    text = re.sub(r"\\x([\da-fA-F]{2})|\\u([\da-fA-F]{4})", lambda m: chr(int(m[1] or m[2], 16)), text[1:-1])
    return re.sub(r"\\(.)", lambda m: signs.get(m[1], m[1]), text, flags=re.DOTALL)


def copied_commands(page: str) -> list[str]:
    """The commands that the page puts in the clipboard."""
    found = []
    for match in _COPY.finditer(page):
        text = ""
        if match["coded"]:
            try:
                text = base64.b64decode(match["coded"][1:-1]).decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                continue
        elif match["text"]:
            text = _written(match["text"])
        else:
            name = re.escape(match["name"])
            value = re.search(rf"\b{name}\s*=\s*{_QUOTED.format('text')}", page)
            text = _written(value["text"]) if value else ""
        if _COMMAND.search(text) and text not in found:
            found.append(text)
    return found


def lure(page: str) -> str:
    """The words that ask the visitor to run what was just copied."""
    text = html.unescape(
        re.sub(r"<(script|style)\b.*?</\1\s*>|<[^>]+>", " ", page, flags=re.DOTALL | re.IGNORECASE)
    )
    text = re.sub(r"\s+", " ", text)
    found = _LURE.search(text)
    return text[max(0, found.start() - 40) : found.end() + 60].strip() if found else ""
