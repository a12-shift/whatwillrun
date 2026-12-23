"""Undo the tricks that make a text look different from what a computer reads."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

# Letters from other alphabets that look like Latin ones.
LOOKALIKES = str.maketrans(
    "аеорсухіјѕһԁԛԝкмтвнАВЕКМНОРСТХІЈЅοαερυνικτχΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
    "aeopcyxijshdqwkmtbhABEKMHOPCTXIJSoaepuvikrxABEZHIKMNOPTYX",
)
_WORD = re.compile(r"(?:(?![\u2100-\u214f])[^\W\d_]){2,}")  # without symbols such as the "i" of information
_BLANK_LINES = re.compile(r"(?<![ \t\n])(?:[ \t]*\n){500,}[ \t]*(?=\S)")
_LONG_SPACE = re.compile(r"(?<![ \t])[ \t]{500,}(?=\S)")
_BIDI = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f")
_KEEP = "\n\r\t"


@dataclass(frozen=True)
class Note:
    rule: str
    line: int
    evidence: str


@dataclass
class Cleaned:
    text: str
    notes: list[Note] = field(default_factory=list)


def _invisible(text: str, index: int) -> bool:
    char = text[index]
    if char in _KEEP or unicodedata.category(char) != "Cf":
        return False
    if char == "\u200d":  # joins emoji together, which is legitimate
        around = text[max(0, index - 2) : index] + text[index + 1 : index + 2]
        return not any(unicodedata.category(c) in ("So", "Sk") for c in around)
    return True


def _remove_invisible(text: str) -> tuple[str, list[Note]]:
    if text.isascii():
        return text, []
    found = [i for i in range(len(text)) if not text[i].isascii() and _invisible(text, i)]
    if not found:
        return text, []
    tags = "".join(chr(ord(text[i]) - 0xE0000) for i in found if 0xE0020 <= ord(text[i]) < 0xE007F)
    names = sorted({unicodedata.name(text[i], hex(ord(text[i]))) for i in found})
    evidence = f"{len(found)} x {', '.join(names[:3])}" if not tags else f"hidden text: {tags}"
    if any(text[i] in _BIDI for i in found):
        evidence += " (changes the reading order)"
    line = text.count("\n", 0, found[0]) + 1
    drop = set(found)
    kept = "".join(char for i, char in enumerate(text) if i not in drop)
    return kept, [Note("invisible_text", line, evidence)]


def _replace_lookalikes(text: str) -> tuple[str, list[Note]]:
    if text.isascii():
        return text, []
    notes: list[Note] = []

    def fix(match: re.Match[str]) -> str:
        word = match[0]
        if word.isascii() or not any(c.isascii() for c in word):
            return word
        fixed = unicodedata.normalize("NFKC", word).translate(LOOKALIKES)
        if fixed == word or not fixed.isascii():
            return word
        if re.search(r"://[^\s/\"']*$", text[max(0, match.start() - 100) : match.start()]):
            return word  # the name of a site: with other letters, it is another site
        if not notes:
            line = text.count("\n", 0, match.start()) + 1
            notes.append(Note("lookalike_letters", line, f"{word} -> {fixed}"))
        return fixed

    return _WORD.sub(fix, text), notes


def clean(text: str) -> Cleaned:
    text = text.removeprefix("\ufeff").replace("\r\n", "\n")
    text, notes = _remove_invisible(text)
    text, more = _replace_lookalikes(text)
    notes += more
    for pattern in (_BLANK_LINES, _LONG_SPACE):
        match = pattern.search(text)
        if match:
            line = text.count("\n", 0, match.end()) + 1
            notes.append(Note("padding", line, text[match.end() : match.end() + 80]))
            break
    return Cleaned(text, notes)
