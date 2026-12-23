"""Where would what it takes go? A stealer needs a way out: a channel, a mailbox, a server.

The address is often written in another way so that nobody finds it: in base64, in hexadecimal or backwards. It is read
back here, nothing is asked to it, and its secret part is never shown: whoever has it could read what was stolen.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
import threading
import time
import urllib.request
import zlib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from itertools import islice

from .traces import TRACES, mask

PLACES = {
    "discord": ("a Discord channel (webhook)", "un salon Discord (webhook)"),
    "telegram": ("a Telegram bot", "un bot Telegram"),
    "files": ("a site where anybody drops files", "un site où n'importe qui dépose des fichiers"),
    "relay": ("a page that gives the address of the real server", "une page qui donne l'adresse du vrai serveur"),
    "mail": ("a mailbox", "une boîte mail"),
    "server": ("a server known by its number only", "un serveur connu par son seul numéro"),
}  # fmt: skip
HIDDEN = {
    "base64": ("written in base64, so that nobody sees it", "écrit en base64, pour que personne ne le voie"),
    "hex": ("written in hexadecimal, so that nobody sees it", "écrit en hexadécimal, pour que personne ne le voie"),
    "built": ("built only while it runs", "fabriqué seulement quand il tourne"),
    "backwards": ("written backwards, so that nobody sees it", "écrit à l'envers, pour que personne ne le voie"),
}  # fmt: skip
GROUPS = {"discord": "Discord webhook", "telegram": "Telegram bot", "files": "anonymous file host"}
_SHAPES = {
    "discord": re.compile(r"(?i)discord(?:app)?\.com/api/(?:v\d+/)?webhooks/(\d{0,20})"),
    "telegram": re.compile(r"(?i)api\.telegram\.org/bot(\d{0,12})"),
    "files": re.compile(f"(?i){TRACES['drops']['anonymous file host']}"),
}
# These are ordinary by themselves: they only count in a thing that also looks for secrets.
_WITH_SECRETS = {
    "relay": re.compile(r"(?i)steamcommunity\.com/profiles/\d{17}|\bt\.me/\w{4,32}"),
    "mail": re.compile(r"(?i)\bsmtp\.[\w-]+(?:\.[\w-]+)+"),
}
_TOKEN = re.compile(r":AA[\w-]{33}(?![\w-])")  # what follows the number of a bot
_SERVER = re.compile(r"(?i)\b(?:https?|tcp|ws)://(\d{1,3}(?:\.\d{1,3}){3})(:\d{2,5})?(?![\d.])")
PATIENCE, ROOM = 25, 80_000_000  # seconds and letters, for all that is unfolded in one check
PIECE = 200_000  # letters that one compressed piece may give: an address is short


@dataclass(frozen=True)
class Exit:
    kind: str
    where: str = ""  # without its secret part
    hidden: str = ""  # how it was hidden, empty when it is written as it is


_CODED, _HEX = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}"), re.compile(r"(?:[0-9A-Fa-f]{2}){20,}")


def _cores(word: bytes) -> set[str]:
    """How a word is written in base64, whatever comes before it: three ways, without the letters that its neighbours change."""
    found = set()
    for shift in range(3):
        coded = base64.b64encode(b"\0" * shift + word).decode().rstrip("=")
        whole = (shift + len(word)) * 8 // 6
        found.add(coded[(shift * 8 + 5) // 6 : whole])
    return found


# In a big program, only the pieces that can hold an address are unfolded: decoding every long word took 28 s for 569 MB.
BIG = 2_000_000
_WORDS = [
    form
    for word in ("http", "discord", "telegram", "webhooks")
    for form in (word.encode(), word.encode("utf-16-le"))
]
_FIRST = {core for word in _WORDS for core in _cores(word)}
_TWICE = {core for one in _FIRST if len(one) >= 5 for core in _cores(one.encode())}
_WORTH = re.compile("|".join(map(re.escape, sorted(_FIRST | _TWICE))) + r"|^(?:eJ|eN|eA|H4sI)")


class Budget:
    """What may still be unfolded: a text can be made only to keep this busy."""

    def __init__(self, seconds: float = PATIENCE, room: int = ROOM):
        self.seconds, self.room, self.cut = seconds, room, False
        self._lock = threading.Lock()

    def spend(self, seconds: float, letters: int) -> bool:
        with self._lock:
            self.seconds -= seconds
            self.room -= letters
            self.cut = self.cut or self.seconds <= 0 or self.room <= 0
            return not self.cut


def find(lines: Iterable[str], secrets: bool = False, budget: Budget | None = None) -> list[Exit]:
    """`secrets`: the same thing also names places where passwords are kept."""
    text = "\n".join(lines)
    found = list(_plain(text, "", secrets))
    for how, clear in _layers(text, budget or Budget()):
        found += _plain(clear, how, secrets)
    best: dict[tuple[str, str], Exit] = {}
    for one in found:
        best.setdefault((one.kind, one.where), one)
    return list(best.values())[:12]


# Looking for a word is a hundred times faster than trying a pattern at each letter of a big program.
_NEEDS = {
    "discord": ("webhooks/",), "telegram": ("api.telegram.org/bot",), "relay": ("steamcommunity.com/profiles/", "t.me/"), "mail": ("smtp.",),
    "files": ("gofile.io", "transfer.sh/", "file.io/", "catbox.moe/", "tmpfiles.org/"),
}  # fmt: skip


def _plain(text: str, how: str, secrets: bool) -> Iterator[Exit]:
    low = text.lower()
    for kind, shape in {**_SHAPES, **(_WITH_SECRETS if secrets else {})}.items():
        if not any(word in low for word in _NEEDS[kind]):
            continue
        for match in list(islice(shape.finditer(text), 3)):
            number = next(filter(None, match.groups()), "") if kind in ("discord", "telegram") else ""
            where = (
                f"{number[:4]}…"
                if number
                else ""
                if kind in ("discord", "telegram")
                else match[0].rstrip("/")
            )
            yield Exit(kind, where, how)
    if ":AA" in text:
        for match in islice(_TOKEN.finditer(text), 50):
            number = re.search(r"(?<![\w:])\d{8,10}$", text[max(0, match.start() - 11) : match.start()])
            if number:
                yield Exit("telegram", f"{number[0][:4]}…", how)
                break
    if secrets or how:
        for match in list(islice(_SERVER.finditer(text), 20)) if "://" in text else ():
            try:
                public = ipaddress.ip_address(match[1]).is_global
            except ValueError:
                continue
            if public:
                yield Exit("server", match[1] + (match[2] or ""), how)


def _layers(text: str, budget: Budget, depth: int = 2) -> Iterator[tuple[str, str]]:
    low, big = text.lower(), len(text) > BIG
    if "skoohbew" in low or "gro.margelet" in low:
        yield "backwards", text[::-1]
    for how, shape in (("base64", _CODED), ("hex", _HEX)):
        for match in shape.finditer(text):
            if big and how == "base64" and not _WORTH.search(match[0]):
                continue
            began = time.perf_counter()
            clear = _decoded(match[0][:400_000], how)
            if not budget.spend(time.perf_counter() - began, len(clear) or 24):
                return
            if clear:
                yield how, clear
                if depth > 1:
                    yield from ((how, inner) for _, inner in _layers(clear, budget, depth - 1))


def cover(text: str) -> str:
    """For what is shared: a secret stays one in base64 or in hexadecimal."""

    def one(match: re.Match[str], how: str) -> str:
        clear = _decoded(match[0], how) if len(match[0]) < 20_000 else ""
        return "…" if clear and mask(clear) != clear else match[0]

    text = _CODED.sub(lambda match: one(match, "base64"), mask(text))
    return _HEX.sub(lambda match: one(match, "hex"), text)


def _decoded(piece: str, how: str) -> str:
    try:
        if how == "hex":
            data = bytes.fromhex(piece[: len(piece) // 2 * 2])
        else:
            piece = piece.rstrip("=").translate(str.maketrans("-_", "+/"))
            data = base64.b64decode(piece[: len(piece) - (len(piece) % 4 == 1)] + "=" * (-len(piece) % 4))
    except (ValueError, binascii.Error):
        return ""
    if data[:2] in (b"x\x9c", b"x\xda", b"x\x01") or data[:2] == b"\x1f\x8b":
        try:
            data = zlib.decompressobj(47).decompress(data, PIECE)
        except zlib.error:
            return ""
    for alphabet in ("utf-16-le", "utf-8") if data[1:2] == b"\0" else ("utf-8",):
        try:
            clear = data.decode(alphabet)
        except UnicodeDecodeError:
            continue
        if sum(letter.isprintable() or letter in "\r\n\t" for letter in clear) >= 0.95 * len(clear):
            return clear
    return ""


# What the registers of abuse.ch know, for whoever has its free key


@dataclass(frozen=True)
class Known:
    where: str
    malware: str
    sure: int  # out of 100, as ThreatFox says it
    link: str
    seen: bool = False  # this address is written in the file itself


FOX = "https://threatfox-api.abuse.ch/api/v1/"


def threatfox(key: str, sha256: str, places: Iterable[str] = (), base: str = FOX) -> list[Known] | None:
    """The servers of malware that are known for this file, or that it names. None: no answer."""
    asked = [("", {"query": "search_hash", "hash": sha256})]
    asked += [
        (place, {"query": "search_ioc", "search_term": place, "exact_match": False})
        for place in list(places)[:3]
    ]
    found: dict[str, Known] = {}
    silent = 0
    for place, question in asked:
        request = urllib.request.Request(base, json.dumps(question).encode(), {
            "Auth-Key": key, "Content-Type": "application/json", "User-Agent": "whatwillrun"})  # fmt: skip
        try:
            with urllib.request.urlopen(request, timeout=20) as answer:
                told = json.load(answer)
        except (OSError, ValueError):
            silent += 1
            continue
        for one in told.get("data") or () if isinstance(told.get("data"), list) else ():
            if not isinstance(one, dict) or one.get("threat_type") not in (
                "botnet_cc",
                "cc_skimming",
                "payload_delivery",
            ):
                continue
            where = str(one.get("ioc", ""))
            if place and _host(where) != place:  # the search is wide: 1.2.3.4 also finds 1.2.3.45
                continue
            found.setdefault(where, Known(where, str(one.get("malware_printable") or ""), int(one.get("confidence_level") or 0),
                             f"https://threatfox.abuse.ch/ioc/{one.get('id', '')}/", bool(place)))  # fmt: skip
    return None if silent == len(asked) else list(found.values())[:5]


def _host(address: str) -> str:
    return re.split(r"[/:]", re.sub(r"^\w+://", "", address))[0]
