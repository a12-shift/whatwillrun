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
import urllib.request
import zlib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from .traces import TRACES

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
    "backwards": ("written backwards, so that nobody sees it", "écrit à l'envers, pour que personne ne le voie"),
}  # fmt: skip
GROUPS = {"discord": "Discord webhook", "telegram": "Telegram bot", "files": "anonymous file host"}
_SHAPES = {
    "discord": re.compile(r"(?i)discord(?:app)?\.com/api/(?:v\d+/)?webhooks/(\d{0,20})"),
    "telegram": re.compile(r"(?i)api\.telegram\.org/bot(\d{0,12})|(?<![\w:])(\d{8,10}):AA[\w-]{33}(?![\w-])"),
    "files": re.compile(f"(?i){TRACES['drops']['anonymous file host']}"),
}
# These are ordinary by themselves: they only count in a thing that also looks for secrets.
_WITH_SECRETS = {
    "relay": re.compile(r"(?i)steamcommunity\.com/profiles/\d{17}|\bt\.me/\w{4,32}"),
    "mail": re.compile(r"(?i)\bsmtp\.[\w-]+(?:\.[\w-]+)+"),
}
_SERVER = re.compile(r"(?i)\b(?:https?|tcp|ws)://(\d{1,3}(?:\.\d{1,3}){3})(:\d{2,5})?(?![\d.])")
MOST = 40_000  # pieces of hidden text that are read, in one file


@dataclass(frozen=True)
class Exit:
    kind: str
    where: str = ""  # without its secret part
    hidden: str = ""  # how it was hidden, empty when it is written as it is


def find(lines: Iterable[str], secrets: bool = False) -> list[Exit]:
    """`secrets`: the same thing also names places where passwords are kept."""
    text = "\n".join(lines)
    found = list(_plain(text, "", secrets))
    for how, clear in _layers(text):
        found += _plain(clear, how, secrets)
    best: dict[tuple[str, str], Exit] = {}
    for one in found:
        best.setdefault((one.kind, one.where), one)
    return list(best.values())[:12]


def _plain(text: str, how: str, secrets: bool) -> Iterator[Exit]:
    for kind, shape in {**_SHAPES, **(_WITH_SECRETS if secrets else {})}.items():
        for match in list(shape.finditer(text))[:3]:
            number = next(filter(None, match.groups()), "") if kind in ("discord", "telegram") else ""
            yield Exit(
                kind,
                f"{number[:4]}…"
                if number
                else ""
                if kind in ("discord", "telegram")
                else match[0].rstrip("/"),
                how,
            )
    for match in list(_SERVER.finditer(text))[:20]:
        try:
            public = ipaddress.ip_address(match[1]).is_global
        except ValueError:
            continue
        if public and (secrets or how):
            yield Exit("server", match[1] + (match[2] or ""), how)


def _layers(text: str, depth: int = 2) -> Iterator[tuple[str, str]]:
    low = text.lower()
    if "skoohbew" in low or "gro.margelet" in low:
        yield "backwards", text[::-1]
    pieces = 0
    for how, shape in (("base64", r"[A-Za-z0-9+/_-]{24,}={0,2}"), ("hex", r"(?:[0-9A-Fa-f]{2}){20,}")):
        for match in re.finditer(shape, text):
            pieces += 1
            if pieces > MOST:
                return
            clear = _decoded(match[0][:400_000], how)
            if clear:
                yield how, clear
                if depth > 1:
                    yield from ((how, inner) for _, inner in _layers(clear, depth - 1))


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
            data = zlib.decompressobj(47).decompress(data, 2_000_000)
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


FOX = "https://threatfox-api.abuse.ch/api/v1/"


def threatfox(key: str, sha256: str, places: Iterable[str] = (), base: str = FOX) -> list[Known] | None:
    """The servers of malware that are known for this file, or that it names. None: no answer."""
    asked = [{"query": "search_hash", "hash": sha256}]
    asked += [
        {"query": "search_ioc", "search_term": place, "exact_match": False} for place in list(places)[:3]
    ]
    found: dict[str, Known] = {}
    silent = 0
    for question in asked:
        request = urllib.request.Request(base, json.dumps(question).encode(), {
            "Auth-Key": key, "Content-Type": "application/json", "User-Agent": "whatwillrun"})  # fmt: skip
        try:
            with urllib.request.urlopen(request, timeout=20) as answer:
                told = json.load(answer)
        except (OSError, ValueError):
            silent += 1
            continue
        for one in told.get("data") or () if isinstance(told.get("data"), list) else ():
            if isinstance(one, dict) and one.get("threat_type") in (
                "botnet_cc",
                "cc_skimming",
                "payload_delivery",
            ):
                known = Known(str(one.get("ioc", "")), str(one.get("malware_printable") or ""), int(one.get("confidence_level") or 0),
                              f"https://threatfox.abuse.ch/ioc/{one.get('id', '')}/")  # fmt: skip
                found.setdefault(known.where, known)
    return None if silent == len(asked) else list(found.values())[:5]
