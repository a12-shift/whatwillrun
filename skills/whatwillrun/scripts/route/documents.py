"""Documents, shortcuts, pages and mails: what they start or ask for when somebody opens them."""

from __future__ import annotations

import base64
import binascii
import email
import email.policy
import re
import warnings
import zipfile
import zlib
from collections.abc import Iterator
from contextlib import suppress
from html.parser import HTMLParser
from io import BytesIO
from typing import TYPE_CHECKING
from urllib.parse import unquote, urlsplit
from xml.etree import ElementTree

from . import kinds
from .case import NOTE, PROOF, SERIOUS, Case, Step
from .rules import decode

if TYPE_CHECKING:
    from .unpack import Item

_URL = re.compile(r"(?i)\bhttps?://[^\s\"'<>\\^`{|}()\[\]]+")


def look_document(case: Case, step: Step, item: Item) -> tuple[str, list[str]]:
    """What it does, in a few words ("" for nothing), and the web addresses that it holds."""
    data = item.data
    if item.kind in ("ole", "ooxml", "rtf"):
        return _office(case, step, item, data)
    if item.kind == "pdf":
        return _pdf(case, step, item, data)
    if item.kind == "shortcut":
        return _shortcut(case, step, item, data)
    if item.kind == "web_shortcut":
        return _web_shortcut(case, step, item, decode(data))
    if item.kind == "onenote":
        return _onenote(case, step, item, data)
    if item.kind == "mail":
        return _mail(case, step, item, data)
    return _page(
        case, step, item, decode(data.lstrip(b"\0")).replace("\0", "")
    )  # a browser does not see them either


_NAMES_OF_XML = re.compile(
    r"(?i)^https?://(schemas\.|www\.w3\.org|purl\.org|ns\.adobe\.com|iptc\.org|cipa\.jp)"
)


def written(data: bytes) -> list[str]:
    """The addresses that a file holds, in the two ways of Windows. Word, Excel and OneNote keep their links like that."""
    plain = [
        one.decode("latin-1")
        for one in re.findall(
            rb"(?i)https?://[\x21\x23-\x26\x28-\x3b\x3d\x3f-\x5b\x5d-\x7a\x7e]{4,2000}", data
        )
    ]
    wide = [
        one.decode("utf-16-le")
        for one in re.findall(
            rb"(?i)h\0t\0t\0p\0(?:s\0)?:\0/\0/\0(?:[\x21\x23-\x26\x28-\x3b\x3d\x3f-\x5b\x5d-\x7a\x7e]\0){4,2000}",
            data,
        )
    ]
    return [one for one in dict.fromkeys([*plain, *wide]) if not _NAMES_OF_XML.match(one)][:400]


def _plain_rtf(data: bytes) -> bytes:
    """Its letters can be written one by one, as codes."""
    text = re.sub(rb"\\'([0-9A-Fa-f]{2})", lambda one: bytes([int(one[1], 16)]), data)
    return re.sub(
        rb"\\u(\d{2,3}) ?\??", lambda one: bytes([int(one[1])]) if int(one[1]) < 128 else b"?", text
    )


def _office(case: Case, step: Step, item: Item, data: bytes) -> tuple[str, list[str]]:
    say = case.say
    told: list[str] = []
    links: list[str] = []
    if item.kind == "ole" and "EncryptedPackage".encode("utf-16-le") in data:
        opened = _unlocked(data)
        if not opened:
            case.gap(say(f"{item.name}: this document is locked by a password, nobody could read it",
                         f"{item.name} : ce document est verrouillé par un mot de passe, je n'ai pas pu le lire"), step)  # fmt: skip
            return say("locked", "verrouillé"), links
        case.find(SERIOUS, "hidden", say(
            "It is locked with the password that Excel tries by itself: it opens normally and hides from antivirus engines",
            "Il est verrouillé avec le mot de passe qu'Excel essaie tout seul : il s'ouvre normalement et se cache des antivirus"),
            step, item.name)  # fmt: skip
        data = opened
    zipped = data[:2] == b"PK"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        from oletools import mraptor, olevba

        if item.kind != "rtf":
            parser = olevba.VBA_Parser(item.name, data=data)
            try:
                if parser.detect_vba_macros() or parser.detect_xlm_macros():
                    code = "\n".join(str(row[3]) for row in parser.extract_all_macros())
                    case.keep(f"macros-{item.number}.txt", code)
                    raptor = mraptor.MacroRaptor(code)
                    raptor.scan()
                    links += _URL.findall(code)
                    told.append(say("contains macros", "contient des macros"))
                    if raptor.suspicious:
                        case.find(SERIOUS, "macro", say(
                            "Its macros start by themselves and write files or run programs",
                            "Ses macros se lancent toutes seules et écrivent des fichiers ou lancent des programmes"),
                            step, item.name)  # fmt: skip
                        if re.search(
                            r"(?i)powershell|mshta|urldownloadtofile|msxml2\.|winhttp|certutil|wscript\.shell",
                            code,
                        ):
                            case.find(PROOF, "macro", say(
                                "A macro that starts by itself brings or runs a program",
                                "Une macro qui se lance toute seule va chercher ou lance un programme"), step, item.name)  # fmt: skip
                    else:
                        case.find(NOTE, "macro", say("It contains macros: refuse to enable them",
                                  "Il contient des macros : refuser de les activer"), step, item.name)  # fmt: skip
            finally:
                parser.close()
    carried: list[bytes] = []
    if zipped:
        with zipfile.ZipFile(BytesIO(data)) as archive:
            for name in archive.namelist():
                if "/embeddings/" in name and name.endswith(".bin"):
                    carried.append(archive.read(name))
                if name.endswith(".rels"):
                    links += _relations(case, step, item, archive.read(name))
    elif item.kind == "ole":
        carried.append(data)
    for held in carried:
        for name, body in _packages(held):
            runs = kinds.extension(name) in kinds.RUNS or kinds.kind(body[:40_000], name) == "windows_program"
            case.find(SERIOUS if runs else NOTE, "object", say(f"It carries a file to open with a double click: {name}",
                      f"Il transporte un fichier à ouvrir d'un double clic : {name}"), step, item.name)  # fmt: skip
            told.append(say(f"carries {name}", f"transporte {name}"))
    if item.kind == "rtf":
        from oletools import rtfobj

        reader = rtfobj.RtfObjParser(data)
        reader.parse()
        if reader.objects:
            names = {(found.class_name or b"").decode("latin-1") for found in reader.objects}
            weight = (
                SERIOUS
                if any(
                    "equation" in name.lower() or found.is_package
                    for name in names
                    for found in reader.objects
                )
                else NOTE
            )
            case.find(weight, "object", say(f"It contains objects: {', '.join(sorted(names))}",
                      f"Il contient des objets : {', '.join(sorted(names))}"), step, item.name)  # fmt: skip
            told.append(say("contains objects", "contient des objets"))
        template = _rtf_template(data)
        if template:
            case.find(SERIOUS, "remote", say(f"It loads something from {template[:90]} when it opens",
                      f"Il charge quelque chose depuis {template[:90]} à l'ouverture"), step, item.name)  # fmt: skip
            links += re.findall(r"(?i)https?:.+", template)
    if not zipped:  # a zipped one keeps its links in a list, read above
        links += written(_plain_rtf(data) if item.kind == "rtf" else data)
    return ", ".join(told), links


def _unlocked(data: bytes) -> bytes:
    """Excel tries this password by itself, so documents that use it to hide open without asking anything."""
    import msoffcrypto  # it comes with oletools

    with suppress(Exception):  # another password, or a way to lock that it does not know
        locked, opened = msoffcrypto.OfficeFile(BytesIO(data)), BytesIO()
        locked.load_key(password="VelvetSweatshop")
        locked.decrypt(opened)
        return opened.getvalue()
    return b""


def _relations(case: Case, step: Step, item: Item, data: bytes) -> list[str]:
    """What an Office document takes from elsewhere. Read as XML: an address can be written in many ways."""
    try:
        rows = list(ElementTree.fromstring(data))
    except ElementTree.ParseError:
        case.gap(case.say(f"{item.name}: its links could not be read", f"{item.name} : ses liens n'ont pas pu être lus"), step)  # fmt: skip
        return []
    links = []
    for row in rows:
        target = " ".join(row.get("Target", "").split())
        if row.get("TargetMode", "").lower() != "external" or not target:
            continue
        if re.search(
            r"(attachedTemplate|oleObject|frame|externalLinkPath)$", row.get("Type", "")
        ) and re.match(r"(?i)(mhtml:)?https?:|\\\\|//|file:", target):
            case.find(SERIOUS, "remote", case.say(f"It loads something from {target[:90]} when it opens",
                      f"Il charge quelque chose depuis {target[:90]} à l'ouverture"), step, item.name)  # fmt: skip
            links += re.findall(r"(?i)https?:.+", target)
        elif target.lower().startswith("http"):
            links.append(target)
    return links


def _packages(data: bytes) -> list[tuple[str, bytes]]:
    """The files that somebody dropped in a document, shown as an icon to double-click."""
    import olefile
    from oletools import oleobj

    found = []
    with suppress(Exception), olefile.OleFileIO(BytesIO(data)) as held:
        for place in held.listdir():
            if place[-1].lower() == "\x01ole10native":
                native = oleobj.OleNativeStream(held.openstream(place).read())
                found.append((str(native.filename or native.src_path or "?"), bytes(native.data or b"")))
    return found


def _rtf_template(data: bytes) -> str:
    """The model that a document fetches when it opens. Its address can be written letter by letter."""
    for match in re.finditer(rb"\\template\b([^{}]{3,2000})", data):
        text = re.sub(rb"\\'([0-9A-Fa-f]{2})", lambda one: bytes([int(one[1], 16)]), match[1]).decode(
            "latin-1"
        )
        text = re.sub(r"\\u(-?\d+) ?\??", lambda one: chr(int(one[1]) % 0x10000), text).strip()
        if re.match(r"(?i)(mhtml:)?https?:|\\{2,4}[\w.]|file:", text):
            return text
    return ""


# The names of a PDF can be written in hexadecimal to hide them, as Didier Stevens explained for pdfid.
_PDF = {
    "/Launch": (SERIOUS, "starts a program", "lance un programme"),
    "/JavaScript": (NOTE, "contains JavaScript", "contient du JavaScript"),
    "/JS": (NOTE, "contains JavaScript", "contient du JavaScript"),
    "/OpenAction": (NOTE, "", ""), "/AA": (NOTE, "", ""),
    "/EmbeddedFile": (NOTE, "carries another file", "transporte un autre fichier"),
}  # fmt: skip


def _unescape(data: bytes) -> bytes:
    return re.sub(rb"#([0-9A-Fa-f]{2})", lambda one: bytes([int(one[1], 16)]), data)


_LETTERS = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}


def _pdf_links(text: bytes) -> Iterator[str]:
    """An address of a PDF can be written with letters, with codes, or whole in hexadecimal."""
    for match in re.finditer(rb"/URI\s{0,20}(?:\(((?:\\.|[^\\()]|\([^()]{0,400}\)){0,4000})\)|<([0-9A-Fa-f\s]{8,8000})>)", text, re.DOTALL):  # fmt: skip
        if match[2]:
            digits = re.sub(rb"\s", b"", match[2])
            raw = bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode())
        else:
            raw = re.sub(rb"\\([0-7]{1,3}|\r?\n|.)", lambda one: bytes([int(one[1], 8) & 255]) if one[1].isdigit() else b"" if one[1].strip() == b"" else _LETTERS.get(one[1], one[1]), match[1], flags=re.DOTALL)  # fmt: skip
        link = raw.decode("utf-16-be", "ignore")[1:] if raw[:2] == b"\xfe\xff" else raw.decode("latin-1")
        link = link.strip()
        if re.match(r"(?i)https?:", link):
            yield link
        elif re.match(r"(?i)www\.", link):
            yield f"http://{link}"


def _pdf(case: Case, step: Step, item: Item, data: bytes) -> tuple[str, list[str]]:
    say = case.say
    parts, streams = [data], []
    for match in re.finditer(rb"stream\r?\n", data):
        about = _unescape(data[max(0, match.start() - 600) : match.start()].rpartition(b" obj")[2])
        objects = b"/ObjStm" in about  # only these streams hold the names that are looked for
        if objects or not re.search(rb"/Subtype\s*/Image|/FontFile|/Type\s*/XRef", about):
            streams.append((not objects, match.end()))
    room = 200_000_000
    for other, start in sorted(streams):
        if room <= 0:
            case.gap(say(f"{item.name}: this PDF is too big once unpacked, part of it was not read",
                         f"{item.name} : ce PDF est trop gros une fois déplié, une partie n'a pas été lue"), step)  # fmt: skip
            break
        most = 8_000_000 if other else room
        try:
            opener = zlib.decompressobj()
            body = opener.decompress(data[start : start + 50_000_000], min(room, most))
        except zlib.error:
            continue
        room -= len(body)
        parts.append(body)
        if other and opener.unconsumed_tail and b"/Type" in body[:100_000]:
            room = 0
    text = _unescape(b"\n".join(parts))
    found = {name for name in _PDF if re.search(re.escape(name.encode()) + rb"(?![A-Za-z])", text)}
    if b"/Encrypt" in text:
        case.gap(say(f"{item.name}: this PDF is locked, part of it was not read",
                     f"{item.name} : ce PDF est verrouillé, une partie n'a pas été lue"), step)  # fmt: skip
    told = []
    for name in sorted(found):
        weight, english, french = _PDF[name]
        if english:
            told.append(say(english, french))
            case.find(weight, "active", say(f"This PDF {english}", f"Ce PDF {french}"), step, item.name)
    if found & {"/JavaScript", "/JS"} and found & {"/OpenAction", "/AA"}:
        case.find(SERIOUS, "active", say("This PDF runs JavaScript as soon as it opens",
                  "Ce PDF lance du JavaScript dès son ouverture"), step, item.name)  # fmt: skip
    links = list(_pdf_links(text))
    if links:
        told.append(say(f"{len(set(links))} link(s)", f"{len(set(links))} lien(s)"))
    return ", ".join(dict.fromkeys(told)), links


_STARTERS = re.compile(r"(?i)(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|msiexec|certutil|bitsadmin|"
                       r"conhost|forfiles|curl|ssh|python|explorer|%comspec%)(\.exe)?")  # fmt: skip
# What brings a program from elsewhere, or hides what it does. No shortcut of an honest program needs it.
_TRAP = re.compile(r"(?i)https?:|ftp:|\\\\[\w.@-]+\\|\s-e(nc?|c|ncodedcommand)?\s+[a-z0-9+/=]{16}|\s-w\w*\s+(h|1\b)|\biex\b|\birm\b|\biwr\b|"
                   r"invoke-|frombase64|downloadstring|mshta|certutil|bitsadmin|\bcurl\b|javascript:|vbscript:|\^\w\^?|\s{40}")  # fmt: skip


def _shortcut(case: Case, step: Step, item: Item, data: bytes) -> tuple[str, list[str]]:
    import LnkParse3

    told = LnkParse3.lnk_file(indata=data).get_json()
    facts = told.get("data", {})
    info = told.get("link_info", {})
    more = (told.get("extra") or {}).get("ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK") or {}
    target = str(info.get("local_base_path") or more.get("target_unicode") or more.get("target_ansi")
                 or facts.get("relative_path") or "")  # fmt: skip
    given = str(facts.get("command_line_arguments") or "")
    command = f"{target} {given}".strip()
    case.keep(f"shortcut-{item.number}.txt", command)
    usual = re.fullmatch(
        r"(?i)\s*/[xi]\s*\{[0-9a-f-]{36}\}\s*|\s*(shell:|::\{)[\w:{}\\.!-]+\s*", given
    )  # uninstall, open an application
    if given and not usual and (not target or _STARTERS.fullmatch(re.split(r"[\\/]", target)[-1].strip())):
        trap = _TRAP.search(f" {given}") or re.search(r"(?i)(mshta|regsvr32|bitsadmin|certutil|forfiles|conhost)(\.exe)?$", target)  # fmt: skip
        case.find(PROOF if trap else SERIOUS, "command", case.say(f"This shortcut runs a command: {command[:140]}",
                  f"Ce raccourci lance une commande : {command[:140]}"), step, item.name)  # fmt: skip
    item.notes["command"] = command
    return case.say(f"opens {command[:80]}", f"ouvre {command[:80]}"), _URL.findall(given)


def _web_shortcut(case: Case, step: Step, item: Item, text: str) -> tuple[str, list[str]]:
    found = re.search(r"(?im)^URL=(.+?)\s*$", text)
    address = found[1] if found else ""
    if re.match(r"(?i)(file:|\\\\|search-ms:|ms-)", address):
        case.find(PROOF, "remote", case.say(f"This shortcut opens a file on another computer: {address[:120]}",
                  f"Ce raccourci ouvre un fichier sur un autre ordinateur : {address[:120]}"), step, item.name)  # fmt: skip
    return case.say(f"opens {address[:80]}", f"ouvre {address[:80]}"), [address] if address.startswith(
        "http"
    ) else []


def _onenote(case: Case, step: Step, item: Item, data: bytes) -> tuple[str, list[str]]:
    """Files are kept after this mark. A script or a program behind a fake button is the usual trap."""
    mark = bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac")
    bodies = [data[at.end() + 20 :][:4_000] for at in re.finditer(re.escape(mark), data)]
    risky = [
        body
        for body in bodies
        if body[:2] == b"MZ" or re.search(rb"(?i)<script|powershell|wscript|createobject|@echo", body)
    ]
    if risky:
        case.find(PROOF, "object", case.say("This note hides a program or a script behind a picture or a button",
                  "Cette note cache un programme ou un script derrière une image ou un bouton"), step, item.name)  # fmt: skip
    return case.say(
        f"{len(bodies)} file(s) attached", f"{len(bodies)} fichier(s) joint(s)"
    ) if bodies else "", written(data)


class _Reader(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts: list[str] = []
        self.links: list[str] = []
        self.forms: list[str] = []
        self.password = self.refresh = False
        self.handlers = 0
        self.title = ""
        self._in = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        told = {name.lower(): value or "" for name, value in attrs}
        self._in = tag if tag in ("script", "title") else ""
        self.handlers += sum(name.startswith("on") for name in told)
        if tag == "input" and told.get("type", "").lower() == "password":
            self.password = True
        elif tag == "form":
            self.forms.append(told.get("action", ""))
        elif tag == "meta" and told.get("http-equiv", "").lower() == "refresh":
            self.refresh = True
            self.links += _URL.findall(told.get("content", ""))
        for name in ("href", "src", "xlink:href", "action", "data"):
            if told.get(name, "").lower().startswith("http"):
                self.links.append(told[name])
        if tag == "script" and told.get("src"):
            self.scripts.append(f"src={told['src']}")

    def handle_endtag(self, tag: str) -> None:
        self._in = ""

    def handle_data(self, data: str) -> None:
        if self._in == "script":
            self.scripts.append(data)
        elif self._in == "title":
            self.title += data


def read_page(text: str) -> _Reader:
    reader = _Reader()
    with suppress(AssertionError, ValueError):
        reader.feed(text[:5_000_000])
    return reader


def smuggled(code: str) -> list[bytes]:
    """Files written in base64 inside a page, which the page gives back to the browser as a download."""
    found = []
    for match in re.finditer(r"[A-Za-z0-9+/]{800,}={0,2}", code):
        try:
            body = base64.b64decode(match[0] + "=" * (-len(match[0]) % 4))
        except (binascii.Error, ValueError):
            continue
        if (
            body[:2] in (b"MZ", b"PK")
            or body[:4] in (b"Rar!", b"7z\xbc\xaf", b"%PDF")
            or body[0x8001:0x8006] == b"CD001"
        ):
            found.append(body)
    return found


def _written(code: str) -> list[str]:
    """The pages that a page keeps encoded in its scripts, to write them once it is open."""
    found = [
        unquote(one[1])
        for one in re.finditer(r"['\"]((?:%[0-9a-fA-F]{2}|[^'\"%]){0,40}%3[cC][^'\"]{20,})['\"]", code)
    ]
    for one in re.finditer(r"['\"]([A-Za-z0-9+/]{60,}={0,2})['\"]", code):
        with suppress(binascii.Error, ValueError):
            body = base64.b64decode(one[1] + "=" * (-len(one[1]) % 4))
            if b"<" in body[:400]:
                found.append(decode(body))
    return found


# Invoices that come as a web page are most often traps, and these ones hold no password box: it is on the next page.
_GOES = re.compile(
    r"(?i)<script\b[^<>]{0,2000}\bsrc\s{0,9}=|<meta\b[^<>]{0,2000}http-equiv\s{0,9}=\s{0,9}['\"]?refresh|<iframe\b"
    r"|<form\b[^<>]{0,2000}\baction\s{0,9}=\s{0,9}['\"]?https?:"
)


def _page(case: Case, step: Step, item: Item, text: str) -> tuple[str, list[str]]:
    say, page = case.say, read_page(text)
    code = "\n".join(page.scripts)
    told = []
    written = [read_page(one) for one in _written(code)]
    if any(one.password for one in written):
        page.password = True
    page.links += [link for one in written for link in one.links]
    if (item.number == 1 or item.runs) and re.search(r"\bdocument\.write(ln)?\s*\(|\.innerHTML\s*=|\beval\s*\(", code) and re.search(
            r"\bunescape\s*\(|\batob\s*\(|fromCharCode|decodeURIComponent\s*\(", code):  # fmt: skip
        case.gap(say(f"{item.name} writes itself with a script, which is not run here",
                     f"{item.name} s'écrit elle-même avec un script, que je n'exécute pas"), step)  # fmt: skip
    elif (
        item.number == 1 and item.kind == "web_page" and (page.scripts or page.handlers or _GOES.search(text))
    ):
        case.gap(say(f"{item.name} runs code or leaves for another site when it opens: what it does must be read",
                     f"{item.name} lance du code ou part vers un autre site à l'ouverture : il faut lire ce qu'elle fait"), step)  # fmt: skip
    if smuggled(text) or (re.search(r"new Blob\s*\(|msSaveOrOpenBlob|createObjectURL", code) and re.search(r"\batob\s*\(|charCodeAt|fromCharCode", code)
                          and re.search(r"\.download\b|\bdownload=|msSaveOrOpenBlob", text)):  # fmt: skip
        case.find(PROOF, "smuggling", say("This page builds a file by itself and makes the browser download it, to get past mail filters",
                  "Cette page fabrique elle-même un fichier et le fait télécharger, pour passer les filtres des mails"), step, item.name)  # fmt: skip
        told.append(say("builds a file", "fabrique un fichier"))
    if page.password and item.kind in ("web_page", "svg") and item.number == 1:
        case.find(PROOF, "phishing", say("It is a login page received as a file: no real service does that",
                  "C'est une page de connexion reçue en fichier : aucun vrai service ne fait ça"), step, item.name)  # fmt: skip
        told.append(say("asks for a password", "demande un mot de passe"))
    if item.kind == "svg" and (
        page.scripts or page.handlers or re.search(r"(?i)javascript:|<foreignobject", text)
    ):
        case.find(
            SERIOUS,
            "active",
            say("This picture contains code", "Cette image contient du code"),
            step,
            item.name,
        )
        told.append(say("contains code", "contient du code"))
    if item.kind == "svg" and re.search(r"(?i)window\.location|location\.(href|replace)|top\.location", code):
        case.find(SERIOUS, "phishing", say("This picture sends to another website when it opens",
                  "Cette image envoie vers un autre site dès son ouverture"), step, item.name)  # fmt: skip
    links = [link for link in page.links if not re.search(r"w3\.org|schema\.org", link)]
    return ", ".join(told), links


def _mail(case: Case, step: Step, item: Item, data: bytes) -> tuple[str, list[str]]:
    """Who really sent it, according to the server that received it."""
    say = case.say
    mail = email.message_from_bytes(data, policy=email.policy.default)
    sender = str(mail.get("From", ""))
    shown = _domain(sender)
    answer, back = _domain(str(mail.get("Reply-To", ""))), _domain(str(mail.get("Return-Path", "")))
    checks = " ".join(str(value) for value in mail.get_all("Authentication-Results", []))
    failed = re.findall(r"(?i)\b(spf|dkim|dmarc)=(fail|softfail|none|permerror)", checks)
    told = [say(f"from {shown or '?'}", f"de {shown or '?'}")]
    if any(name.lower() == "dmarc" and state.lower() == "fail" for name, state in failed):
        case.find(PROOF, "sender", say(f"It does not come from {shown}: the receiving server says so (DMARC)",
                  f"Il ne vient pas de {shown} : le serveur qui l'a reçu le dit (DMARC)"), step, item.name)  # fmt: skip
    elif failed:
        case.find(NOTE, "sender", say("Its sender is not proven: ", "Son expéditeur n'est pas prouvé : ")
                  + ", ".join(f"{name.upper()} {state}" for name, state in failed), step, item.name)  # fmt: skip
    if answer and shown and _site(answer) != _site(shown):
        case.find(SERIOUS, "sender", say(f"Answers go to {answer}, not to {shown}",
                  f"Les réponses partent vers {answer}, pas vers {shown}"), step, item.name)  # fmt: skip
    if back and shown and _site(back) != _site(shown):
        case.find(NOTE, "sender", say(f"Sent through {back}", f"Envoyé par {back}"), step, item.name)
    links, names = [], []
    for name, _ in attachments(data):
        names.append(name)
    for part in mail.walk():
        if part.get_filename():
            continue
        if part.get_content_type() in ("text/plain", "text/html"):
            try:
                body = str(part.get_content())
            except (LookupError, ValueError):
                continue
            links += read_page(body).links if part.get_content_type() == "text/html" else _URL.findall(body)
    if names:
        told.append(say(f"attached: {', '.join(names[:3])}", f"pièces jointes : {', '.join(names[:3])}"))
    return ", ".join(told), links


# The end of name that a mail program gives to a part that carries only a type.
_TYPES = {
    "x-msdos-program": "exe", "x-msdownload": "exe", "x-dosexec": "exe", "vnd.microsoft.portable-executable": "exe",
    "x-exe": "exe", "x-bat": "bat", "x-msi": "msi", "x-sh": "sh", "x-shellscript": "sh", "javascript": "js",
    "x-javascript": "js", "hta": "hta", "x-ms-shortcut": "lnk", "x-powershell": "ps1", "java-archive": "jar",
    "x-python": "py", "x-vbs": "vbs", "vbscript": "vbs", "msword": "doc", "plain": "txt", "octet-stream": "bin",
}  # fmt: skip


def attachments(data: bytes) -> list[tuple[str, bytes]]:
    mail = email.message_from_bytes(data, policy=email.policy.default)
    found = []
    for part in mail.walk():
        if part.get_filename():
            name = str(part.get_filename())
        elif part.is_multipart() or part.get_content_maintype() in ("text", "message", "multipart"):
            if part.get_content_disposition() != "attachment" or part.is_multipart():
                continue
            name = f"attachment-{len(found) + 1}.{_ending(part.get_content_subtype())}"
        else:
            name = f"attachment-{len(found) + 1}.{_ending(part.get_content_subtype())}"
        body = part.get_payload(decode=True)
        if isinstance(body, bytes):
            found.append((name, body))
    return found


def _ending(subtype: str) -> str:
    return _TYPES.get(subtype.lower(), re.sub(r"\W", "", subtype.split("+")[0])[-8:])


def _domain(text: str) -> str:
    found = re.search(r"@([\w.-]+)", text)
    return found[1].lower().rstrip(".") if found else ""


def _site(host: str) -> str:
    from .links import registered

    return registered(host) or urlsplit(f"//{host}").hostname or host
