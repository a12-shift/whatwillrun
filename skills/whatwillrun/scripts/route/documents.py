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
from contextlib import suppress
from html.parser import HTMLParser
from io import BytesIO
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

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
    return _page(case, step, item, decode(data))


def _office(case: Case, step: Step, item: Item, data: bytes) -> tuple[str, list[str]]:
    say = case.say
    told: list[str] = []
    links: list[str] = []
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
    if item.kind == "ooxml":
        with zipfile.ZipFile(BytesIO(data)) as archive:
            for name in archive.namelist():
                if not name.endswith(".rels"):
                    continue
                for tag in re.findall(
                    r"<Relationship\b[^>]*>", archive.read(name).decode("utf-8", "replace")
                ):
                    target = re.search(r'Target="([^"]+)"', tag)
                    if 'TargetMode="External"' not in tag or not target:
                        continue
                    if re.search(r"(attachedTemplate|oleObject|frame|externalLinkPath)\"", tag) and re.match(
                        r"(?i)(mhtml:)?https?:|\\\\|file:", target[1]
                    ):
                        case.find(SERIOUS, "remote", say(f"It loads something from {target[1][:90]} when it opens",
                                  f"Il charge quelque chose depuis {target[1][:90]} à l'ouverture"), step, item.name)  # fmt: skip
                    elif target[1].startswith("http"):
                        links.append(target[1])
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
    return ", ".join(told), links


# The names of a PDF can be written in hexadecimal to hide them, as Didier Stevens explained for pdfid.
_PDF = {
    "/Launch": (SERIOUS, "starts a program", "lance un programme"),
    "/JavaScript": (NOTE, "contains JavaScript", "contient du JavaScript"),
    "/JS": (NOTE, "contains JavaScript", "contient du JavaScript"),
    "/OpenAction": (NOTE, "", ""), "/AA": (NOTE, "", ""),
    "/EmbeddedFile": (NOTE, "carries another file", "transporte un autre fichier"),
}  # fmt: skip


def _pdf(case: Case, step: Step, item: Item, data: bytes) -> tuple[str, list[str]]:
    say = case.say
    parts = [data]
    room = 80_000_000
    for match in re.finditer(rb"stream\r?\n", data):
        if room <= 0:
            break
        try:
            body = zlib.decompressobj().decompress(
                data[match.end() : match.end() + 8_000_000], min(room, 8_000_000)
            )
        except zlib.error:
            continue
        room -= len(body)
        parts.append(body)
    text = re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m[1], 16)]), b"\n".join(parts))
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
    links = [
        match.decode("latin-1") for match in re.findall(rb"/URI\s*\(((?:https?|HTTPS?)://[^)\\]+)\)", text)
    ]
    if links:
        told.append(say(f"{len(set(links))} link(s)", f"{len(set(links))} lien(s)"))
    return ", ".join(dict.fromkeys(told)), links


_STARTERS = re.compile(r"(?i)\b(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|msiexec|certutil|bitsadmin|"
                       r"conhost|forfiles|curl|ssh|python|explorer)(\.exe)?\b")  # fmt: skip


def _shortcut(case: Case, step: Step, item: Item, data: bytes) -> tuple[str, list[str]]:
    import LnkParse3

    told = LnkParse3.lnk_file(indata=data).get_json()
    facts = told.get("data", {})
    info = told.get("link_info", {})
    target = str(info.get("local_base_path") or facts.get("relative_path") or "")
    given = str(facts.get("command_line_arguments") or "")
    command = f"{target} {given}".strip()
    case.keep(f"shortcut-{item.number}.txt", command)
    if _STARTERS.search(target) and given:
        case.find(PROOF, "command", case.say(f"This shortcut runs a command: {command[:140]}",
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
    ) if bodies else "", []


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


def _page(case: Case, step: Step, item: Item, text: str) -> tuple[str, list[str]]:
    say, page = case.say, read_page(text)
    code = "\n".join(page.scripts)
    told = []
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
    for part in mail.walk():
        if part.get_filename():
            names.append(str(part.get_filename()))
        elif part.get_content_type() in ("text/plain", "text/html"):
            try:
                body = str(part.get_content())
            except (LookupError, ValueError):
                continue
            links += read_page(body).links if part.get_content_type() == "text/html" else _URL.findall(body)
    if names:
        told.append(say(f"attached: {', '.join(names[:3])}", f"pièces jointes : {', '.join(names[:3])}"))
    return ", ".join(told), links


def attachments(data: bytes) -> list[tuple[str, bytes]]:
    mail = email.message_from_bytes(data, policy=email.policy.default)
    found = []
    for part in mail.walk():
        body = part.get_payload(decode=True) if part.get_filename() else None
        if isinstance(body, bytes):
            found.append((str(part.get_filename()), body))
    return found


def _domain(text: str) -> str:
    found = re.search(r"@([\w.-]+)", text)
    return found[1].lower().rstrip(".") if found else ""


def _site(host: str) -> str:
    from .links import registered

    return registered(host) or urlsplit(f"//{host}").hostname or host
