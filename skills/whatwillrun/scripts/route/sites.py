"""What is known of a site: filters, lists, age, popularity, pictures taken by others. The page itself is not opened here."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import re
import socket
import struct
import time
import unicodedata
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

import tldextract

from whatwillrun.fetch import Fetcher

from .case import home
from .startup import _one_away

_SITES = tldextract.TLDExtract(
    suffix_list_urls=()
)  # the list that comes with the library: nothing to download
BRANDS: dict[str, dict[str, object]] = json.loads(
    (Path(__file__).resolve().parents[2] / "references" / "brands.json").read_text("utf-8"))["brands"]  # fmt: skip


def registered(host: str) -> str:
    """The part of the name that somebody bought: login.shop.example.co.uk -> example.co.uk"""
    return _SITES(host).top_domain_under_public_suffix or host


def public(host: str) -> bool:
    """A name of the internet, and not the one of a computer at work or at home: that one is told to nobody."""
    return bool(_SITES(host).suffix)


def shared(host: str) -> str:
    """The platform where anybody can open a site in one minute (github.io, pages.dev...), or nothing."""
    told = _SITES(host, include_psl_private_domains=True)
    return told.suffix if told.is_private else ""


# The address itself

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "v.gd", "ow.ly", "buff.ly", "cutt.ly", "rb.gy", "rebrand.ly", "shorturl.at",
    "t.ly", "tiny.cc", "s.id", "urlz.fr", "lnkd.in", "qrco.de", "dub.sh", "bl.ink", "short.io", "u.to", "l.ead.me", "me2.do",
    "shorturl.asia", "tinylink.in", "did.li", "linktr.ee", "goo.su", "clck.ru", "vk.cc", "x.gd", "surl.li", "2cm.es",
}  # fmt: skip
_LIKE = str.maketrans("013457", "oieast")
_TWINS = str.maketrans(
    "аеорсухіјѕԁɡһӏԛԝνοαρτκı", "aeopcyxijsdghlqwvoaptki"
)  # letters of other alphabets that look like ours


@dataclass
class Address:
    url: str
    host: str = ""
    site: str = ""  # the registered name
    platform: str = ""
    tricks: list[tuple[str, str]] = field(default_factory=list)  # what, detail
    private: str = ""  # why the whole address must not be told to anybody


def read(url: str) -> Address:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".").lower()
    except ValueError:  # http://[x, or letters that turn into a slash
        return Address(url, tricks=[("broken", url[:80])])
    try:
        shown = host.encode("ascii").decode("idna") if "xn--" in host else host
        host = shown.encode("idna").decode("ascii") if not shown.isascii() else host
    except UnicodeError:
        shown = host
    told = Address(url, host, registered(host), shared(host))
    if "@" in parts.netloc:
        told.tricks.append(("at", parts.netloc.rsplit("@", 1)[0][:80]))
    if re.fullmatch(r"[\d.]+|\[?[0-9a-f:]+\]?|0x[0-9a-f]+", host):
        told.tricks.append(("number", host))
    if told.site in SHORTENERS:
        told.tricks.append(("short", told.site))
    imitated = imitates(shown.removesuffix(f".{told.platform}"), "" if told.platform else told.site)
    if imitated:
        told.tricks.append(imitated)
    told.private = _private(url)
    return told


def official(site: str) -> str:
    """The brand to which this site really belongs, or nothing."""
    return next((name for name, brand in BRANDS.items() if site in brand["sites"]), "")  # type: ignore[operator]


def imitates(host: str, site: str) -> tuple[str, str] | None:
    """`brand`: the name of a brand on a site that is not its own. `twin`: the same with letters replaced. `near`: one letter away."""
    if site and official(site):
        return None
    words = [word for word in re.split(r"[-.]", host) if word]
    ending = _SITES(host).suffix
    joined = re.sub(r"[-.]", "", host.removesuffix(f".{ending}") if ending else host)
    near = None
    for name, brand in BRANDS.items():
        if brand["common"]:
            continue
        for word in words:
            plain = unicodedata.normalize("NFKD", word).encode("ascii", "ignore").decode() if word.isascii() else unicodedata.normalize(
                "NFKD", word.translate(_TWINS)).encode("ascii", "ignore").decode()  # fmt: skip
            if word == name or (len(name) >= 6 and (word.startswith(name) or word.endswith(name))):
                return "brand", name
            if (
                len(name) >= 5
                and word != name
                and (plain.translate(_LIKE) == name or plain.replace("rn", "m").replace("vv", "w") == name)
            ):
                return "twin", name
            if len(name) >= 7 and _one_away(plain, name):
                near = ("near", name)
        if len(name) >= 9 and name in joined:
            return "brand", name
    return near


def _private(url: str) -> str:
    """A link made for one person: it may open an account, or tell that the message was read."""
    parts = urlsplit(url)
    rest = unquote(f"{parts.path}?{parts.query}#{parts.fragment}")[:8_000]
    if re.search(r"[\w.+-]+@[\w-]+\.[a-z]{2,}", rest):
        return "mail"
    if re.search(
        r"(?i)[?&#/](token|key|sig|signature|auth|code|reset|password|session|invite|ticket|jwt|otp|hash|uid|recipient)[=/]\S{6,}",
        rest,
    ) or parts.password:  # fmt: skip
        return "key"
    if re.search(  # these words are also in ordinary addresses: only with a number behind them
        r"(?i)[?&#/]((reset|forgot|new|change)[-_]?password|invitation|unsubscribe|confirm|verify|magic[-_]?link|"
        r"parcel|colis|suivi|tracking([-_]?(id|number|code))?|numero)[=/](?=[^/?&#]*\d)[^/?&#]{6,}",
        rest,
    ):
        return "key"
    if re.search(r"(?i)\b[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\b|\beyJ[\w-]+\.[\w-]+\.", rest):
        return "code"
    for piece in re.split(r"[/?&=#]", rest):
        if (
            len(piece) >= 20
            and re.fullmatch(r"[\w-]+", piece)
            and re.search(r"\d", piece)
            and re.search(r"[A-Za-z]", piece)
            and piece.count("-") < 4
        ):
            return "code"
    return ""


def posted(url: str) -> bool:
    """A file posted on Discord. Its address is told to nobody, because whoever has it can take the file. But it can be opened:
    its long code is the same for everybody, and nobody is told who took the file."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").rstrip(".").lower()
    except ValueError:
        return False
    return host in ("cdn.discordapp.com", "media.discordapp.net") and bool(
        re.fullmatch(r"/(ephemeral-)?attachments/\d+/\d+/[^/]+", parts.path)
    )


# Filters: DNS services that refuse the names of dangerous sites. One question, no key, and only the name is told

FILTERS: dict[
    str, tuple[str, str, str]
] = {  # address, its answer for a dangerous name, a name that it must refuse
    "Cloudflare": ("https://security.cloudflare-dns.com/dns-query", "0.0.0.0", "malware.testcategory.com"),
    "Control D": ("https://freedns.controld.com/p1", "0.0.0.0", "internetbadguys.com"),
    "AdGuard": ("https://dns.adguard-dns.com/dns-query", "94.140.14.33", ""),
}


def filtered(web: Fetcher, host: str) -> dict[str, bool | None]:
    """For each filter: refused, accepted, or no answer. A filter that lets its own test name through does not count."""
    from concurrent.futures import ThreadPoolExecutor

    def one(name: str) -> bool | None:
        address, refused, test = FILTERS[name]
        answers = _resolve(web, address, host)
        if answers is None:
            return None
        if refused in answers:
            return True
        return False if not test or refused in (_resolve(web, address, test) or ()) else None

    with ThreadPoolExecutor(3) as pool:
        return dict(zip(FILTERS, pool.map(one, FILTERS), strict=True))


def exists(web: Fetcher, host: str) -> bool | None:
    answers = _resolve(web, "https://dns.google/dns-query", host)
    return None if answers is None else bool(answers)


def _resolve(web: Fetcher, service: str, host: str) -> list[str] | None:
    """One DNS question over https, in the format of RFC 8484. None: no answer."""
    try:
        name = b"".join(bytes([len(label)]) + label.encode("ascii") for label in host.split("."))
    except (UnicodeEncodeError, ValueError):
        return None
    question = struct.pack(">6H", 0, 0x0100, 1, 0, 0, 0) + name + b"\0" + struct.pack(">2H", 1, 1)
    coded = base64.urlsafe_b64encode(question).decode().rstrip("=")
    page = web.get(f"{service}?dns={coded}", headers={"Accept": "application/dns-message"})
    data = page.data
    if page.error or len(data) < 12:
        return None
    _, flags, asked, count, _, _ = struct.unpack_from(">6H", data)
    if flags & 15 not in (0, 3):  # neither an answer nor "this name does not exist"
        return None
    try:
        at = 12
        for _ in range(asked):
            at = _after_name(data, at) + 4
        found = []
        for _ in range(count):
            at = _after_name(data, at)
            kind, _, _, size = struct.unpack_from(">2HIH", data, at)
            at += 10
            if kind == 1 and size == 4:
                found.append(".".join(str(byte) for byte in data[at : at + 4]))
            at += size
        return found
    except (IndexError, struct.error):
        return None


def _after_name(data: bytes, at: int) -> int:
    while data[at]:
        if data[at] >= 0xC0:
            return at + 2
        at += data[at] + 1
    return at + 1


# Lists, downloaded by each person and kept for some hours. None is copied in this project


@dataclass(frozen=True)
class List:
    name: str
    url: str
    hours: int
    weight: str
    told: tuple[str, str]
    page: str
    names: Callable[[bytes], set[str]] = lambda data: {
        line.strip().lower() for line in data.decode("utf-8", "replace").splitlines() if line.strip() and line[0] not in "#!"}  # fmt: skip


LISTS = (
    List("Phishing Army", "https://phishing.army/download/phishing_army_blocklist.txt", 4, "proof",
         ("reported as phishing", "signalé comme hameçonnage"), "https://phishing.army/"),
    List("CERT Polska", "https://hole.cert.pl/domains/v2/domains.txt", 12, "proof",
         ("reported as a scam", "signalé comme arnaque"), "https://cert.pl/en/warning-list/"),
    List("Discord", "https://cdn.discordapp.com/bad-domains/updated_hashes.json", 24, "proof",
         ("blocked by Discord", "bloqué par Discord"), "https://discord.com/", lambda data: set(json.loads(data))),
    List("MetaMask", "https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/main/src/config.json", 24, "proof",
         ("steals cryptocurrency wallets", "vole des portefeuilles de cryptomonnaie"), "https://github.com/MetaMask/eth-phishing-detect",
         lambda data: set(json.loads(data)["blacklist"])),
    List("Red Flag Domains", "https://dl.red.flag.domains/red.flag.domains.txt", 24, "serious",
         ("probably malicious (.fr names)", "probablement malveillant (noms en .fr)"), "https://red.flag.domains/"),
    List("HaGeZi Fake", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/fake-onlydomains.txt", 24, "serious",
         ("fake shop or trap", "fausse boutique ou piège"), "https://github.com/hagezi/dns-blocklists"),
)  # fmt: skip


def listed(web: Fetcher, address: Address, one: List) -> str | None:
    """How it is listed: "host", "site" or "". None when the list could not be read. A shared platform is never matched."""
    path = home() / "lists" / (re.sub(r"\W+", "-", one.name).lower() + ".list")
    if not path.is_file() or time.time() - path.stat().st_mtime > one.hours * 3600:
        page = web.get(one.url)
        if page.error or not page.complete or page.size < 1000 or page.data.lstrip()[:1] == b"<":
            if not path.is_file():
                return None
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(page.data)
    try:
        names = one.names(path.read_bytes())
    except (ValueError, KeyError, TypeError):
        path.unlink(missing_ok=True)
        return None
    asked = {"host": address.host.removeprefix("www.")} | ({} if address.platform else {"site": address.site})
    for how, name in asked.items():
        if name in names or hashlib.sha256(name.encode()).hexdigest() in names:
            return how
    return ""


# Age


def created(web: Fetcher, site: str) -> tuple[date | None, str]:
    """The day when the name was bought, and who says it. The registry first (RDAP), then the older WHOIS."""
    ending = site.rpartition(".")[2]
    place = home() / "lists" / "rdap.json"
    if not place.is_file() or time.time() - place.stat().st_mtime > 7 * 86_400:
        page = web.get("https://data.iana.org/rdap/dns.json")
        if not page.error:
            place.parent.mkdir(parents=True, exist_ok=True)
            place.write_bytes(page.data)
    try:
        services = json.loads(place.read_text("utf-8"))["services"]
        server = next((links[0] for endings, links in services if ending in endings), "")
        if server:
            told = json.loads(
                web.get(
                    f"{server.rstrip('/')}/domain/{quote(site)}", headers={"Accept": "application/rdap+json"}
                ).data
                or b"{}"
            )
            day = next(
                (
                    event["eventDate"]
                    for event in told.get("events") or ()
                    if event.get("eventAction") == "registration"
                ),
                "",
            )
            if day:
                return date.fromisoformat(day[:10]), "RDAP"
    except (OSError, ValueError, KeyError, TypeError):
        pass
    try:
        server = re.search(r"(?m)^(?:whois|refer):\s*(\S+)", _whois("whois.iana.org", ending))
        text = _whois(server[1], site) if server else ""
    except OSError:
        text = ""
    day = re.search(
        r"(?im)^[ \t]*(?:creation date|created(?: on)?|registered(?: on)?|registration date|domain registered)[.:\s]+([^\n]+)",
        text,
    )
    return (_day(day[1]) if day else None), "WHOIS"


def _whois(server: str, question: str) -> str:
    with socket.create_connection((server, 43), timeout=8) as link:
        link.sendall(f"{question}\r\n".encode())
        data = b""
        while (more := link.recv(4096)) and len(data) < 100_000:
            data += more
    return data.decode("utf-8", "replace")


def _day(text: str) -> date | None:
    text = text.strip()
    found = re.search(r"\d{4}-\d\d-\d\d", text)
    if found:
        return date.fromisoformat(found[0])
    for shape in ("%a %b %d %Y", "%d-%b-%Y", "%Y.%m.%d", "%d.%m.%Y", "%a %b %d %H:%M:%S %Z %Y"):
        try:
            return datetime.strptime(text[:28].strip(), shape).replace(tzinfo=UTC).date()
        except ValueError:
            continue
    return None


def rank(web: Fetcher, site: str) -> int | None:
    """Its place among the most visited sites (Tranco). 0: not in the first million. None: no answer."""
    place = home() / "lists" / "tranco.zip"
    if not place.is_file() or time.time() - place.stat().st_mtime > 7 * 86_400:
        page = web.get("https://tranco-list.eu/top-1m.csv.zip")
        if page.error or not page.complete:
            return None
        place.parent.mkdir(parents=True, exist_ok=True)
        place.write_bytes(page.data)
    try:
        with zipfile.ZipFile(place) as archive, archive.open(archive.namelist()[0]) as rows:
            for number, name in csv.reader(io.TextIOWrapper(rows)):
                if name == site:
                    return int(number)
    except (OSError, ValueError, zipfile.BadZipFile):
        place.unlink(missing_ok=True)
        return None
    return 0


@dataclass(frozen=True)
class Seen:
    """A visit that somebody else made with urlscan.io."""

    title: str
    url: str
    when: str
    id: str


def seen(web: Fetcher, host: str) -> list[Seen] | None:
    page = web.get(f"https://urlscan.io/api/v1/search/?q=page.domain:{quote(host)}&size=5")
    if page.error:
        return None
    try:
        rows = json.loads(page.data).get("results") or []
    except ValueError:
        return None
    return [
        Seen(
            str(row["page"].get("title") or ""),
            str(row["page"].get("url") or ""),
            str(row["task"].get("time") or "")[:10],
            str(row["_id"]),
        )
        for row in rows
    ]


# French companies


def company(web: Fetcher, siren: str) -> dict[str, str] | None:
    """What the public register says of this number. {}: nobody has it. None: no answer."""
    page = web.get(f"https://recherche-entreprises.api.gouv.fr/search?q={siren}&per_page=1")
    if page.error:
        return None
    try:
        rows = json.loads(page.data).get("results") or []
    except ValueError:
        return None
    if not rows or rows[0].get("siren") != siren:
        return {}
    row = rows[0]
    return {"name": str(row.get("nom_complet") or ""), "open": str(row.get("etat_administratif") or ""), "since": str(row.get("date_creation") or ""),
            "city": str((row.get("siege") or {}).get("libelle_commune") or "")}  # fmt: skip


def sirens(text: str) -> list[str]:
    """Numbers that a page presents as a SIREN, a SIRET, an RCS or a VAT number, whose check digit is right."""
    found = []
    for match in re.finditer(
        r"(?i)(?:siren|siret|r\.?c\.?s\.?|tva|immatricul\w+)[^\d]{0,60}((?:\d[\s.\u00a0\u202f]?){9,14})", text
    ):
        digits = re.sub(r"\D", "", match[1])
        for start in (0, 2):  # a French VAT number puts two digits before
            number = digits[start : start + 9]
            if len(number) == 9 and _luhn(number) and number not in found:
                found.append(number)
                break
    return found


def _luhn(number: str) -> bool:
    return (
        number != "0" * 9
        and sum(sum(divmod(int(digit) * (1 + place % 2), 10)) for place, digit in enumerate(reversed(number)))
        % 10
        == 0
    )


# Discord


def invite(web: Fetcher, code: str) -> dict[str, str] | None:
    page = web.get(f"https://discord.com/api/v10/invites/{quote(code)}?with_counts=true")
    if page.error:
        return {} if page.error == "http_404" else None
    told = json.loads(page.data)
    server = told.get("guild") or {}
    if not server.get("id"):
        return {}
    made = datetime.fromtimestamp(((int(server["id"]) >> 22) + 1_420_070_400_000) / 1000, UTC)
    return {"name": str(server.get("name", "")), "made": f"{made:%Y-%m-%d}", "members": str(told.get("approximate_member_count", "?")),
            "verified": "yes" if "VERIFIED" in (server.get("features") or ()) else ""}  # fmt: skip
