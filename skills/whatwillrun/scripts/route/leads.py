"""Where the links of a document lead. The trap of a PDF or of a mail is seldom the file: it is the button that leaves it.

No page is opened here, and only the names of the sites are told to the filters and to the registers.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

from whatwillrun.catalog import _SHARED
from whatwillrun.fetch import Fetcher
from whatwillrun.rules import is_file_drop

from . import sites
from .case import CONTEXT, NOTE, PROOF, SERIOUS, Case, Step, ago
from .sites import Address

LEADS = ("pdf", "ole", "ooxml", "rtf", "onenote", "mail", "web_page", "web_shortcut", "svg")
MOST = 8  # sites of a document that are asked about
VISITED = 20_000  # a place among the most visited sites
YOUNG, SETTLED = 32, 365  # days
# Well-known sites where the page is written by anybody. The name of the site says nothing of the page.
_ANYBODY = re.compile(
    r"(?i)(^|\.)(forms\.gle|t\.me|telegram\.me|telegra\.ph|discord\.gg|notion\.(so|site)|canva\.com|typeform\.com|jotform\.com|wetransfer\.com|we\.tl|mega\.nz"
    r"|mediafire\.com|(forms|script)\.google\.com|forms\.office\.com|linktr\.ee|medium\.com|blogspot\.\w+|wordpress\.com|wixsite\.com|webflow\.io|glitch\.me"
    r"|padlet\.com|evernote\.com|issuu\.com|smartsheet\.com|airtable\.com|pastebin\.com|rentry\.co|translate\.goog)$"
)
_FORGE = re.compile(r"(?i)^(www\.)?(github|gitlab|codeberg|bitbucket)\.(com|org)$")


@dataclass
class Told:
    refused: list[str] = field(default_factory=list)  # the filters that block it
    listed: list[tuple[sites.List, str]] = field(default_factory=list)
    days: int | None = None
    known: bool = False
    asked: int = 0  # sources that answered


def _local(host: str) -> bool:
    """The address of a box, of a printer or of this computer: a manual names them, and nobody else can answer there."""
    try:
        return not ipaddress.ip_address(host.strip("[]")).is_global
    except ValueError:
        return False


def _inner(link: str) -> Iterator[str]:
    """google.com/url?q=https://trap leads to the trap, and not to Google."""
    try:
        parts = urlsplit(link)
    except ValueError:
        return
    yield from (value for _, value in parse_qsl(parts.query)[:40] if re.match(r"(?i)https?://", value))
    kept = re.search(
        r"(?i)/(?:amp/s|amp|web/\d+\w*)/((?:https?:/+)?[\w-]+(?:\.[\w-]+)+/?\S*)", unquote(parts.path)
    )
    if kept:
        yield re.sub(r"(?i)^https?:/+|^", "https://", kept[1], count=1)


def _anybody(one: Address) -> str:
    """The place where anybody opens a page or leaves a file, or nothing."""
    if one.platform:
        return one.platform
    if _FORGE.match(one.host):  # a project has an address of two names. Its files are something else
        return (
            one.host
            if re.search(r"(?i)/(releases/download|raw|blob|archive|-/raw|uploads|assets)/", one.url)
            else ""
        )
    shared = (
        _ANYBODY.search(one.host)
        or is_file_drop(one.url)
        or (_SHARED.search(one.host) and one.host != "www.google.com")
    )
    return one.host if shared else ""


def _ask(web: Fetcher, one: Address) -> Told:
    if not _anybody(one) and (sites.official(one.site) or 0 < (sites.rank(web, one.site) or 0) <= VISITED):
        return Told(known=True)
    blocked = {name: answer for name, answer in sites.filtered(web, one.host).items() if answer is not None}
    lists = {
        which.name: (which, how)
        for which in sites.LISTS
        if (how := sites.listed(web, one, which)) is not None
    }
    told = Told(
        [name for name, answer in blocked.items() if answer],
        [(which, how) for which, how in lists.values() if how],
    )
    told.asked = len(blocked) + len(lists)
    if not _anybody(one):
        day, _ = sites.created(web, one.site)
        told.days = (datetime.now(UTC).date() - day).days if day else None
    return told


def look(
    case: Case, web: Fetcher, step: Step, links: Iterable[tuple[str, str]], blind: Iterable[str] = ()
) -> None:
    """`links`: the name of a document, and an address that is written in it. `blind`: the documents that nobody could read."""
    say, blind = case.say, list(dict.fromkeys(blind))
    found: dict[str, tuple[str, Address]] = {}
    broken = []
    waiting = [(name, link, True) for name, link in links]
    for name, link, first in waiting:
        one = sites.read(link)
        if any(what == "broken" for what, _ in one.tricks):
            broken.append(name)
            continue
        inside = [] if not first else [(name, inner, False) for inner in _inner(link)]
        waiting += inside  # the place where it really ends
        if _local(one.host) or not (
            sites.public(one.host) or any(what == "number" for what, _ in one.tricks)
        ):
            continue
        key = one.host.removeprefix("www.")
        if key not in found or (_anybody(one) and not _anybody(found[key][1])):
            found[key] = (name, one)
    for name in dict.fromkeys(broken):
        case.gap(say(f"{name}: one of its links is written in a way that programs do not read alike: do not press it",
                     f"{name} : un de ses liens est écrit d'une façon que les programmes ne lisent pas tous pareil : ne cliquez pas dessus"), step, name)  # fmt: skip
    if not found:
        if blind or broken:
            case.unable(step, say(f"I could not read them all: {', '.join((blind or broken)[:2])}", f"je n'ai pas pu tous les lire : {', '.join((blind or broken)[:2])}"))  # fmt: skip
            return
        step.result = say("nowhere: I found no link in it", "nulle part : je n'y ai trouvé aucun lien")
        case.good(step)
        return
    asked = list(found.items())[:MOST]
    with ThreadPoolExecutor(4) as pool:
        answers = list(pool.map(lambda pair: _ask(web, pair[1][1]), asked))
    lines, known, doubt = [], [], len(case.gaps)
    for (host, (name, one)), told in zip(asked, answers, strict=True):
        if told.known and not one.tricks:
            known.append(host)
        else:
            lines.append(_judge(case, step, host, name, one, told))
    if known:
        lines.append(
            say(f"well-known sites: {', '.join(known[:4])}", f"sites connus : {', '.join(known[:4])}")
        )
    left = len(found) - MOST
    if left > 0:
        lines.append(say(f"{left} more site(s) not looked at", f"{left} autre(s) site(s) non regardé(s)"))
        case.gap(say(f"It leads to {left} more site(s) that I did not look at", f"Il mène à {left} autre(s) site(s) que je n'ai pas regardé(s)"), step)  # fmt: skip
    step.result = " · ".join(lines)
    if len(case.gaps) == doubt and not blind:
        case.good(step)


def _judge(case: Case, step: Step, host: str, name: str, one: Address, told: Told) -> str:
    say, bad = case.say, False
    own = name in ("", case.name)
    leads = (
        say("It leads to", "Il mène à")
        if own
        else say(f"{Path(name).name} leads to", f"{Path(name).name} mène à")
    )
    item = "" if own else name
    if told.refused:
        bad = True
        case.find(PROOF if len(told.refused) >= 2 else SERIOUS, "reputation", say(
            f"{leads} {host}, refused as dangerous by {', '.join(told.refused)}",
            f"{leads} {host}, refusé comme dangereux par {', '.join(told.refused)}"), step, item, kind="phishes")  # fmt: skip
    for which, how in told.listed:
        bad = True
        case.find(which.weight if how == "host" else SERIOUS, "reputation", say(
            f"{leads} {host}: {which.told[0]} ({which.name})", f"{leads} {host} : {which.told[1]} ({which.name})"),
            step, item, which.page, kind="phishes")  # fmt: skip
    if bad:
        return say(f"{host}: known as dangerous", f"{host} : connu comme dangereux")
    short = any(what == "short" for what, _ in one.tricks)
    for what, detail in one.tricks:
        if what in ("brand", "twin") and not told.known:
            case.find(SERIOUS, "disguise", say(
                f"{leads} {host}, which uses the name of {detail.capitalize()} and is not its site",
                f"{leads} {host}, qui porte le nom de {detail.capitalize()} sans être son site"), step, item, kind="phishes")  # fmt: skip
        elif what == "at":
            case.find(SERIOUS, "disguise", say(
                f"{leads} {host}, and shows another name before it: {detail}", f"{leads} {host}, en montrant un autre nom devant : {detail}"), step, item, kind="phishes")  # fmt: skip
        elif what == "number":
            case.find(SERIOUS, CONTEXT, say(
                f"{leads} an address without a name: {host}", f"{leads} une adresse sans nom : {host}"), step, item)  # fmt: skip
    if told.days is not None and told.days < YOUNG:
        case.find(NOTE, "origin", say(f"{leads} {host}, a name bought {ago(told.days, case.lang)}", f"{leads} {host}, un nom acheté {ago(told.days, case.lang)}"), step, item)  # fmt: skip
    place = _anybody(one)
    if (
        not short
        and not place
        and (told.known or (told.days is not None and told.days >= SETTLED and told.asked))
    ):
        return say(f"{host}: no alarm, and it is not new", f"{host} : aucune alerte, et il n'est pas récent")
    why = (
        say("a shortened address, that hides the real one", "une adresse raccourcie, qui cache la vraie") if short
        else say(f"a page that anybody can open on {place}", f"une page que n'importe qui peut ouvrir sur {place}") if place
        else say("a site about which no source answered", "un site sur lequel aucune source n'a répondu") if not told.asked
        else say(f"a site opened {ago(told.days, case.lang)}", f"un site ouvert {ago(told.days, case.lang)}") if told.days is not None
        else say("a site whose age is not public", "un site dont l'âge n'est pas public")
    )  # fmt: skip
    case.gap(say(f"{leads} {host}, {why}: this link has to be checked apart, before anybody presses it",
                 f"{leads} {host}, {why} : ce lien est à vérifier à part, avant de cliquer dessus"), step, item)  # fmt: skip
    return f"{host}{say(': ', ' : ')}{why}"
