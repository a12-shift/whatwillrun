"""A report that somebody chooses to publish: cleaned, shown to them whole, then sent by them, from their browser.

Nothing is sent from here. The page that is prepared holds a link to GitHub, already filled in, where the person reads
it again and presses Create. A person then reads it before it goes on the site: nothing is published by a machine.
"""

from __future__ import annotations

import base64
import binascii
import html
import json
import re
import zlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

from whatwillrun import __version__

from . import learning, sites
from .case import CONTEXT, NOTE, PROOF, SERIOUS, STAGES, Case, Finding, Gap, Step, Verdict, write

ISSUE = "https://github.com/a12-shift/whatwillrun-reports/issues/new"
LONGEST = 6_800  # characters of an address: GitHub answers an error a little after
MOST = 400_000  # bytes of a report once it is unfolded: whoever sends one could send anything
_STATES = ("done", "skipped", "failed", "unable")
_TONES = ("good", "plain", "odd", "bad")
_ANSWERS = ("stop", "check", "nothing_found")
# The steps that speak of this computer and of this person, and not of the thing.
_PRIVATE = ("came", "antivirus", "guard", "before", "learned", "filescan")
# What these services answer belongs to them: the report only leads to their page.
_THEIRS = ("virustotal", "engines", "linked", "observed")
_PAPER = ("ole", "ooxml", "rtf", "pdf", "onenote", "mail", "image", "video", "sound", "text", "database")


# The pages of the sources, whole. A ticket may lead nowhere else: not to a file of GitHub, nor to a page kept by archive.org.
_PAGE = re.compile(
    r"https://(www\.virustotal\.com/gui/(file|url|domain)/[\w.-]{1,100}(/behavior)?|bazaar\.abuse\.ch/sample/[0-9a-f]{64}/?|urlscan\.io/result/[\w-]{36}/?"
    r"|(www\.)?filescan\.io/[\w/-]{1,120}|osv\.dev/(vulnerability/[\w-]{1,60}|list\?[\w=&-]{1,120})|www\.npmjs\.com/package/[\w@/.-]{1,120}"
    r"|pypi\.org/project/[\w.-]{1,100}/?|github\.com/[\w.-]{1,60}/[\w.-]{1,100}/?)"
)


def refused(case: Case) -> str:
    """Why this report stays on this computer, or nothing."""
    say, main = case.say, next(iter(case.items), {})
    if not case.verdict or case.verdict.by != "claude":
        return say("the check is not finished", "la vérification n'est pas finie")
    if case.kind in ("setup", "folder"):
        return say("it speaks of a folder of this computer", "il parle d'un dossier de ce PC")
    if case.kind in _PAPER or (main.get("depth") == 0 and main.get("kind") in _PAPER):
        return say("a document or a mail can hold private things, even in its name", "un document ou un mail peut contenir des choses privées, même dans son nom")  # fmt: skip
    links = re.findall(r"https?://[^\s\"'|;)]+", case.target)
    if any(sites.read(link).private for link in links):
        return say("this link was made for one person", "ce lien a été fait pour une seule personne")
    return ""


def cleaned(case: Case, named: bool = True) -> Case:
    """The same report without the person: no folder, no name of theirs, nothing of what this computer has or did."""
    say = case.say
    hidden = "" if named else Path(case.name).stem

    # A document that an archive carries can hold a name in its own: neither is told.
    papers = {
        str(one.get("name", ""))
        for one in case.items
        if one.get("kind") in _PAPER and one.get("kind") != "text"
    }
    papers |= {Path(one).name for one in papers}
    spoken = {} if named else {str(one.get("name", "")): f"({number}){Path(str(one.get('name', ''))).suffix[:12]}" for number, one in enumerate(case.items, 1)}  # fmt: skip
    private = say("(document, name kept private)", "(document, nom gardé privé)")

    def clean(text: str, most: int = 400) -> str:
        for name in sorted({*papers, *spoken}, key=len, reverse=True):
            if name:
                text = text.replace(name, private if name in papers else spoken[name])
        return learning.anonymous(text, hidden)[:most]

    name = case.name if named else say("(name kept private)", "(nom non communiqué)")
    if case.kind == "url":
        name = urlsplit(case.target).hostname or case.name
    out = Case(Path(), "", case.kind, case.lang, clean(name, 120), started=_day(case.started), finished=_day(case.started))  # fmt: skip
    out.same, theirs = (
        learning.about(case.same),
        say("The answer is on its page", "La réponse est sur sa page"),
    )
    for step in case.steps:
        if step.id in _PRIVATE or step.state not in _STATES:
            continue
        told = Step(step.id, step.stage, clean(step.title, 160), clean(step.by, 160), "", step.state, clean(step.result), step.tone, step.link)  # fmt: skip
        if step.id in _THEIRS and step.state == "done":
            told.result, told.tone = theirs, "plain"
        told.link = told.link if _PAGE.fullmatch(told.link) else ""
        out.steps.append(told)
    for one in case.findings:
        if one.step in _PRIVATE or one.family in ("memory", "antivirus"):
            continue
        text = clean(one.text)
        if one.step in _THEIRS:
            step = case.step(one.step)
            by = step.by if step else "VirusTotal"
            text = say(f"Reported as malicious: see {by}", f"Signalé comme malveillant : voir {by}")
            if one.weight == NOTE:
                continue
        found = Finding(one.weight, one.family, text, one.step, clean(one.item, 120), "", clean(one.explained), one.nature, one.words, one.kind)  # fmt: skip
        if found not in out.findings:
            out.findings.append(found)
    out.gaps = [Gap(clean(one.text), one.step if one.step not in _PRIVATE else "", clean(one.item, 120), clean(one.explained), one.unread)
                for one in case.gaps if one.step not in _PRIVATE]  # fmt: skip
    out.items = [{"number": number, "name": clean(str(one.get("name", "")), 120), "kind": one.get("kind") or "unknown", "size": one.get("size", 0), "sha256": one.get("sha256", ""),
                  "depth": one.get("depth", 0), "parent": 0, "disguises": [], "notes": {}, "vouched": "yes" if one.get("vouched") else ""} for number, one in enumerate(case.items[:40], 1)]  # fmt: skip
    out.happens = [{"text": clean(one["text"]), "how": clean(one["how"]), "by": one["by"]} for one in case.happens if one["by"] != "sandbox"]  # fmt: skip
    if case.verdict:
        given = case.verdict
        out.verdict = Verdict(given.answer, clean(given.reason), "claude", clean(given.advice), given.kind)
    return out


def _day(when: float) -> float:
    """The day, and not the hour."""
    return datetime.fromtimestamp(when).replace(hour=12, minute=0, second=0, microsecond=0).timestamp()


# Folded in a text, and unfolded with distrust


def pack(case: Case) -> dict[str, Any]:
    verdict = case.verdict or Verdict("check")
    return {
        "schema": 1, "version": __version__, "lang": case.lang, "kind": case.kind, "name": case.name, "about": case.same,
        "day": f"{datetime.fromtimestamp(case.started):%Y-%m-%d}", "verdict": [verdict.answer, verdict.reason, verdict.advice, verdict.kind],
        "steps": [[one.id, one.stage, one.title, one.by, one.state, one.tone, one.result, one.link] for one in case.steps],
        "findings": [[one.weight, one.family, one.text, one.step, one.item, one.explained, one.nature, int(one.words), one.kind] for one in case.findings],
        "gaps": [[one.text, one.step, one.item, one.explained, int(one.unread)] for one in case.gaps],
        "files": [[one["name"], one["kind"], one["size"], one["sha256"], one["depth"], int(bool(one["vouched"]))] for one in case.items],
        "happens": [[one["text"], one["how"], one["by"]] for one in case.happens],
    }  # fmt: skip


def unpack(told: Any) -> Case:
    """A report that somebody sent. Every value is checked, because anybody can write one by hand."""
    try:
        return _unpack(told)
    except (KeyError, TypeError, OverflowError, OSError, RecursionError) as error:
        raise ValueError(f"a value of this report is impossible ({type(error).__name__})") from error


def _unpack(told: Any) -> Case:

    def text(value: Any, most: int = 600) -> str:
        if not isinstance(value, str) or len(value) > most:
            raise ValueError("a text of this report is missing or too long")
        return "".join(one for one in value if one.isprintable())

    def among(value: Any, allowed: Any) -> str:
        if value not in allowed:
            raise ValueError(f"unknown value in this report: {str(value)[:40]}")
        return str(value)

    from .behaviour import HARMS
    from .nature import EFFECTS
    from .rules import _KINDS

    if not isinstance(told, dict) or told.get("schema") != 1:
        raise ValueError("this is not a report of whatwillrun")
    if any(len(told[name]) > 400 for name in ("steps", "findings", "gaps", "files", "happens")):
        raise ValueError("this report is too long")
    if any(not isinstance(one[2], int) or not 0 <= one[2] < 2**45 for one in told["files"]):
        raise ValueError("the size of a file is impossible")
    noon = datetime.strptime(text(told["day"], 10), "%Y-%m-%d").replace(hour=12)
    if noon.year < 2026:
        raise ValueError("this report is older than this tool")
    case = Case(Path(), "", among(told["kind"], ("url", "command", "package", "repository", "hash", *_KINDS)), among(told["lang"], ("en", "fr")),
                text(told["name"], 200), started=noon.timestamp(), finished=noon.timestamp())  # fmt: skip
    if noon.replace(tzinfo=UTC).timestamp() > datetime.now(UTC).timestamp() + 2 * 86_400:
        raise ValueError("this report comes from the future")
    case.same = (
        among(told["about"], (told["about"],)) if re.fullmatch(r"[0-9a-f]{16}|", str(told["about"])) else ""
    )
    for id, stage, title, by, state, tone, result, link in told["steps"]:
        page = link if isinstance(link, str) and _PAGE.fullmatch(link) else ""
        case.steps.append(Step(text(id, 40), among(stage, STAGES), text(title), text(by), "", among(state, _STATES), text(result), among(tone, _TONES), page))  # fmt: skip
    for weight, family, said, step, item, explained, effect, words, kind in told["findings"]:
        case.findings.append(Finding(among(weight, (PROOF, SERIOUS, NOTE)), text(family, 40), text(said), text(step, 40), text(item), "", text(explained),
                                     among(effect, ("", *EFFECTS)), bool(words), among(kind, ("", *HARMS))))  # fmt: skip
    case.gaps = [Gap(text(said), text(step, 40), text(item), text(explained), bool(unread)) for said, step, item, explained, unread in told["gaps"]]  # fmt: skip
    case.items = [{"number": number, "name": text(name), "kind": among(kind, (*_KINDS, "folder", "command", "program", "archive", "url")), "size": int(size), "sha256": among(sha256, (sha256,)) if re.fullmatch(r"[0-9a-f]{64}|", str(sha256)) else "",
                   "depth": int(depth), "parent": 0, "disguises": [], "notes": {}, "vouched": "yes" if vouched else ""}
                  for number, (name, kind, size, sha256, depth, vouched) in enumerate(told["files"], 1)]  # fmt: skip
    case.happens = [{"text": text(said), "how": text(how), "by": among(by, ("claude", "code"))} for said, how, by in told["happens"]]  # fmt: skip
    answer, reason, advice, kind = told["verdict"]
    case.verdict = Verdict(
        among(answer, _ANSWERS), text(reason), "claude", text(advice), among(kind, ("", *HARMS))
    )
    return case


def fold(told: dict[str, Any]) -> str:
    raw = json.dumps(told, ensure_ascii=False, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(zlib.compress(raw, 9)).decode().rstrip("=")


def unfold(text: str) -> dict[str, Any]:
    """The report written in a ticket. What a stranger folded can become huge: it is stopped before that."""
    _, opened, rest = text.partition("```whatwillrun")
    body, closed, _ = rest.partition("```")
    if not opened or not closed:
        raise ValueError("there is no report in this ticket")
    body = re.sub(r"\s", "", body)
    if not re.fullmatch(r"[\w-]+", body, re.ASCII):
        raise ValueError("this report is damaged (letters)")
    try:
        opener = zlib.decompressobj()
        raw = opener.decompress(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)), MOST)
        if opener.unconsumed_tail:
            raise ValueError("this report is too long")
        told = json.loads(raw)
    except (binascii.Error, zlib.error, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError(f"this report is damaged ({type(error).__name__})") from error
    if not isinstance(told, dict):
        raise ValueError("this is not a report of whatwillrun")
    return told


# What the person reads, then sends


def _shorter(told: dict[str, Any]) -> list[dict[str, Any]]:
    """The same report, each time a little shorter: the notes, then the small files, then the steps that found nothing."""
    first = told
    second = first | {"files": first["files"][:12], "findings": [one for one in first["findings"] if one[0] != NOTE or one[1] == CONTEXT]}  # fmt: skip
    third = second | {
        "files": first["files"][:4],
        "steps": [one for one in first["steps"] if one[4] != "skipped"],
    }
    fourth = third | {
        "steps": [[*one[:6], one[6][:140], one[7]] for one in third["steps"]],
        "gaps": first["gaps"][:8],
    }
    fifth = fourth | {"steps": [one for one in fourth["steps"] if one[5] != "plain" or one[3] == "Claude"], "findings": fourth["findings"][:12]}  # fmt: skip
    return [first, second, third, fourth, fifth]


def address(public: Case) -> str:
    """The page of GitHub, already filled in. Empty when even the shortest form is too long for an address."""
    say, verdict = public.say, public.verdict
    assert verdict
    shown = {"stop": "STOP", "check": say("CHECK FIRST", "A VERIFIER"), "nothing_found": say("NOTHING FOUND", "RIEN TROUVE")}[verdict.answer]  # fmt: skip
    title = f"{shown}: {public.name}"[:100]
    for told in _shorter(pack(public)):
        body = f"{shown}: {public.name}\nwhatwillrun {__version__}\n\n```whatwillrun\n{fold(told)}\n```"
        link = f"{ISSUE}?{urlencode({'title': title, 'body': body})}"
        if len(link) <= LONGEST:
            return link
    return ""


def prepare(case: Case, named: bool = True) -> Path | None:
    """Write the page that shows the whole public report, with the link that sends it. None when it must stay here."""
    if refused(case):
        return None
    from .report import page

    public = cleaned(case, named)
    say, link = public.say, address(public)
    write(case.folder / "public.json", json.dumps(pack(public), ensure_ascii=False, indent=1))
    send = (f'<p><a class="go" href="{html.escape(link)}" rel="noreferrer noopener">{say("Send it on GitHub", "L’envoyer sur GitHub")}</a></p>' if link else
            f'<p>{say("It is too long for an address: attach the file public.json, beside this page, to a new ticket.", "Il est trop long pour une adresse : joignez le fichier public.json, à côté de cette page, à un nouveau ticket.")} github.com/a12-shift/whatwillrun-reports</p>')  # fmt: skip
    first = (
        f'<div class="say"><p><b>{say("This is all that would be public.", "Voici tout ce qui serait public.")}</b> '
        f'{say("Your name, your folders and what this PC has are not in it. Read it before you send it: a ticket of GitHub is public as soon as it is created, under the name of your GitHub account.", "Votre nom, vos dossiers et ce que contient ce PC n’y sont pas. Relisez-le avant de l’envoyer : un ticket GitHub est public dès sa création, sous le nom de votre compte GitHub.")}</p>'
        f'<p>{say("A person then reads it before it goes on 21a.fr, where it helps the next ones who meet the same thing.", "Une personne le relit ensuite avant de le mettre sur 21a.fr, où il sert aux prochains qui tombent sur la même chose.")}</p>{send}</div>'
    )  # fmt: skip
    place = case.folder / "publish.html"
    write(place, page(public, {"first": first, "foot": foot(public)}))
    return place


def foot(public: Case) -> str:
    """What a published report says of itself. It speaks of a file, never of the person who made it."""
    say = public.say
    return (
        f'<p>{say("This report speaks of one precise content, on the day of the check, and says what was read in it. It judges neither its author nor another version.", "Ce rapport parle d’un contenu précis, au jour de la vérification, et dit ce qui y a été lu. Il ne juge ni son auteur, ni une autre version.")}</p>'
        f'<p>{say("Something is wrong in it?", "Une erreur dedans ?")} <a href="https://github.com/a12-shift/whatwillrun-reports/issues">{say("Ask for a correction or its removal", "Demander une correction ou son retrait")}</a></p>'
    )  # fmt: skip


def told(case: Case, named: bool = True) -> str:
    """For Claude, who says it to the person: what would be public, and what stays here."""
    public = cleaned(case, named)
    say = public.say
    return "\n".join([
        say("What would be public:", "Ce qui serait public :"),
        f"  {public.name}" + (f", SHA-256 {public.items[0]['sha256']}" if public.items and public.items[0]["sha256"] else ""),
        say(f"  the answer, {len(public.steps)} step(s), {len(public.findings)} finding(s), {len(public.items)} name(s) of files",
            f"  la réponse, {len(public.steps)} étape(s), {len(public.findings)} constat(s), {len(public.items)} nom(s) de fichiers"),
        say("What stays here: the name of the person, their folders, their antivirus, where the file came from, their earlier checks.",
            "Ce qui reste ici : le nom de la personne, ses dossiers, son antivirus, la provenance du fichier, ses anciennes vérifications."),
    ])  # fmt: skip
