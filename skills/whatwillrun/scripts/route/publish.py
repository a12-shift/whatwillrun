"""A report that somebody chooses to share: cleaned, shown to them whole, then posted by them, where they want.

Nothing is sent from here, and there is no site that collects these reports: whoever shares one is its author, on their
own account, and can remove it. The page that is prepared holds a text to copy and the address where to paste it.
"""

from __future__ import annotations

import html
import re
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from whatwillrun import __version__

from . import exits, learning, privacy, sites
from .case import NOTE, Case, Finding, Gap, Step, Verdict, write

GIST = "https://gist.github.com/"
_OPEN = ("url", "repository", "package")  # their name is their address: without it, nothing is left to share
_STATES = ("done", "skipped", "failed", "unable")
# The steps that speak of this computer and of this person, and not of the thing.
_PRIVATE = ("came", "antivirus", "guard", "before", "learned", "filescan")
# What these services answer belongs to them: the report only leads to their page.
_THEIRS = ("virustotal", "engines", "linked", "observed")
_PAPER = (
    "ole",
    "ooxml",
    "rtf",
    "pdf",
    "onenote",
    "mail",
    "image",
    "video",
    "sound",
    "text",
    "database",
    "web_page",
    "svg",
)
# Documents that are a ZIP, a page or a list for the programs that read them, and the thing of somebody for people.
_ENDINGS = frozenset(["odt", "ods", "odp", "odg", "pages", "numbers", "key", "epub", "xps", "tex", "csv", "tsv", "txt", "md", "log", "html", "htm", "mht", "mhtml", "svg", "eml", "msg", "ics", "vcf", "json", "xml", "kdbx"])  # fmt: skip
_COMMON = re.compile(
    r"(?i)^(read ?me|licen[sc]e|copying|changelog|requirements|package(-lock)?|manifest|notice|authors|version)\b"
)
_ADDRESS = re.compile(
    r"(?i)(?<![\w@.])(?:https?://)?[\w-]+(?:\.[\w-]+)+(?::\d+)?/[^\s\"'|;)]*|https?://[^\s\"'|;)]+"
)


def _personal(one: dict[str, Any]) -> bool:
    """A document can hold a name in its own. The files that every project has do not."""
    name = Path(str(one.get("name", ""))).name
    if name.rpartition(".")[2].lower() not in _ENDINGS and one.get("kind") not in _PAPER:
        return False
    return not (one.get("depth") and _COMMON.match(name))


# The pages of the sources, whole. A shared report may lead nowhere else: not to a file of GitHub, nor to a page kept by archive.org.
_PAGE = re.compile(
    r"https://(www\.virustotal\.com/gui/(file|url|domain)/[\w.-]{1,100}(/behavior)?|bazaar\.abuse\.ch/sample/[0-9a-f]{64}/?|urlscan\.io/result/[\w-]{36}/?"
    r"|(www\.)?filescan\.io/[\w/-]{1,120}|osv\.dev/(vulnerability/[\w-]{1,60}|list\?[\w=&-]{1,120})|www\.npmjs\.com/package/[\w@/.-]{1,120}"
    r"|pypi\.org/project/[\w.-]{1,100}/?|github\.com/[\w.-]{1,60}/[\w.-]{1,100}/?)"
)


def refused(case: Case) -> str:
    """Why this report stays on this computer, or nothing."""
    if not case.verdict or case.verdict.by != "claude":
        return case.say("the check is not finished", "la vérification n'est pas finie")
    return private(case)


def private(case: Case) -> str:
    """Why this thing belongs to one person, or nothing."""
    say, main = case.say, next(iter(case.items), {})
    if case.kind in ("setup", "folder"):
        return say("it speaks of a folder of this computer", "il parle d'un dossier de ce PC")
    if case.kind in _PAPER or (main and _personal(main | {"depth": 0})):
        return say("a document or a mail can hold private things, even in its name", "un document ou un mail peut contenir des choses privées, même dans son nom")  # fmt: skip
    given = case.kind in ("command", "url") or case.step(
        "address"
    )  # a link that gave a file has the kind of the file
    if given and privacy.HOLDS.search(case.target):
        return say("it holds a password or a private key", "il contient un mot de passe ou une clé privée")
    links = [link if "://" in link else f"https://{link}" for link in _ADDRESS.findall(case.target)] if given else []  # fmt: skip
    if any(sites.posted(link) for link in links):
        return say("whoever has this link can take the file that was posted on Discord", "quiconque a ce lien peut prendre le fichier posté sur Discord")  # fmt: skip
    if any(sites.read(link).private for link in links):
        return say("this link was made for one person", "ce lien a été fait pour une seule personne")
    return ""


def private_names(case: Case, shown: bool | None = None) -> list[str]:
    """The names that no public text may hold: everything of a private thing, and the documents that a public one carries."""
    if shown is None:
        shown = not private(case)
    if not shown:
        return [case.name, *(str(one.get("name", "")) for one in case.items)]
    return [str(one.get("name", "")) for one in case.items if one.get("depth") and _personal(one)]


def kept_back(case: Case, shown: bool | None = None) -> re.Pattern[str] | None:
    return privacy.hiding(tuple(private_names(case, shown)))


def cleaned(case: Case, named: bool = True) -> Case:
    """The same report without the person: no folder, no name of theirs, nothing of what this computer has or did."""
    say = case.say
    private = say("(document, name kept private)", "(document, nom gardé privé)")
    becomes: dict[str, str] = {}  # what a name becomes
    for number, one in enumerate(case.items, 1):
        name = str(one.get("name", ""))
        if name and _personal(one) and one.get("depth"):
            becomes[name] = private
        elif name and not named:
            becomes[name] = f"({number}){Path(name).suffix[:12]}"
    for name, shown in list(becomes.items()):  # a sentence often gives the last part of a path only
        becomes.setdefault(Path(name).name, shown)
        if not named:
            becomes.setdefault(Path(name).stem, shown.partition(".")[0])
    if not named:
        becomes.setdefault(case.name, "(1)")
        becomes.setdefault(Path(case.name).stem, "(1)")
    # Whoever made an archive chose these names. One that is an ordinary word is only a name before a colon.
    whole = [re.escape(name) + ("" if len(name) > 7 or "." in name else r"(?=\s?:)") for name in sorted(becomes, key=len, reverse=True) if name]  # fmt: skip
    names = re.compile(rf"(?<!\w)(?:{'|'.join(whole)})(?!\w)") if whole else None

    def clean(text: str, most: int = 400) -> str:
        if text in becomes:
            return becomes[text]
        text = privacy.addresses(privacy.secrets(text))
        return exits.cover(
            privacy.anonymous(names.sub(lambda one: becomes[one[0]], text) if names else text)
        )[:most]

    name = case.name if named else say("(name kept private)", "(nom non communiqué)")
    if case.kind == "url":
        name = urlsplit(case.target).hostname or case.name
    out = Case(Path(), "", case.kind, case.lang, clean(name, 120), started=_day(case.started), finished=_day(case.started))  # fmt: skip
    theirs = say("The answer is on its page", "La réponse est sur sa page")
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


# As a text, for GitHub, a forum or a message


_MARKS = re.compile(r"([\\`*_{}\[\]<>()#+!|~-])")


def _plain(text: str) -> str:
    """Words that come from a stranger: no picture, no tag, nobody called by their name, no address that can be pressed."""
    text = " ".join(text.split()).replace("://", "[:]//")
    text = re.sub(r"(?i)www\.", "www[.]", text)
    return _MARKS.sub(r"\\\1", text.replace("&", "&amp;")).replace("@", "(at)")


def markdown(public: Case) -> str:
    """The same report as the page, in the way that GitHub writes. `public`: what `cleaned` gives."""
    told, say = public.as_dict(), public.say
    colon, verdict, own = say(": ", " : "), public.verdict or Verdict("check"), told["malware"]
    answer = say(*learning.ANSWERS[verdict.answer])
    main = public.items[0] if public.items else {}
    out = [f"# {answer}{colon}{_plain(public.name)}", "", _plain(verdict.reason), ""]
    out += [f"**{_plain(verdict.advice)}**", ""] if verdict.advice else []
    out += [f"- SHA-256{colon}`{main['sha256']}`"] if main.get("sha256") else []
    out += [f"- {say('Checked on', 'Vérifié le')} {datetime.fromtimestamp(public.started):{say('%Y-%m-%d', '%d/%m/%Y')}}, "
            f"[whatwillrun {__version__}](https://github.com/a12-shift/whatwillrun)", ""]  # fmt: skip

    def part(title: str, rows: list[str]) -> None:
        if rows:
            out.extend([f"## {title}", "", *rows, ""])

    if own:
        said = f"{own['said'][0].upper()}{own['said'][1:]}."
        part(say("Is it malware?", "Est-ce un malware ?"), [_plain(said), "", *(f"- {_plain(one['text'])}" + (f" ({_plain(one['by'])})" if one["by"] else "") for one in own["for"])])  # fmt: skip
    part(say("What will happen", "Ce qui va se passer"), [f"- {_plain(one['text'])} ({_plain(one['how'])})" for one in told["happens"]])  # fmt: skip
    part(say("What nobody could see", "Ce que personne n'a pu voir"), [f"- {_plain(one.text)}" for one in public.gaps[:12]])  # fmt: skip
    rows = [f"| {_plain(one.title)} | {_plain(one.result)} | {f'[{_plain(one.by)}]({one.link})' if one.link else _plain(one.by)} |"
            for one in public.steps if one.state in ("done", "unable") and one.result]  # fmt: skip
    part(say("The route", "La route"), [say("| Question | Answer | Source |", "| Question | Réponse | Source |"), "|---|---|---|", *rows] if rows else [])  # fmt: skip
    out += ["---", "", say("This report speaks of one precise content, on the day of the check, and says what was read in it. It judges neither its author nor another version.",
                           "Ce rapport parle d'un contenu précis, au jour de la vérification, et dit ce qui y a été lu. Il ne juge ni son auteur, ni une autre version."), ""]  # fmt: skip
    return "\n".join(out)


# What the person reads, then shares


_COPY = """document.getElementById('copy').onclick = e => { const t = document.getElementById('text'); t.select(); if (document.execCommand('copy')) e.target.textContent = e.target.dataset.done }"""


def prepare(case: Case, named: bool | None = None) -> Path | None:
    """Write the public version: a page to send, a text to post, and the page that shows them. None when it must stay here.

    `named`: whether the name of what was checked is told. None: as the person chose the last time.
    """
    if refused(case):
        return None
    case.named = named = (case.named if named is None else named) or case.kind in _OPEN
    from .report import page

    public = cleaned(case, named)
    say, text = public.say, markdown(public)
    write(case.folder / "shared.html", page(public, {"foot": foot(public)}))
    write(case.folder / "shared.md", text)
    first = (
        f'<section class="say"><h2>{say("Share this report", "Partager ce rapport")}</h2>'
        f'<p>{say("Below is all that others would see. The name of your Windows account, your folders and what this PC has were taken out. Read it first.", "Voici, plus bas, tout ce que les autres verraient. Le nom de votre session, vos dossiers et ce que contient ce PC ont été retirés. Relisez-le d’abord.")}{_name(public, named)}</p>'
        f'<ul class="ways"><li><b>{say("To one person", "À une personne")}</b> {say("Send them the file shared.html, beside this page. It opens without internet.", "Envoyez-lui le fichier shared.html, à côté de cette page. Il s’ouvre sans internet.")}</li>'
        f'<li><b>{say("To everybody", "À tout le monde")}</b> {say("Copy the text, then paste it in a Gist of your own GitHub account, a forum or a message. It is yours: you publish it, and you can remove it.", "Copiez le texte, puis collez-le dans un Gist de votre compte GitHub, un forum ou un message. Il est à vous : c’est vous qui le publiez, et vous pouvez le retirer.")}</li></ul>'
        f'<textarea id="text" readonly rows="6" aria-label="{say("Text of the report", "Texte du rapport")}">{html.escape(text)}</textarea>'
        f'<p class="ways"><button class="go" id="copy" type="button" data-done="{say("Copied", "Copié")}">{say("Copy the text", "Copier le texte")}</button> '
        f'<a class="go other" href="{GIST}" rel="noreferrer noopener" target="_blank">{say("Open a new Gist", "Ouvrir un nouveau Gist")}</a></p>'
        f'<p class="small">{say("A secret Gist is not private: anybody who has its address can read it.", "Un Gist « secret » n’est pas privé : toute personne qui a son adresse peut le lire.")}</p></section>'
    )  # fmt: skip
    place = case.folder / "publish.html"
    write(place, page(public, {"first": first, "foot": foot(public), "script": _COPY}))
    return place


def _name(public: Case, named: bool) -> str:
    if not named or public.kind in _OPEN:
        return ""
    return public.say(" The name of the file is shown: if it holds a name that you want to keep, ask Claude to hide it.",
                      " Le nom du fichier est montré : s’il contient un nom que vous voulez garder pour vous, demandez à Claude de le cacher.")  # fmt: skip


def foot(public: Case) -> str:
    """What a shared report says of itself. It speaks of a file, never of the person who made it."""
    say = public.say
    return (
        f'<p>{say("This report speaks of one precise content, on the day of the check, and says what was read in it. It judges neither its author nor another version.", "Ce rapport parle d’un contenu précis, au jour de la vérification, et dit ce qui y a été lu. Il ne juge ni son auteur, ni une autre version.")}</p>'
        f'<p>{say("Written by the person who shares it, with", "Écrit par la personne qui le partage, avec")} <a href="https://github.com/a12-shift/whatwillrun">whatwillrun</a>.</p>'
    )  # fmt: skip


def told(case: Case, named: bool = True) -> str:
    """For Claude, who says it to the person: what others would see, and what stays here."""
    public = cleaned(case, named)
    say = public.say
    return "\n".join([
        say("What others would see:", "Ce que les autres verraient :"),
        f"  {public.name}" + (f", SHA-256 {public.items[0]['sha256']}" if public.items and public.items[0]["sha256"] else ""),
        say(f"  the answer, {len(public.steps)} step(s), {len(public.findings)} finding(s), {len(public.items)} name(s) of files",
            f"  la réponse, {len(public.steps)} étape(s), {len(public.findings)} constat(s), {len(public.items)} nom(s) de fichiers"),
        say("What stays here: the name of their Windows account, their folders, the names of documents, their antivirus, where the file came from, their earlier checks. --no-name also hides the name of the file.",
            "Ce qui reste ici : le nom de la session, les dossiers, les noms de documents, l'antivirus, la provenance du fichier, les anciennes vérifications. --no-name cache aussi le nom du fichier."),
    ])  # fmt: skip
