"""What the earlier checks teach. Everything stays on this computer, and `share` only prepares a text for the person to send.

A lesson can make an answer stricter, never softer: who writes the thing that is checked could write the lesson too.
"""

from __future__ import annotations

import getpass
import hashlib
import html
import json
import os
import platform
import re
import sys
import sysconfig
import textwrap
import time
import unicodedata
from collections.abc import Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode, urlsplit

from whatwillrun import __version__

from . import sites
from .case import FAILED, NOTE, PROOF, SERIOUS, Case, Finding, Step, home, tidy, write

if TYPE_CHECKING:
    from whatwillrun.fetch import Fetcher

    from .unpack import Item

ORDER = ("nothing_found", "check", "stop")
SHARED = (
    Path(__file__).resolve().parent.parent.parent / "references" / "learned"
)  # rules that came with the tool
ISSUE = "https://github.com/a12-shift/whatwillrun/issues/new"
LONGEST = 20_000  # characters of a rule
BIGGEST = 300_000_000  # bytes of a file, the same as unpack.READ
ORDINARY = (400, 1_500)  # programs and scripts of this computer that a new rule must leave alone
ADDRESS = 7_000  # GitHub refuses a longer one
OFTEN = 3  # different things that taught the same lesson, before it is worth a ticket
WORDINGS = 8  # other ways to say one lesson, which help to recognise the next one
MEMORY = 5_000  # checks that are remembered
# The reports that people chose to publish, read by a person before they are there. The whole list is downloaded, then
# searched on this computer: the site never learns what is being checked.
KNOWN = "https://21a.fr/whatwillrun/known.json"
PUBLISHED = "https://21a.fr/whatwillrun/r/"
FRESH = 6 * 3600  # seconds


def folder() -> Path:
    return home() / "learned"


def clean(text: object, most: int = 200) -> str:
    """One short line. What is remembered often quotes what was checked, and will be read again by Claude."""
    shown = "".join(one if one.isprintable() else " " for one in str(text))
    shown = re.sub("[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]", "", shown)
    return re.sub(r"\s+", " ", shown).strip()[:most]


# The earlier checks


def same(case: Case) -> str:
    """What tells that two checks are about the same thing. Empty when nothing sure does."""
    if case.kind in ("package", "repository"):
        return f"{case.kind}:{case.target.lower()}"
    if case.kind == "command":
        return f"text:{hashlib.sha256(' '.join(case.target.split()).encode()).hexdigest()}"
    first = next(iter(case.items), {})
    return f"sha256:{first['sha256']}" if first.get("sha256") else ""


def same_site(address: sites.Address, famous: bool) -> str:
    """One trap has many addresses on its own site. On a site that everybody uses, only this very page counts."""
    if address.site and not address.platform and not famous:
        return f"site:{address.site}"
    parts = urlsplit(address.url)
    return f"address:{address.host}{parts.path.rstrip('/')}"


def checks() -> list[dict[str, Any]]:
    """The finished checks, the oldest first, with what the person corrected."""
    found: dict[str, dict[str, Any]] = {}
    try:
        lines = (folder() / "checks.jsonl").read_text("utf-8").splitlines()
    except OSError:
        return []
    for line in lines:
        try:
            told = json.loads(line)
            place = str(told["folder"])
            if "corrected" in told and place in found and told["corrected"] in ORDER:
                found[place] |= {"corrected": told["corrected"], "why": clean(told.get("why", ""))}
            elif told.get("answer") in ORDER:
                found.pop(place, None)
                found[place] = told
        except (ValueError, KeyError, TypeError):
            continue  # a damaged line teaches nothing
    return list(found.values())[-MEMORY:]


def _add(told: dict[str, Any]) -> None:
    folder().mkdir(parents=True, exist_ok=True)
    with open(folder() / "checks.jsonl", "a", encoding="utf-8") as output:
        output.write(json.dumps(told, ensure_ascii=False) + "\n")


def shared(web: Fetcher | None) -> list[dict[str, str]] | None:
    """The published reports, one line for each: what it is about, the answer, the day. None: the list did not answer."""
    place = home() / "lists" / "known.json"
    if web and (not place.is_file() or time.time() - place.stat().st_mtime > FRESH):
        page = web.get(KNOWN)
        if not page.error and page.complete and page.data[:1] == b"{":
            place.parent.mkdir(parents=True, exist_ok=True)
            place.write_bytes(page.data)
    try:
        rows = json.loads(place.read_text("utf-8"))["reports"]
        return [
            {"about": str(about), "answer": str(answer), "when": str(when)[:10], "id": str(id)}
            for about, answer, when, id, *_ in rows
            if answer in ORDER and re.fullmatch(r"[0-9a-f]{16}", str(id))
        ]
    except (OSError, ValueError, KeyError, TypeError):
        return None


def about(key: str) -> str:
    """What a published report is about, in 16 letters that do not give its name away."""
    return hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:16] if key else ""


def recall(case: Case, items: Iterable[Item] = (), key: str = "", web: Fetcher | None = None) -> None:
    """Two steps of the route: was it already checked, here or by others, and does it look like something learned here?"""
    say = case.say
    case.same = key or same(case)
    step = case.plan("before", "known", say("Has somebody already checked it with whatwillrun?", "Quelqu'un l'a-t-il déjà vérifié avec whatwillrun ?"),
                     say("Your checks on this PC, and the reports published on 21a.fr", "Vos vérifications sur ce PC, et les rapports publiés sur 21a.fr"))  # fmt: skip
    with case.working(step):
        _recall(case, step)
        _others(case, step, shared(web))
    known = rules()
    if known:
        step = case.plan("learned", "known", say("Does it look like what earlier checks taught?", "Ressemble-t-il à ce que d'autres vérifications ont appris ?"),
                         tidy(say(f"{len(known)} learned rule(s)", f"{len(known)} règle(s) apprise(s)"), case.lang))  # fmt: skip
        with case.working(step):
            _compare(case, step, known, items)


def _recall(case: Case, step: Step) -> None:
    say, key = case.say, case.same
    earlier = [told for told in checks() if told["folder"] != str(case.folder)]
    twins = [told for told in earlier if key and told.get("same") == key]
    if not twins:
        named = [
            told for told in earlier if told.get("name") == clean(case.name) and told.get("kind") == case.kind
        ]
        step.result = say(
            f"You: no, in {len(earlier)} earlier check(s) on this PC",
            f"Vous : non, en {len(earlier)} vérification(s) déjà faite(s) sur ce PC",
        )
        if not earlier:
            step.result = say(
                "You: not yet, this is your first check on this PC",
                "Vous : pas encore, c'est votre première vérification sur ce PC",
            )
        if named and case.kind not in ("url", "command"):
            step.result = say(f"You: another file of the same name, on {_day(case, named[-1])}. It is not the same content",
                              f"Vous : un autre fichier du même nom, le {_day(case, named[-1])}. Ce n'est pas le même contenu")  # fmt: skip
        return
    last = twins[-1]
    answer = last.get("corrected") or last["answer"]
    shown = {"stop": "STOP", "check": say("CHECK FIRST", "À VÉRIFIER"), "nothing_found": say("NOTHING FOUND", "RIEN TROUVÉ")}[answer]  # fmt: skip
    step.result = say(
        f"You: yes, on {_day(case, last)}, {shown}", f"Vous : oui, le {_day(case, last)}, {shown}"
    )
    if last.get("corrected"):
        step.result += say(", corrected by hand", ", corrigé à la main")
    if answer != "stop":
        step.result += say(
            ". I check everything again, without relying on it", ". Je revérifie tout, sans m'y fier"
        )
        return
    exact = key.startswith(("sha256:", "text:"))
    case.find(PROOF if exact else SERIOUS, "memory", say(f"Already judged STOP here on {_day(case, last)}", f"Déjà jugé STOP ici le {_day(case, last)}")
              + ("" if exact else say(", its content may have changed", ", son contenu a pu changer")), step)  # fmt: skip


def _others(case: Case, step: Step, known: list[dict[str, str]] | None) -> None:
    """What other people published. A good answer never counts, because anybody can publish one."""
    say, own = case.say, about(case.same)
    if known is None:
        step.result += say(". Others: the list of published reports did not answer", ". Les autres : la liste des rapports publiés n'a pas répondu")  # fmt: skip
        return
    met = [one for one in known if own and one["about"] == own]
    if not met:
        step.result += say(". Others: nobody has published a report about it", ". Les autres : personne n'a publié de rapport dessus")  # fmt: skip
        return
    last = max(met, key=lambda one: (ORDER.index(one["answer"]), one["when"]))
    shown = say(*_ANSWERS[last["answer"]])
    step.link = f"{PUBLISHED}{last['id']}/"
    step.result += say(f". Others: a report published on {_day(case, last)}, {shown}", f". Les autres : un rapport publié le {_day(case, last)}, {shown}")  # fmt: skip
    if last["answer"] == "stop":
        case.find(SERIOUS, "memory", say(f"A report published on {_day(case, last)} says STOP for this very thing", f"Un rapport publié le {_day(case, last)} dit STOP pour cette même chose"), step)  # fmt: skip
    else:
        step.result += say(
            ". I check everything again, without relying on it", ". Je revérifie tout, sans m'y fier"
        )


def _day(case: Case, told: dict[str, Any]) -> str:
    try:
        day = date.fromisoformat(str(told.get("when", ""))[:10])
    except ValueError:
        return "?"
    return f"{day:%d/%m/%Y}" if case.lang == "fr" else f"{day:%Y-%m-%d}"


# The lessons


def lessons() -> list[dict[str, Any]]:
    try:
        told = json.loads((folder() / "lessons.json").read_text("utf-8"))
        return [one for one in told if isinstance(one, dict) and {"id", "type", "text", "seen"} <= set(one)]
    except (OSError, ValueError, TypeError):
        return []


def _note(case: Case, type: str, about: str, text: str, why: str = "") -> int:
    """The same lesson met again counts once more: what comes back often is what deserves to be corrected.

    It counts the things that taught it. The same file checked three times is one thing, a step that fails is not.
    """
    known = lessons()
    key = f"{type}/{about}/{re.sub(r'[0-9]+', '0', clean(text, 80)).lower()}"
    found = next((one for one in known if one.get("key") == key), None)
    if not found and type == "missed":  # Claude wrote it, and never writes a sentence twice in the same way
        found = next((one for one in known if one["type"] == type and closeness(one, text) >= 0.5), None)
        if found:
            _also(found, clean(text))
    if not found:
        found = {"id": max((one["id"] for one in known), default=0) + 1, "key": key, "type": type, "about": about,
                 "text": clean(text), "why": clean(why), "seen": 0, "first": date.today().isoformat(), "from": []}  # fmt: skip
        known.append(found)
    place = str(case.folder)
    if place not in found["from"]:
        found["things"] = list(
            dict.fromkeys([*_things(found), _thing(case.same if type != "broken" and case.same else place)])
        )
        found["from"] = [*found["from"], place][-10:]
        found["seen"] = len(found["things"])
    found |= {
        "last": date.today().isoformat(),
        "kind": case.kind,
        "lang": case.lang,
        "why": clean(why) or found.get("why", ""),
    }
    _keep(known)
    return int(found["id"])


def _keep(known: list[dict[str, Any]]) -> None:
    write(folder() / "lessons.json", json.dumps(known, ensure_ascii=False, indent=1))


def _thing(name: str) -> str:
    return hashlib.sha256(name.encode("utf-8", "replace")).hexdigest()[:12]


def _things(lesson: dict[str, Any]) -> list[str]:
    """Version 0.4.1 only kept the folders."""
    return lesson.get("things") or [_thing(place) for place in lesson.get("from", ())]


def _also(lesson: dict[str, Any], *texts: str) -> None:
    kept = dict.fromkeys([*lesson.get("also", ()), *texts])
    lesson["also"] = [text for text in kept if text != lesson["text"]][-WORDINGS:]


# The same lesson in other words

_EMPTY = frozenset(re.findall(r"\w+", "avec avant apres aussi autre cette comme dans depuis elle entre leur leurs mais meme pour puis quand sans "
                   "sont sous tout tous toute vers votre vous also another before from have into that them then there these this "
                   "were when which with your"))  # fmt: skip
_NOT = re.compile(r"\b(aucune?|pas|jamais|rien|sans|no|not|never|nothing|without|cannot)\b")


def _roots(text: str) -> frozenset[str]:
    """The words that carry the meaning, without accents and without their endings."""
    bare = "".join(
        one for one in unicodedata.normalize("NFD", text.lower()) if not unicodedata.combining(one)
    )
    return frozenset(word[:4] for word in re.findall(r"[a-z0-9]{4,}", bare) if word not in _EMPTY)


def closeness(lesson: dict[str, Any], text: str) -> float:
    """From 0 to 1, with the closest of the ways in which this lesson was already said."""
    mine, best = _roots(text), 0.0
    for said in (lesson["text"], *lesson.get("also", ())):
        his = _roots(said)
        if len(mine & his) >= 3 and bool(_NOT.search(text.lower())) == bool(_NOT.search(said.lower())):
            best = max(best, len(mine & his) / len(mine | his))
    return best


def candidates(case: Case, most: int = 5) -> list[tuple[dict[str, Any], list[dict[str, Any]]]]:
    """What Claude found in this check, with the earlier lessons that may be the same trap in other words."""
    place, known = str(case.folder), [one for one in lessons() if one["type"] == "missed"]
    earlier = [one for one in known if place not in one["from"]]
    told = []
    for lesson in known:
        if lesson["from"] == [place]:
            near = sorted(
                earlier, key=lambda one: (-closeness(one, lesson["text"]), -one["seen"], -one["id"])
            )
            told.append((lesson, near[:most]))
    return [one for one in told if one[1]]


def merge(number: int, into: int) -> dict[str, Any] | None:
    """Two lessons are one: the oldest stays, with both ways to say it. Nothing when they cannot go together."""
    known = lessons()
    pair = sorted((one for one in known if one["id"] in (number, into)), key=lambda one: one["id"])
    if len(pair) != 2 or pair[0]["type"] != pair[1]["type"] or pair[0]["type"] == "rule":
        return None
    kept, gone = pair
    _also(kept, gone["text"], *gone.get("also", ()))
    kept["things"] = list(dict.fromkeys([*_things(kept), *_things(gone)]))
    kept["from"] = list(dict.fromkeys([*kept["from"], *gone["from"]]))[-10:]
    kept |= {"seen": len(kept["things"]), "last": max(str(kept.get("last", "")), str(gone.get("last", ""))),
             "why": kept.get("why") or gone.get("why", ""), "offered": kept.get("offered") or gone.get("offered", "")}  # fmt: skip
    known.remove(gone)
    _keep(known)
    return kept


def remember(case: Case) -> list[int]:
    """At the end of a check. Returns the lessons that it gives:

    missed  Claude found by hand a serious sign that no step had seen
    noise   a sign that Claude had to explain away: a rule that rings on honest things
    broken  a step that crashed or got no answer
    """
    if not case.verdict:
        return []
    _add({"when": date.today().isoformat(), "folder": str(case.folder), "kind": case.kind, "name": clean(case.name),
          "same": case.same, "answer": case.verdict.answer, "version": __version__})  # fmt: skip
    steps = {step.id: step for step in case.steps}
    given = []
    for found in case.findings:
        if found.nature:
            continue  # what a tool does to the computer is no mistake of the rules
        step = steps.get(found.step)
        if found.weight != NOTE and step and step.by == "Claude":
            given.append(_note(case, "missed", found.family, found.text))
        elif found.weight == SERIOUS and found.explained:
            given.append(
                _note(case, "noise", f"{found.step}/{found.family}", _rule_of(found), found.explained)
            )
    for step in case.steps:
        if step.state == FAILED:
            given.append(_note(case, "broken", step.id, f"{step.by}: {step.result}"))
    return list(dict.fromkeys(given))


def _rule_of(found: Finding) -> str:
    """For YARA, the name of the rule is enough: the rest is its description."""
    return re.split(r" ?: ", found.text)[0] if found.family in ("yara", "learned") else found.text


def correct(case: Case, answer: str, why: str) -> int:
    """The person says that the answer was wrong. The next check of the same thing takes it into account."""
    _add({"folder": str(case.folder), "corrected": answer, "why": clean(why)})
    given = case.verdict.answer if case.verdict else "?"
    return _note(case, "wrong", f"{given}>{answer}", why or f"{given} should be {answer}")


def forget(what: str) -> bool:
    """A lesson by its number, a rule by its name, or everything."""
    if what == "all":
        for place in (
            folder() / "checks.jsonl",
            folder() / "lessons.json",
            *(folder() / "rules").glob("*.yar"),
            *folder().glob("ticket-*.html"),
        ):
            place.unlink(missing_ok=True)
        return True
    if what.isdigit():
        known = lessons()
        left = [one for one in known if one["id"] != int(what)]
        _keep(left)
        _page(int(what)).unlink(missing_ok=True)
        return len(left) < len(known)
    place = folder() / "rules" / f"{what}.yar"
    if not re.fullmatch(r"\w+", what) or not place.is_file():
        return False
    place.unlink()
    return True


# The rules


def rules() -> dict[str, Path]:
    """YARA rules written after a check, here or by others. A rule only recognises: it can neither act nor excuse."""
    return {
        place.stem: place for source in (SHARED, folder() / "rules") for place in sorted(source.glob("*.yar"))
    }


def _compare(case: Case, step: Step, known: dict[str, Path], items: Iterable[Item]) -> None:
    say, names = case.say, []
    compiled, broken = _compile(known)
    for name in broken:
        case.gap(
            say(f"The learned rule {name} cannot be read", f"La règle apprise {name} est illisible"), step
        )
    for name, data in _seen(case, items):
        met = _scan(compiled, data)
        if met is None:
            case.gap(say(f"{name}: too slow to compare", f"{name} : comparaison trop lente"), step, name)
        for rule, told in met or ():
            names.append(rule)
            case.find(NOTE if told.get("weight") == "note" else SERIOUS, "learned",
                      f"{rule}{' : ' if case.lang == 'fr' else ': '}{clean(told.get('description', ''), 140)}", step, name)  # fmt: skip
    step.result = ", ".join(dict.fromkeys(names)) or say(
        "no: none of them recognises it", "non : aucune ne le reconnaît"
    )
    case.good(step)


def _compile(known: dict[str, Path]) -> tuple[Any, list[str]]:
    import yara_x

    compiler, broken = yara_x.Compiler(), []
    for name, place in known.items():
        try:
            compiler.add_source(place.read_text("utf-8"))
        except (OSError, UnicodeError, yara_x.CompileError):
            broken.append(name)
    return compiler.build(), broken


def _scan(compiled: Any, data: bytes) -> list[tuple[str, dict[str, Any]]] | None:
    """The rules that recognise it, or None when it took too long."""
    import yara_x

    scanner = yara_x.Scanner(compiled)
    scanner.set_timeout(20)
    try:
        return [(rule.identifier, dict(rule.metadata)) for rule in scanner.scan(data).matching_rules]
    except yara_x.TimeoutError:
        return None


def _seen(case: Case, items: Iterable[Item]) -> Iterator[tuple[str, bytes]]:
    """The files of the check, and the pages and scripts that it fetched."""
    for item in items:
        if item.path and item.size and Path(item.path).is_file():
            yield item.name, item.data
    for place in sorted((case.folder / "evidence").glob("*.txt")):
        if re.match(r"(page\.html|script-\d+|macros-\d+|shortcut-\d+|code-\d+\.cs)\.txt$", place.name):
            yield place.name, place.read_bytes()


def learn(case: Case, text: str, sample: Path | None = None) -> tuple[str, str]:
    """Keep a rule written after this check. Returns its name, or what is wrong with it.

    It must recognise what taught it, and none of the ordinary programs and scripts of this computer.
    """
    import yara_x

    heads = re.findall(r"(?m)^\s*((?:private\s+|global\s+)*)rule\s+(\w+)", text)
    if len(heads) != 1 or heads[0][0]:
        return "", "Give one plain rule at a time."
    if len(text) > LONGEST or re.search(r"(?m)^\s*(include|import)\b", text):
        return "", f"A rule fits in {LONGEST} characters, without include and without import."
    name = heads[0][1]
    if not re.search(r"\bdescription\s*=\s*\"[^\"]{10,}\"", text):
        return "", 'Say in its meta what it recognises: description = "..."'
    compiler = yara_x.Compiler()
    try:
        compiler.add_source(text)
    except yara_x.CompileError as error:
        return "", str(error)
    compiled = compiler.build()
    if not any(_scan(compiled, data) for _, data in _samples(case, sample)):
        return (
            "",
            "It does not recognise what taught it. Learn before the verdict, or give the file with --sample.",
        )
    places = list(ordinary())
    with ThreadPoolExecutor(4) as pool:
        met = list(pool.map(lambda place: _scan(compiled, _read(place)) != [], places))
    rings = [place for place, rang in zip(places, met, strict=True) if rang]
    if rings:
        return (
            "",
            f"Too broad: it also rings on {len(rings)} ordinary file(s) of this computer, such as {', '.join(map(str, rings[:3]))}.",
        )
    write(folder() / "rules" / f"{name}.yar", text.strip() + "\n")
    _note(case, "rule", name, re.search(r'description\s*=\s*"([^"]+)"', text)[1])  # type: ignore[index]
    return name, ""


def _samples(case: Case, sample: Path | None) -> Iterator[tuple[str, bytes]]:
    if sample:
        yield sample.name, _read(sample)
        return
    roots = [case.folder / "files"]
    if case.kind not in ("command", "package", "repository", "url"):
        given = Path(case.target)
        if given.is_file():
            yield case.name, _read(given)
        roots.append(given)
    for root in roots:
        for place in root.rglob("*") if root.is_dir() else ():
            if place.is_file() and not place.is_symlink() and ".git" not in place.parts:
                yield place.name, _read(place)
    yield from _seen(case, ())


def ordinary() -> Iterator[Path]:
    """Programs of the system and scripts of Python: nobody wants an alarm on them."""
    programs, scripts = ORDINARY
    system = Path("C:/Windows/System32") if sys.platform == "win32" else Path("/usr/bin")
    found = (
        place for place in sorted(system.iterdir()) if place.suffix.lower() in ("", ".exe", ".dll", ".vbs")
    )
    yield from _some(found, programs)
    yield from _some(sorted((system / "WindowsPowerShell").rglob("*.ps*1")), programs)
    yield from _some(sorted(Path(sysconfig.get_paths()["stdlib"]).rglob("*.py")), scripts)


def _some(places: Iterable[Path], most: int) -> Iterator[Path]:
    kept = [place for place in places if place.is_file()]
    yield from kept[:: max(1, len(kept) // most)][:most]


def _read(place: Path) -> bytes:
    try:
        with open(
            place, "rb"
        ) as stream:  # as much as a check reads: what taught a rule can be at the end of a big program
            return stream.read(min(BIGGEST, os.fstat(stream.fileno()).st_size))
    except OSError:
        return b""


def fingerprint(place: Path) -> str:
    return hashlib.sha256(_read(place)).hexdigest()


# What the person may send

# Why it is worth a ticket: for the panel, then the first line of the ticket. The first ones are the most useful.
_WORTH = {
    "wrong": (("You corrected this answer", "Vous avez corrigé cette réponse"),
              ("The tool gave a wrong answer", "L'outil a donné une mauvaise réponse")),
    "rule": (("This trap was not known yet", "Ce piège n'était pas encore connu"),
             ("A rule that recognises a new trap", "Une règle qui reconnaît un nouveau piège")),
    "missed": (("The tool missed this trap again", "L'outil a encore raté ce piège"),
               ("The tool missed this trap", "L'outil n'a pas vu ce piège")),
    "noise": (("The same false alarm came back", "La même fausse alerte est revenue"),
              ("A false alarm", "Une fausse alerte")),
    "broken": (("The same step failed again", "La même étape est encore tombée en panne"),
               ("A step that fails", "Une étape en panne")),
}  # fmt: skip
_OFFER = (
    "The ticket is already written, without your name or your folders. You read it on GitHub, where it will be public, and press Create. "
    "Once corrected, it serves everybody.",
    "Le ticket est déjà écrit, sans votre nom ni vos dossiers. Vous le relisez sur GitHub, où il sera public, et vous appuyez sur Create. "
    "Une fois corrigé, tout le monde en profite.",
)
_ANSWERS = {"stop": ("STOP", "STOP"), "check": ("CHECK FIRST", "À VÉRIFIER"), "nothing_found": ("NOTHING FOUND", "RIEN TROUVÉ")}  # fmt: skip


def offer(case: Case) -> dict[str, Any] | None:
    """The one lesson of this check that is worth a ticket. Each lesson is offered once, whatever the person says."""
    known, order = lessons(), list(_WORTH)
    worth = [one for one in known if str(case.folder) in one["from"] and one["type"] in _WORTH and not one.get("offered")
             and (one["type"] in ("wrong", "rule") or one["seen"] >= OFTEN)]  # fmt: skip
    if not worth or case.offer:
        return None
    best = min(worth, key=lambda one: (order.index(one["type"]), -one["seen"]))
    best["offered"] = date.today().isoformat()
    _keep(known)
    page = ticket(best["id"])
    title = case.say(*_WORTH[best["type"]][0])
    case.offer = {"id": best["id"], "title": title, "text": case.say(*_OFFER), "page": str(page)}
    case.save()
    return best


def share(number: int, named: bool = False, sentence: str = "") -> tuple[str, str] | None:
    """The text of the ticket and the address that opens it, already filled in. Nothing is sent from here."""
    from .rules import kind_name

    known = lessons()
    lesson = next((one for one in known if one["id"] == number), None)
    if not lesson:
        return None
    if sentence:  # kept for the button of the panel, and for the next time
        lesson["short"] = clean(sentence)
        _keep(known)
    last = next((told for told in reversed(checks()) if told["folder"] in lesson.get("from", ())), {})
    lang = lesson.get("lang", "en")
    french = lang == "fr"

    def say(english: str, french_words: str) -> str:
        return french_words if french else english

    key, kind = str(last.get("same", "")), str(last.get("kind") or lesson.get("kind") or "")
    if named or kind in ("package", "repository"):
        target = f"{last.get('name', '?')} ({key})"
    else:
        target = f"{kind_name(kind, lang)} {say('(name kept private)', '(nom non communiqué)')}"
    given, _, wanted = (
        lesson["about"].partition(">") if lesson["type"] == "wrong" else (last.get("answer", ""), "", "")
    )
    kept = rules().get(lesson["about"]) if lesson["type"] == "rule" else None
    colon = say(": ", " : ")
    head = say(*_WORTH.get(lesson["type"], _WORTH["missed"])[1])
    what = lesson.get("short") or lesson["text"]
    seen = say(f"{lesson['seen']} different things", f"{lesson['seen']} choses différentes")
    rows = [
        (say("Checked", "Vérifié"), target),
        (
            say("Answer given", "Réponse donnée")
            if wanted
            else say("Answer once Claude had read it", "Réponse après lecture par Claude"),
            _named(given, french),
        ),
        (say("Expected answer", "Réponse attendue"), _named(wanted, french)),
        (say("Why", "Pourquoi"), lesson.get("why", "") if lesson.get("why") != what else ""),
        (say("Met in", "Rencontré dans"), seen if lesson["seen"] > 1 else ""),
        (say("Rule", "Règle"), f"\n{kept.read_text('utf-8').strip()}" if kept else ""),
    ]
    about = f"whatwillrun {last.get('version', __version__)}, {platform.system()}, {lesson['type']}/{lesson['about']}"
    text = "\n".join(
        [f"{head}{colon}{what}", "", *(f"{name}{colon}{told}" for name, told in rows if told), "", about]
    )
    hidden = "" if named or kind in ("package", "repository", "url", "command") else str(last.get("name", ""))
    text = anonymous(text, hidden)
    title = textwrap.shorten(text.splitlines()[0], 90, placeholder="…")
    while True:
        address = f"{ISSUE}?{urlencode({'template': 'lesson.yml', 'title': title, 'ticket': text})}"
        if len(address) <= ADDRESS:
            return text, address
        text = f"{text[: len(text) * 2 // 3]} (...)\n\n{about}"


def _named(answer: str, french: bool) -> str:
    return _ANSWERS[answer][french] if answer in _ANSWERS else ""


def _page(number: int) -> Path:
    return folder() / f"ticket-{number}.html"


def ticket(number: int, named: bool = False, sentence: str = "") -> Path | None:
    """A page that leads to GitHub: the address is too long for the systems that open one, or to be copied."""
    told = share(number, named, sentence)
    if not told:
        return None
    text, address = html.escape(told[0]), html.escape(told[1])
    write(
        _page(number),
        '<!doctype html>\n<html><head><meta charset="utf-8"><meta name="referrer" content="no-referrer">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'">'
        f'<meta http-equiv="refresh" content="0;url={address}"><title>whatwillrun</title></head>'
        f'<body><p><a href="{address}">GitHub</a></p><pre>{text}</pre></body></html>\n',
    )
    return _page(number)


def anonymous(text: str, hidden: str = "") -> str:
    """Without the name of the person, their folders, the name of their file and the private part of an address."""
    if len(hidden) > 3:
        text = re.sub(re.escape(hidden), "(...)", text, flags=re.IGNORECASE)
    for place in {str(Path.home()), str(Path.home()).replace("\\", "/")}:
        text = re.sub(re.escape(place), "~", text, flags=re.IGNORECASE)
    # A name can hold a space: up to the next folder when there is one, or else up to the next space.
    text = re.sub(
        r"(?i)([a-z]:[\\/]+users[\\/]+|/home/|/users/)(?:[^\\/\"'<>|\r\n]{1,60}(?=[\\/])|[^\\/\s\"']+)",
        r"\1someone",
        text,
    )
    # Another disk, or a folder shared by another computer: only the last name says something of the thing.
    text = re.sub(
        r"(?i)(?<![\w/])(?:[a-z]:[\\/]+|~[\\/]+|\\\\+[\w.$-]+\\+)(?:[^\\/:*?\"'<>|\r\n]{1,120}[\\/]+)+(?=[^\\/\s\"'])",
        _placed,
        text,
    )
    try:
        name = getpass.getuser()
    except (OSError, KeyError, ImportError):
        name = ""
    for own in {name, Path.home().name, os.environ.get("COMPUTERNAME", "")}:
        if len(own) > 2:  # CV_marie.zip and marie2026.zip hold it too
            text = re.sub(rf"(?i)(?<![^\W\d_]){re.escape(own)}(?![^\W\d_])", "someone", text)
    text = re.sub(r"(?<![\w.+/@-])[\w.+-]{1,64}@[\w-]+(\.[\w-]+)*\.[a-z]{2,}\b", "(...)@(...)", text)

    def shorter(match: re.Match[str]) -> str:
        try:
            parts = urlsplit(match[0])
            host = parts.hostname or ""
            private = sites.read(f"{parts.scheme}://{host}{parts.path}").private
        except ValueError:
            return "https://(...)"
        if private:
            return f"{parts.scheme}://{host}/(...)"
        return f"{parts.scheme}://{host}{parts.path}" + ("?..." if parts.query else "")

    return re.sub(r"https?://[^\s\"'<>)]+", shorter, text)


# Folders that every PC has: they say where the thing goes, and nothing of the person.
_COMMON = re.compile(
    r"(?i)^([a-z]:[\\/]+(windows|program files( \(x86\))?|programdata)[\\/]|(~|[a-z]:[\\/]+users[\\/]+[^\\/]+)[\\/]+appdata[\\/])"
)
_HOME = re.compile(r"(?i)^(~|[a-z]:[\\/]+users[\\/]+[^\\/]+)[\\/]+")


def _placed(match: re.Match[str]) -> str:
    if _COMMON.match(match[0]):
        return match[0]
    own = _HOME.match(match[0])
    if own:
        return own[0] + ("" if own[0] == match[0] else "(...)\\")
    return "(...)\\"
