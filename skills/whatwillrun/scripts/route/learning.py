"""What the earlier checks teach. Everything stays on this computer, and `share` only prepares a text for the person to send.

A lesson can make an answer stricter, never softer: who writes the thing that is checked could write the lesson too.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import platform
import re
import sys
import sysconfig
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
    from .unpack import Item

ORDER = ("nothing_found", "check", "stop")
SHARED = (
    Path(__file__).resolve().parent.parent.parent / "references" / "learned"
)  # rules that came with the tool
ISSUE = "https://github.com/a12-shift/whatwillrun/issues/new"
LONGEST = 20_000  # characters of a rule
ORDINARY = (400, 1_500)  # programs and scripts of this computer that a new rule must leave alone
ADDRESS = 7_000  # GitHub refuses a longer one
MEMORY = 5_000  # checks that are remembered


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


def recall(case: Case, items: Iterable[Item] = (), key: str = "") -> None:
    """Two steps of the route: was it already checked here, and does it look like something learned here?"""
    say = case.say
    case.same = key or same(case)
    step = case.plan("before", "known", say("Was it already checked here?", "Déjà vérifié ici ?"), say("My earlier checks", "Mes vérifications passées"))  # fmt: skip
    with case.working(step):
        _recall(case, step)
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
        step.result = say("no", "non")
        if named and case.kind not in ("url", "command"):
            step.result = say(f"no, but another one with the same name was, on {_day(case, named[-1])}: it is not the same content",
                              f"non, mais un autre du même nom l'a été le {_day(case, named[-1])} : le contenu a changé")  # fmt: skip
        return
    last = twins[-1]
    answer = last.get("corrected") or last["answer"]
    shown = {"stop": "STOP", "check": say("CHECK FIRST", "À VÉRIFIER"), "nothing_found": say("NOTHING FOUND", "RIEN TROUVÉ")}[answer]  # fmt: skip
    step.result = say(f"yes, on {_day(case, last)}: {shown}", f"oui, le {_day(case, last)} : {shown}")
    if last.get("corrected"):
        step.result += say(", corrected by hand", ", corrigé à la main")
    if answer != "stop":
        step.result += say(
            ". It counts for nothing in this answer", ". Cela ne compte pas dans cette réponse"
        )
        return
    exact = key.startswith(("sha256:", "text:"))
    case.find(PROOF if exact else SERIOUS, "memory", say(f"Already judged STOP here on {_day(case, last)}", f"Déjà jugé STOP ici le {_day(case, last)}")
              + ("" if exact else say(", its content may have changed", ", son contenu a pu changer")), step)  # fmt: skip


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
    """The same lesson met again counts once more: what comes back often is what deserves to be corrected."""
    known = lessons()
    key = f"{type}/{about}/{re.sub(r'[0-9]+', '0', clean(text, 80)).lower()}"
    found = next((one for one in known if one.get("key") == key), None)
    if not found:
        found = {"id": max((one["id"] for one in known), default=0) + 1, "key": key, "type": type, "about": about,
                 "text": clean(text), "why": clean(why), "seen": 0, "first": date.today().isoformat(), "from": []}  # fmt: skip
        known.append(found)
    place = str(case.folder)
    if place not in found["from"]:
        found["seen"] += 1
        found["from"] = [*found["from"], place][-10:]
    found |= {"last": date.today().isoformat(), "kind": case.kind, "why": clean(why) or found.get("why", "")}
    write(folder() / "lessons.json", json.dumps(known, ensure_ascii=False, indent=1))
    return int(found["id"])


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
        ):
            place.unlink(missing_ok=True)
        return True
    if what.isdigit():
        known = lessons()
        left = [one for one in known if one["id"] != int(what)]
        write(folder() / "lessons.json", json.dumps(left, ensure_ascii=False, indent=1))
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
    step.result = ", ".join(dict.fromkeys(names)) or say("no", "non")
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
        with open(place, "rb") as stream:
            return stream.read(20_000_000)
    except OSError:
        return b""


# What the person may send


def share(number: int, named: bool = False) -> tuple[str, str] | None:
    """The text of an issue and the address that opens it, already filled in. Nothing is sent from here."""
    lesson = next((one for one in lessons() if one["id"] == number), None)
    if not lesson:
        return None
    last = next((told for told in reversed(checks()) if told["folder"] in lesson.get("from", ())), {})
    key = str(last.get("same", ""))
    public = last.get("kind") in ("package", "repository")
    target = (
        f"{last.get('name', '?')} ({key})" if named or public else f"not told ({lesson.get('kind') or '?'})"
    )
    what = {
        "missed": "A serious sign that no step saw", "noise": "A sign that rings on something honest",
        "broken": "A step that failed", "wrong": "A wrong answer", "rule": "A rule learned after a check",
    }.get(lesson["type"], lesson["type"])  # fmt: skip
    given, _, wanted = (
        lesson["about"].partition(">") if lesson["type"] == "wrong" else (last.get("answer", "?"), "", "")
    )
    kept = rules().get(lesson["about"]) if lesson["type"] == "rule" else None
    rule = kept.read_text("utf-8") if kept else ""
    fields = {
        "command": target,
        "answer": f"{str(given).upper()}\n{what}: {lesson['text']}",
        "expected": "\n".join(filter(None, [wanted.upper(), lesson.get("why", ""), rule])),
        "version": f"{last.get('version', __version__)}, {platform.system()}, plugin",
        "lesson": f"{lesson['type']} / {lesson['about']} / seen {lesson['seen']} time(s) since {lesson.get('first', '?')}",
    }
    fields = {name: _anonymous(value) for name, value in fields.items()}
    title = _anonymous(f"{what}: {clean(lesson['text'], 60)}")
    text = "\n\n".join([title, *(f"{name}\n{value}" for name, value in fields.items() if value)])
    while True:
        address = f"{ISSUE}?{urlencode({'template': 'wrong-answer.yml', 'title': title} | {k: v for k, v in fields.items() if v})}"
        if len(address) <= ADDRESS:
            return text, address
        longest = max(fields, key=lambda name: len(fields[name]))
        fields[longest] = fields[longest][: len(fields[longest]) * 2 // 3] + " (...)"


def _anonymous(text: str) -> str:
    """Without the name of the person, their folders and the private part of an address."""
    for place in {str(Path.home()), str(Path.home()).replace("\\", "/")}:
        text = re.sub(re.escape(place), "~", text, flags=re.IGNORECASE)
    text = re.sub(r"(?i)([a-z]:[\\/]+users[\\/]+|/home/|/users/)[^\\/\s\"']+", r"\1someone", text)
    try:
        name = getpass.getuser()
    except (OSError, KeyError, ImportError):
        name = ""
    if len(name) > 2:
        text = re.sub(rf"(?i)\b{re.escape(name)}\b", "someone", text)

    def shorter(match: re.Match[str]) -> str:
        parts = urlsplit(match[0])
        return f"{parts.scheme}://{parts.hostname or ''}{parts.path}" + ("?..." if parts.query else "")

    return re.sub(r"https?://[^\s\"'<>)]+", shorter, text)
