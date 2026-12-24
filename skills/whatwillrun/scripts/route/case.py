"""One check: its route, what each step found, and the small file that the panel reads to show it live."""

from __future__ import annotations

import json
import os
import re
import threading
import time
import traceback
import unicodedata
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .traces import mask

# The order of the route. The four last ones are the first route, which prepares the computer (setup.py).
STAGES = ("identify", "open", "known", "read", "origin", "judge", "computer", "install", "sources", "ready")
WAITING, RUNNING, DONE, SKIPPED, FAILED, YOURS = "waiting", "running", "done", "skipped", "failed", "yours"
UNABLE = (
    "unable"  # it should have looked and could not, which says nothing. Skipped: there was nothing to look at
)
# The color of an answer. "good" means one thing: this step looked for something bad and met none. Never "safe".
GOOD, PLAIN, ODD, BAD = "good", "plain", "odd", "bad"
_WORSE = (GOOD, PLAIN, ODD, BAD)
PROOF, SERIOUS, NOTE = "proof", "serious", "note"
# What surrounds the thing: a site of some days, a name just bought. It asks for care and shows no harm, so it never
# adds up with a sign to give STOP.
CONTEXT = "context"


def home() -> Path:
    told = os.environ.get("WHATWILLRUN_HOME")
    return Path(told).expanduser() if told else Path.home() / ".whatwillrun"


@dataclass
class Step:
    id: str
    stage: str
    title: str  # the question this step answers
    by: str  # the tool or the source that answers it
    item: str = ""  # the file or the address that is looked at
    state: str = WAITING
    result: str = ""
    tone: str = PLAIN
    link: str = ""  # where a person can see the same answer
    seconds: float = 0.0
    evidence: str = ""  # the raw answer, in the folder of the case


@dataclass
class Finding:
    weight: str  # proof, serious or note
    family: str  # two serious findings count together only when their families differ
    text: str
    step: str = ""
    item: str = ""
    link: str = ""  # who says it: the author of a rule, the page of a register
    explained: str = ""  # why it is normal here, once Claude has read the place. Never for a proof
    nature: str = ""  # what the tool does to the computer, which is not a sign of malware (nature.py)
    words: bool = False  # known only from words kept inside, which may be there for another reason
    kind: str = ""  # the harm that it points to (behaviour.py). Empty: the one of its family
    talk: bool = False  # read in the many texts of a big program: it can speak of a thing without doing it
    acts: bool = False  # the source code that holds it starts programs: it is not only a list of words
    counted: bool = False  # engines or services that distrust it: a number, which never proves
    place: str = ""  # the skill that holds it, when there are several: what two skills do is not added up


@dataclass
class Gap:
    """What could not be looked at. A gap forbids the answer "nothing found"."""

    text: str
    step: str = ""
    item: str = ""
    explained: str = ""
    unread: bool = False  # a content that nobody could read, and not a source that did not answer


@dataclass
class Verdict:
    answer: str  # stop, check or nothing_found. For the first route (setup.py): ready or incomplete
    reason: str = ""
    by: str = "rules"  # rules, then claude once the reading is over
    advice: str = ""  # what to do now
    kind: str = ""  # for STOP, the harm that it does (behaviour.py)


def _where(error: Exception) -> str:
    """The line of this tool that failed: with it, somebody who never saw the file can correct it."""
    own = [one for one in traceback.extract_tb(error.__traceback__) if Path(one.filename).parent == Path(__file__).parent]  # fmt: skip
    return f" ({Path(own[-1].filename).name}, {own[-1].lineno})" if own else ""


@dataclass
class Case:
    folder: Path
    target: str
    kind: str = ""
    lang: str = "en"
    name: str = ""
    steps: list[Step] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)
    items: list[dict[str, Any]] = field(
        default_factory=list
    )  # the files met on the way, the first is the target
    verdict: Verdict | None = None
    started: float = 0.0
    finished: float = 0.0
    session: str = ""
    visited: list[str] = field(default_factory=list)  # the sites that were really contacted
    same: str = ""  # what an earlier check of the same thing would carry too (learning.py)
    offer: dict[str, Any] = field(default_factory=dict)  # a ticket already written, that the person may send
    named: bool = True  # whether a shared report tells the name of what was checked: the person chooses
    happens: list[dict[str, str]] = field(
        default_factory=list
    )  # what will happen if it is run, and how I know it

    def __post_init__(self) -> None:
        self._lock = threading.RLock()
        self._saved = 0.0
        self._written: tuple[list[dict[str, Any]] | None, str] = (None, "")  # the items, and their text
        self.listen: Callable[[Step], None] | None = None
        self.draw: Callable[[Case], str] | None = None  # writes the page that people keep open

    def say(self, english: str, french: str) -> str:
        return french if self.lang == "fr" else english

    # The route

    def plan(self, id: str, stage: str, title: str, by: str, item: str = "") -> Step:
        with self._lock:
            known = self.step(id)
            if known:
                return known
            step = Step(id, stage, title, by, item)
            self.steps.append(step)
            self.steps.sort(key=lambda one: STAGES.index(one.stage))
            return step

    def step(self, id: str) -> Step | None:
        return next((step for step in self.steps if step.id == id), None)

    @contextmanager
    def working(self, step: Step) -> Iterator[Step]:
        """Run a step. A crash is written on the route: a check that did not happen must not look like a good one."""
        began = time.monotonic()
        self._set(step, RUNNING)
        try:
            yield step
        except Exception as error:
            step.result, step.tone = f"{type(error).__name__}: {error}"[:200] + _where(error), ODD
            step.seconds = round(time.monotonic() - began, 1)
            self.fail(step, step.result)
            return
        step.seconds = round(time.monotonic() - began, 1)
        if step.state == RUNNING:
            self._set(step, DONE)

    def skip(self, step: Step, why: str) -> None:
        step.result = why
        self._set(step, SKIPPED)

    def unable(self, step: Step, why: str) -> None:
        """This step had something to look at and could not. A person must not read it as "nothing found"."""
        step.result = why
        self._set(step, UNABLE)

    def fail(self, step: Step, why: str, missing: str = "", matters: bool = True) -> None:
        """No answer is not a good answer: `missing`, or the name of the source, joins what was not looked at.

        `matters`: no for a source that only informs, and could not have changed the answer.
        """
        step.result = why
        self.worsen(step, ODD if matters else PLAIN)
        self._set(step, FAILED)
        if matters:
            self.gap(missing or f"{step.by}{' : ' if self.lang == 'fr' else ': '}{step.result}", step)

    def good(self, step: Step | None) -> None:
        """This step looked for something bad and met none. Refused as soon as it found or missed something."""
        if (
            step
            and step.tone == PLAIN
            and not any(one.step == step.id for one in (*self.findings, *self.gaps))
        ):
            step.tone = GOOD

    def worsen(self, step: Step | None, tone: str) -> None:
        if step:
            step.tone = max(step.tone, tone, key=_WORSE.index)

    def for_claude(self, id: str, stage: str, title: str) -> Step:
        """A step that only Claude can do. It waits in the route until the script is over."""
        step = self.plan(id, stage, title, "Claude")
        ids = [one.id for one in self.steps]
        later = [ids.index(one) for one in ("claims", "happens") if one in ids]
        if id == "reading" and later and min(later) < ids.index(id):  # what is read says what will happen
            self.steps.insert(min(later), self.steps.pop(ids.index(id)))
        return step

    def _set(self, step: Step, state: str) -> None:
        with self._lock:
            step.state, step.result = state, plain(tidy(step.result, self.lang))
        self.save()
        if self.listen and state not in (WAITING, RUNNING):
            self.listen(step)

    # What was found

    def find(
        self,
        weight: str,
        family: str,
        text: str,
        step: Step | None = None,
        item: str = "",
        link: str = "",
        nature: str = "",
        words: bool = False,
        kind: str = "",
        counted: bool = False,
        talk: bool = False,
        acts: bool = False,
    ) -> None:
        with self._lock:
            found = Finding(
                weight,
                family,
                plain(tidy(text, self.lang)),
                step.id if step else "",
                plain(item or (step.item if step else "")),
                link,
                nature=nature,
                words=words,
                kind=kind,
                counted=counted,
                talk=talk,
                acts=acts,
            )
            if found not in self.findings:
                self.findings.append(found)
        self.worsen(step, {PROOF: BAD, SERIOUS: ODD}.get(weight, PLAIN))

    def gap(self, text: str, step: Step | None = None, item: str = "", unread: bool = False) -> None:
        with self._lock:
            missing = Gap(
                plain(tidy(text, self.lang)),
                step.id if step else "",
                plain(item or (step.item if step else "")),
                unread=unread,
            )
            if missing not in self.gaps:
                self.gaps.append(missing)
        self.worsen(step, ODD)

    def expect(self, text: str, how: str, by: str = "code") -> None:
        """One thing that will happen if it is run. `how`: where I saw it. `by`: code, sandbox or claude."""
        with self._lock:
            row = {"text": plain(tidy(text, self.lang)), "how": plain(tidy(how, self.lang)), "by": by}
            if row["text"] not in [one["text"] for one in self.happens]:
                self.happens.append(row)

    def keep(self, name: str, data: str | bytes) -> str:
        """Write a raw answer in the folder of the case, so that anybody can check what a step said."""
        place = self.folder / "evidence" / re.sub(r"[^\w.-]+", "_", name)[:120]
        place.parent.mkdir(parents=True, exist_ok=True)
        text = data if isinstance(data, str) else data.decode("utf-8", "surrogateescape")
        place.write_bytes(
            mask(text).encode("utf-8", "surrogateescape" if isinstance(data, bytes) else "replace")
        )
        return str(place.relative_to(self.folder)).replace("\\", "/")

    def contacted(self, web: Any) -> None:
        """Keep the names of the sites that `web` asked, with the ones where they led."""
        from .sites import LISTS  # the same lists for everybody: they say nothing of what is checked

        lists = {one.url for one in LISTS}
        pages = [page for page in list(getattr(web, "seen", {}).values()) if page.url not in lists]
        with self._lock:
            met = {urlsplit(link).hostname or "" for page in pages for link in page.hops}
            self.visited = sorted({*self.visited, *met} - {""})

    def close(self, verdict: Verdict) -> None:
        self.verdict, self.finished = verdict, time.time()
        self._saved = 0.0
        self.save()

    # On the disk

    def as_dict(self) -> dict[str, Any]:
        with self._lock:
            return self._state() | {"items": [dict(item) for item in self.items]}

    def _state(self) -> dict[str, Any]:
        """Everything but the files that were met: an installer holds thousands of them."""
        from . import behaviour, nature

        with self._lock:
            return {
                "schema": 1, "folder": str(self.folder), "target": self.target, "kind": self.kind, "name": self.name,
                "lang": self.lang, "session": self.session, "same": self.same, "started": self.started, "finished": self.finished,
                "steps": [asdict(step) for step in self.steps],
                "findings": [asdict(found) for found in self.findings],
                "gaps": [asdict(missing) for missing in self.gaps],
                "verdict": asdict(self.verdict) if self.verdict else None, "visited": list(self.visited), "nature": nature.look(self),
                "offer": dict(self.offer), "named": self.named, "happens": [dict(one) for one in self.happens], "malware": behaviour.judge(self),
            }  # fmt: skip

    def color(self, step: Step) -> str:
        """The color that people see: what Claude read and explained no longer rings."""
        from . import nature

        rows: list[Finding | Gap] = [
            one for one in self.findings if one.step == step.id and one.weight != NOTE
        ]
        rows += [one for one in self.gaps if one.step == step.id]
        return PLAIN if rows and not any(nature.stands(self, one) for one in rows) else step.tone

    def reasons(self, step: Step | None) -> list[str]:
        """Why a step rings, the proofs first. Without a step: what was found outside of the steps."""
        from . import nature

        known, own = {one.id for one in self.steps}, step.id if step else ""
        rows = [one for one in self.findings if one.weight != NOTE and nature.stands(self, one)
                and (one.step if one.step in known else "") == own and (step or not one.nature)]  # fmt: skip
        rows.sort(key=lambda one: one.weight != PROOF)
        colon = self.say(": ", " : ")
        said = [(f"{Path(one.item).name}{colon}" if one.item and one.item != self.name and one.item not in one.text else "") + one.text[:240]
                for one in rows]  # fmt: skip
        if step:  # what it could not look at
            said += [one.text[:240] for one in self.gaps if one.step == own and nature.stands(self, one)]
        return list(dict.fromkeys(said))

    def short(self) -> dict[str, Any]:
        """What the panel beside the conversation draws (hooks/register.tsx)."""
        told = self._state()
        heavy = [
            found
            for found in told["findings"]
            if found["weight"] in (PROOF, SERIOUS) and not found["explained"] and not found["nature"]
        ]
        heavy.sort(key=lambda found: found["weight"] != PROOF)
        kept = ("id", "stage", "title", "by", "state", "result")
        return {name: told[name] for name in ("folder", "name", "lang", "finished", "verdict", "nature", "offer", "malware")} | {
            "happens": told["happens"][:6], "publish": self._page("publish"), "further": self._page("further"),
            "steps": [{name: getattr(step, name)[:300] for name in kept} | {"tone": self.color(step), "why": _first(self.reasons(step), 2, self.lang)}
                      for step in list(self.steps)],
            "found": [{"weight": weight, "text": text} for weight, text in
                      dict.fromkeys((found["weight"], (f"{Path(found['item']).name} : " if found["item"] and found["item"] not in found["text"] else "")
                                     + found["text"][:240]) for found in heavy)][:8],
            "apart": _first(self.reasons(None), 4, self.lang),
        }  # fmt: skip

    def _page(self, name: str) -> str:
        """A page that was prepared for this person, behind a button of the panel."""
        place = self.folder / f"{name}.html"
        return str(place) if place.is_file() else ""

    def save(self) -> None:
        with self._lock:
            if (
                self._written[0] is not self.items
            ):  # the list is replaced, never changed: its text is made once
                rows = ",\n".join(json.dumps(item, ensure_ascii=False) for item in self.items)
                self._written = (self.items, rows)
            text = json.dumps(self._state(), ensure_ascii=False, indent=1).removesuffix("\n}")
            write(self.folder / "case.json", f'{text},\n "items": [\n{self._written[1]}\n ]\n}}')
            if self.session:
                write(home() / "live" / f"{self.session}.json", json.dumps(self.short(), ensure_ascii=False))
            now = time.monotonic()
            if self.draw and (now - self._saved > 1 or self.finished):
                self._saved = now
                write(self.folder / "report.html", self.draw(self))

    @classmethod
    def load(cls, folder: Path) -> Case:
        told = json.loads((folder / "case.json").read_text("utf-8"))
        case = cls(folder, told["target"], told["kind"], told["lang"], told["name"])
        case.steps = [Step(**step) for step in told["steps"]]
        case.findings = [Finding(**found) for found in told["findings"]]
        case.gaps = [Gap(**missing) for missing in told["gaps"]]
        case.items = told["items"]
        case.verdict = Verdict(**told["verdict"]) if told["verdict"] else None
        case.started, case.finished, case.session = told["started"], told["finished"], told["session"]
        case.visited = told.get("visited", [])
        case.same, case.offer, case.named = (
            told.get("same", ""),
            told.get("offer") or {},
            told.get("named", True),
        )
        case.happens = told.get("happens") or []
        return case

    @classmethod
    def open(cls, target: str, kind: str, name: str, lang: str) -> Case:
        now = datetime.now()
        slug = re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-")[:40].lower() or "check"
        first = folder = home() / "cases" / f"{now:%Y-%m-%d-%H%M%S}-{slug}"
        for number in range(2, 1_000):  # two conversations can start in the same second
            try:
                folder.mkdir(parents=True)
                break
            except FileExistsError:
                folder = first.with_name(f"{first.name}-{number}")
        case = cls(folder, target, kind, lang, plain(name), started=now.timestamp())
        case.session = os.environ.get("CLAUDE_CODE_SESSION_ID", "")
        case.save()
        return case


def _first(rows: list[str], most: int, lang: str) -> list[str]:
    left = len(rows) - most
    return [
        *rows[:most],
        *([f"+ {left} {'dans le rapport' if lang == 'fr' else 'in the report'}"] if left > 0 else []),
    ]


def tidy(text: str, lang: str) -> str:
    """ "3 file(s)" -> "3 files", "1 file(s)" -> "1 file". In French, zero is singular."""
    number = 2

    def one(match: re.Match[str]) -> str:
        nonlocal number
        if match[1]:
            number = int(re.sub(r"\D", "", match[1]) or 0)
            return match[0]
        return match[2] if number > 1 or (number == 0 and lang != "fr") else ""

    return re.sub(r"(?<!sur )(?<!of )(?<![\d.,/-])(\d[\d \u202f]*)(?![\d.,/-])|\((s|nt)\)", one, text)


def ago(days: int, lang: str) -> str:
    """ "3 days ago", and never "0 days ago" or "il y a 1 jours"."""
    french = lang == "fr"
    if days <= 1:
        return ("aujourd'hui" if french else "today") if days < 1 else ("hier" if french else "yesterday")
    if days < 730:
        return f"il y a {days} jours" if french else f"{days} days ago"
    return f"il y a {days // 365} ans" if french else f"{days // 365} years ago"


def plain(text: str) -> str:
    """What is checked can hold line ends, or letters that turn a text around, to write false lines in the check."""
    return mask(
        "".join(chr(0x2400 + ord(char)) if char < " " else "\ufffd" if _acts(char) else char for char in text)
    )


def _acts(char: str) -> bool:
    return (
        char in "\u2028\u2029"
        or "\x7f" <= char <= "\x9f"
        or "\U000e0000" <= char <= "\U000e007f"
        or unicodedata.bidirectional(char) in ("RLO", "LRO", "RLE", "LRE", "PDF", "RLI", "LRI", "FSI", "PDI")
    )


def write(place: Path, text: str) -> None:
    """Replace a file in one go, so that a reader never sees half of it."""
    place.parent.mkdir(parents=True, exist_ok=True)
    draft = place.with_name(f"{place.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    draft.write_text(text, "utf-8", errors="replace")  # half a character is possible in a name
    for wait in (0, 0.02, 0.05, 0.1, 0.2, 0.4):
        time.sleep(wait)
        try:
            draft.replace(place)
            return
        except PermissionError:  # Windows, while the panel reads the file
            continue
    draft.unlink(missing_ok=True)
