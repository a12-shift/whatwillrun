"""A ticket that is already written: what somebody needs to correct the tool, and nothing of who sends it.

The projects that live from such reports (uBlock Origin, Sigma, the rules of Elastic) all ask for the same things: what was
checked, so that it can be found again, what the tool answered, what it should have answered, and what shows it. Each has
its own box in the form of GitHub, in one language. Nothing is sent from here: the person reads it, then presses Create.
"""

from __future__ import annotations

import html
import io
import platform
import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from whatwillrun import __version__

from . import exits, learning, nature, privacy
from .case import FAILED, NOTE, UNABLE, Case, Finding, write

ISSUE = "https://github.com/a12-shift/whatwillrun/issues/new"
# One form for each language. The versions before 0.5 fill in the box `ticket` of `lesson.yml`: both names stay.
FORMS = {"en": "lesson.yml", "fr": "lesson_fr.yml"}
ADDRESS = 7_000  # GitHub refuses a longer one
TITLE, SENTENCE = 120, 90  # characters: a whole title, and the part of it that Claude writes
OFTEN = 3  # different things that taught the same lesson, before it is worth a ticket
SHOWN, SIGNS = 3, 8  # things that taught a lesson, and signs of one check

# Why it is worth a ticket: for the panel, then the title of the ticket. The first ones are the most useful.
_WORTH = {
    "wrong": (("You corrected this answer", "Vous avez corrigé cette réponse"), ("Wrong answer", "Réponse fausse")),
    "rule": (("This trap was not known yet", "Ce piège n'était pas encore connu"), ("New trap", "Nouveau piège")),
    "missed": (("The tool missed this trap again", "L'outil a encore raté ce piège"), ("Missed trap", "Piège raté")),
    "noise": (("The same false alarm came back", "La même fausse alerte est revenue"), ("False alarm", "Fausse alerte")),
    "broken": (("The same step failed again", "La même étape est encore tombée en panne"), ("Broken step", "Étape en panne")),
}  # fmt: skip
_OFFER = (
    "The ticket is already written: the file and its fingerprint, what the tool answered, and what shows its mistake. Not your name, nor your folders. "
    "You read it on GitHub, where it will be public, and press Create.",
    "Le ticket est déjà écrit : le fichier et son empreinte, ce que l'outil a répondu, et ce qui montre son erreur. Ni votre nom, ni vos dossiers. "
    "Vous le relisez sur GitHub, où il sera public, et vous appuyez sur Create.",
)
_BOXES = {
    "checked": ("What was checked", "Ce qui a été vérifié"), "ticket": ("What is wrong", "Ce qui ne va pas"),
    "proof": ("What shows it", "Ce qui le montre"), "rule": ("Rule", "Règle"), "version": ("Version", "Version"),
}  # fmt: skip


@dataclass
class Ticket:
    title: str
    lang: str
    boxes: dict[str, str] = field(default_factory=dict)

    @property
    def text(self) -> str:
        french = self.lang == "fr"
        told = [f"{_BOXES[id][french]}\n{text}" for id, text in self.boxes.items() if text]
        return "\n\n".join([self.title, *told])

    @property
    def address(self) -> str:
        """The page of GitHub with every box filled in. The signs that say the least go first when it is too long."""
        boxes = dict(self.boxes)
        while True:
            told = {id: text for id, text in boxes.items() if text}
            address = f"{ISSUE}?{urlencode({'template': FORMS[self.lang], 'title': self.title, **told})}"
            if len(address) <= ADDRESS:
                return address
            longest = max(boxes, key=lambda id: len(boxes[id]))
            lines = boxes[longest].splitlines()
            if longest == "proof" and len(lines) > 2:
                boxes[longest] = "\n".join(lines[:-1])
            else:
                boxes[longest] = f"{boxes[longest][: len(boxes[longest]) * 2 // 3]}\n(...)"


def offer(case: Case) -> dict[str, Any] | None:
    """The one lesson of this check that is worth a ticket. Each lesson is offered once, whatever the person says."""
    known, order = learning.lessons(), list(_WORTH)
    worth = [one for one in known if str(case.folder) in one["from"] and one["type"] in _WORTH and not one.get("offered")
             and (one["type"] in ("wrong", "rule") or one["seen"] >= OFTEN)]  # fmt: skip
    if not worth or case.offer:
        return None
    best = min(worth, key=lambda one: (order.index(one["type"]), -one["seen"]))
    page = prepare(best["id"])
    known = learning.lessons()  # `prepare` can write there too
    for one in known:
        if one["id"] == best["id"]:  # only now: a page that could not be written is offered again
            one["offered"] = date.today().isoformat()
    learning.keep(known)
    title = case.say(*_WORTH[best["type"]][0])
    case.offer = {"id": best["id"], "title": title, "text": case.say(*_OFFER), "page": str(page)}
    case.save()
    return best


def share(number: int, named: bool | None = None, sentence: str = "") -> Ticket | None:
    """`named`: whether the name and the fingerprint are told. None: yes, except for what can be personal."""
    known = learning.lessons()
    lesson = next((one for one in known if one["id"] == number), None)
    if not lesson:
        return None
    if sentence or named is not None:  # kept for the button of the panel, and for the next time
        lesson |= {"short": learning.clean(sentence)} if sentence else {}
        if (
            named is not None
        ):  # a yes is for what was seen, and not for the document that teaches the same thing later
            lesson["hidden"] = not named
            lesson["named_for"] = list(lesson.get("from", ())) if named else []
        learning.keep(known)
    return _Writer(lesson).ticket()


class _Writer:
    def __init__(self, lesson: dict[str, Any]) -> None:
        from . import publish

        self.lesson, self.type, self.lang = lesson, str(lesson["type"]), str(lesson.get("lang", "en"))
        self.past = [told for told in reversed(learning.checks()) if told["folder"] in lesson.get("from", ())]
        self.last = self.past[0] if self.past else {}
        place = str(self.last.get("folder") or next(reversed(lesson.get("from", [])), ""))
        self.case = _load(place)
        if not self.last and self.case:  # corrected before the check was over
            self.last = {"folder": place, "kind": self.case.kind, "name": self.case.name}
            self.past = [self.last]
        self.cases = {place: self.case} | {told["folder"]: _load(told["folder"]) for told in self.past if told["folder"] != place}  # fmt: skip
        self.shown, self.changed = self._shown(self.case, self.last), False
        self.public = publish.cleaned(self.case, self.shown) if self.case else None
        names: list[str] = []  # of every thing that taught the lesson: its sentence can come from any of them
        for told in self.past or [self.last]:
            case = self.cases.get(str(told.get("folder", "")))
            shown = self._shown(case, told)
            names += (
                publish.private_names(case, shown) if case else [] if shown else [str(told.get("name", ""))]
            )
        self.hidden = privacy.hiding(tuple(dict.fromkeys(names)))

    def say(self, english: str, french: str) -> str:
        return french if self.lang == "fr" else english

    def row(self, title: tuple[str, str], text: str) -> str:
        return f"- {self.say(*title)}{self.say(': ', ' : ')}{text}" if text else ""

    def clean(self, text: object) -> str:
        """Without the person, and without anything that GitHub would turn into a link, a picture or a call."""
        return soft(exits.cover(privacy.anonymous(str(text), self.hidden)))

    def noted(self, text: str) -> str:
        """The way in which this sentence was written in the lesson (learning.py)."""
        from . import publish

        back = publish.kept_back(self.case) if self.case else None
        return learning.brief(back.sub("(...)", text) if back else text)

    def _shown(self, case: Case | None, told: dict[str, Any]) -> bool:
        """A program is a public thing. A document, a link made for one person or a command with a password are not."""
        from . import publish

        if self.lesson.get("hidden"):
            return False
        if told.get("folder") in self.lesson.get("named_for", ()):
            return True
        if not case:
            return told.get("kind") in ("package", "repository")
        return case.named and not publish.private(case)

    def _what(self) -> str:
        """The lesson in one sentence. What is remembered is cut at 200 characters, and the report still has it whole."""
        text = str(self.lesson.get("short") or "")
        if not text:
            text = str(self.lesson["text"])
            whole = [one.text for one in (self.case.findings if self.case else ()) if self.noted(one.text) == text]  # fmt: skip
            text = re.split(r"(?<=[a-zà-ÿ)»])\. ", (whole or [text])[0])[0]
        return text.rstrip(". ")

    # The boxes

    def ticket(self) -> Ticket:
        rule = self._rule()  # first: what is said of it depends on what had to be hidden
        return Ticket(self._title(), self.lang, {
            "checked": "\n\n".join(filter(None, (self._thing(self.cases[told["folder"]], told) for told in self.past[:SHOWN]))) or self._kind(self.last),
            "ticket": self._wrong(rule),
            "proof": "\n".join(self._proof()),
            "rule": rule,
            "version": f"whatwillrun {self.last.get('version', __version__)}, {platform.system()}, {self.type}/{self.clean(self.lesson['about'])}",
        })  # fmt: skip

    def _title(self) -> str:
        head, on = self.say(*_WORTH.get(self.type, _WORTH["missed"])[1]), ""
        said = str(self.lesson.get("short") or "")
        if self.type == "wrong":
            given, _, wanted = str(self.lesson["about"]).partition(">")
            said = said or self.say(f"{self._answer(given)} instead of {self._answer(wanted)}", f"{self._answer(given)} au lieu de {self._answer(wanted)}")  # fmt: skip
        if self.type in ("wrong", "noise") and self.shown and self.case:
            on = f" ({self.clean(self.case.name)})"
        said = self.clean(said or self._what())
        title = f"{head}{self.say(': ', ' : ')}{said}"
        return short(title + on if len(title + on) <= TITLE else title)

    def _answer(self, answer: str) -> str:
        return self.say(*learning.ANSWERS[answer]) if answer in learning.ANSWERS else ""

    def _kind(self, told: dict[str, Any]) -> str:
        from .report import kind_of

        kind = kind_of(str(told.get("kind") or self.lesson.get("kind") or ""), self.lang)
        return f"{kind[:1].upper()}{kind[1:]}, " + self.say("name and fingerprint kept private", "nom et empreinte gardés privés")  # fmt: skip

    def _thing(self, case: Case | None, told: dict[str, Any]) -> str:
        """What finds it again: its address, its text, or its fingerprint."""
        from .report import kind_of
        from .rules import size

        if not self._shown(case, told):
            return self._kind(told)
        # Never the words of a stranger first on a line: they could draw a title, a ticked box or an order to an AI.
        kind, colon = kind_of(str(told.get("kind", "")), self.lang), self.say(": ", " : ")
        kind = f"{kind[:1].upper()}{kind[1:]}"
        if not case:
            return f"{kind}{colon}{self.clean(told.get('name', '?'))}, {self.clean(told.get('same', ''))}"
        if case.kind in ("command", "url", "package", "repository"):
            return f"{kind}{colon}{self.clean(case.target)[:1_500]}"
        main: dict[str, Any] = next(iter(case.items), {})
        told_size = f", {size(main['size'], self.lang)}" if main.get("size", 0) > 1 else ""
        rows = [f"{kind}{told_size}{colon}{self.clean(case.name)}"]
        if main.get("sha256"):
            rows.append(f"SHA-256{colon}{main['sha256']}")
            if (main.get("notes") or {}).get("virustotal", "unknown") != "unknown":
                rows.append(f"https://www.virustotal.com/gui/file/{main['sha256']}")
        return "\n".join(rows)

    def _wrong(self, rule: str) -> str:
        lesson, last = self.lesson, self.case.verdict if self.case else None
        what, why = self.clean(self._what()), self.clean(lesson.get("why", ""))
        final = f"{self._answer(last.answer)} ({self.clean(last.reason).rstrip('.')})" if last else self._answer(str(self.last.get("answer", "")))  # fmt: skip
        count = self.say(f"{lesson['seen']} different things", f"{lesson['seen']} choses différentes") if lesson["seen"] > 1 else ""  # fmt: skip
        met = self.row(("Met in", "Rencontré dans"), count)
        ruled = self.row(("The rules alone answered", "Les règles seules ont répondu"), self._alone())
        read = self.row(("Once Claude had read it", "Après lecture par Claude"), final)
        if self.type == "wrong":
            given, _, wanted = str(lesson["about"]).partition(">")
            same = last and last.answer == given
            said = str(lesson["text"])  # the words of the person, or the ones that stand for them
            why = "" if said == f"{given} should be {wanted}" else self.clean(said)
            rows = [self.say("The answer was wrong.", "La réponse était fausse."), "",
                    self.row(("The tool answered", "L'outil a répondu"), final if same else self._answer(given)),
                    self.row(("It should have answered", "Il aurait dû répondre"), self._answer(wanted)),
                    self.row(("Why", "Pourquoi"), why), ruled]  # fmt: skip
        elif self.type == "noise":
            rows = [self.say(f"This sign rings on an honest thing: {what}", f"Ce signe sonne sur une chose honnête : {what}"), "",
                    self.row(("Why it is normal here", "Pourquoi c'est normal ici"), why), ruled, read, met]  # fmt: skip
        elif self.type == "broken":
            rows = [self.say(f"This step fails: {what}", f"Cette étape tombe en panne : {what}"), "", met]
        else:
            rows = [self.say(f"No step of the tool saw this: {what}", f"Aucune étape de l'outil n'a vu ceci : {what}"), "", ruled, read,
                    self.row(("Why", "Pourquoi"), why if why != what else ""), met, *self._about_rule(rule)]  # fmt: skip
        return "\n".join(row for number, row in enumerate(rows) if row or number == 1).strip()

    def _alone(self) -> str:
        """What a person without Claude, and without what this computer remembers, would have got."""
        if not self.case or not self.case.steps:
            return ""
        from .rules import decide

        case = _load(str(self.case.folder))
        assert case
        by_claude = {step.id for step in case.steps if step.by == "Claude"}
        case.findings = [one for one in case.findings if one.step not in by_claude and one.family not in ("memory", "learned", nature.ONLY_WORDS)]  # fmt: skip
        case.gaps = [one for one in case.gaps if one.step not in by_claude]
        for one in (*case.findings, *case.gaps):
            one.explained = ""
        told = decide(case, [], [])
        return f"{self._answer(told.answer)} ({self.clean(told.reason).rstrip('.')})"

    def _proof(self) -> list[str]:
        """The signs with their file, then what did not answer. For a false alarm, the fingerprint of the file where it rang."""
        from . import publish

        if not self.case or not self.public:
            return []
        steps, colon = {step.id: step for step in self.case.steps}, self.say(": ", " : ")

        def by(one: Finding) -> str:
            return (
                re.sub(r" \([\d\s,.\u202f]+\D*\)$", "", steps[one.step].by)
                if one.step in steps
                else "whatwillrun"
            )

        rows: list[str] = []
        if self.type == "noise":
            papers = set(publish.private_names(self.case, True))
            prints = {str(one["name"]): str(one.get("sha256", "")) for one in self.case.items if one["name"] not in papers}  # fmt: skip
            for one in self.case.findings:
                if (
                    one.weight != NOTE
                    and self.noted(learning.rule_of(one)) == self.lesson["text"]
                    and self.shown
                ):
                    print_of = f", SHA-256 {prints[one.item]}" if prints.get(one.item) else ""
                    rows.append(
                        f"- {by(one)}{colon}{self.clean(one.text)} ({self.clean(one.item) or self.clean(self.case.name)}{print_of})"
                    )
                    if one.link.startswith("https://github.com/"):
                        rows.append(f"  {one.link}")
        else:
            heavy = [
                one for one in self.public.findings if one.weight != NOTE and nature.stands(self.public, one)
            ]
            heavy.sort(key=lambda one: (by(one) != "Claude", one.weight != "proof"))
            for one in heavy:
                place = one.item if one.item and one.item not in (self.case.name, self.public.name) and one.item not in one.text else ""  # fmt: skip
                rows.append(
                    f"- {by(one)}{colon}{self.clean(one.text)}{f' ({self.clean(place)})' if place else ''}"
                )
        rows = list(dict.fromkeys(rows))[:SIGNS]
        silent = [step.by for step in self.case.steps if step.state in (FAILED, UNABLE)]
        if silent:
            rows.append(
                self.row(
                    ("Did not answer", "N'ont pas répondu"), self.clean(", ".join(dict.fromkeys(silent)))
                )
            )
        return rows

    # The rule

    def _source(self) -> str:
        kept = learning.rules().get(self.lesson["about"]) if self.type == "rule" else None
        return kept.read_text("utf-8") if kept else ""

    def _rule(self) -> str:
        source = self._source()
        told = exits.cover(privacy.anonymous(self.hidden.sub("hidden", source) if self.hidden else source))
        self.changed = told != source
        if self.changed:  # in a text of YARA, a backslash is written twice
            told = re.sub(r"(?<!\\)\\(?=\(\.\.\.\))|(?<=\(\.\.\.\))\\(?!\\)", lambda _: "\\\\", told)
        # Three of these signs would end the block of code of GitHub. For YARA, both ways to write them are the same.
        return tidy_rule(told).replace("```", r"\x60\x60\x60")

    def _about_rule(self, rule: str) -> list[str]:
        if not rule:
            return []
        word = learning.one_name(rule)
        works = self.say("recognises it, and rings on none of the ordinary programs and scripts of this computer",
                         "le reconnaît, et ne sonne sur aucun des programmes et scripts ordinaires de ce PC")  # fmt: skip
        if self.changed:
            works = self.say("recognised it before a private part was hidden here: as it is, it can miss it",
                             "le reconnaissait avant qu'une partie privée soit cachée ici : telle quelle, elle peut le rater")  # fmt: skip
        return [
            self.row(("The rule below", "La règle ci-dessous"), works),
            self.row(("Its limit", "Sa limite"), self.say(f"all its texts hold the same name ({word}): the same trap under another name would pass",
                     f"tous ses textes contiennent le même nom ({word}) : le même piège sous un autre nom passerait") if word else ""),
        ]  # fmt: skip


def _load(folder: str) -> Case | None:
    try:
        return Case.load(Path(folder)) if folder else None
    except (OSError, ValueError, KeyError, TypeError):
        return None  # the person can delete a report: the lesson still says what it taught


def short(title: str) -> str:
    """A title that ends on a whole word, before a comma when there is one."""
    title = " ".join(title.split())
    if len(title) <= TITLE:
        return title
    cut = title[: TITLE + 1].rpartition(" ")[0] or title[:TITLE]
    comma = max(cut.rfind(mark) for mark in (",", ";", " ("))
    if comma > TITLE // 2:
        return cut[:comma].rstrip()
    return re.sub(r"(\s\S{1,3})+$", "", cut).rstrip(
        " ,;:("
    )  # "sent to its": the small words wait for the next one


def soft(text: str) -> str:
    """Words that can come from a stranger, still easy to read in the box: no link, no picture, no tag, nobody called."""
    text = re.sub("[\ufe00-\ufe0f\U000e0100-\U000e01ef]", "", text)
    # A sign that nobody sees is a clue: it leaves a mark.
    text = " ".join(
        "".join(one if one.isprintable() else " " if one.isspace() else "\ufffd" for one in text).split()
    )
    text = re.sub(r"&(?=#?\w+;)", "& ", text)  # GitHub reads &#x40; as the sign that calls somebody
    text = re.sub(
        r"(?i)\bh(tt)(ps?)://([^\s/]+)", lambda one: f"hxx{one[2]}://{one[3].replace('.', '[.]')}", text
    )
    text = re.sub(r"(?i)(?<!hxxp)(?<!hxxps)://", "[:]//", text)  # the ones that hide behind a letter
    text = re.sub(r"(?i)www\.", "www[.]", text).replace("](", "] (").replace("<", "&lt;").replace("`", "'")
    return re.sub(r"(?i)(#|gh-)(?=\d)", r"\1 ", re.sub(r"@(?=\w)", "(at)", text))


def tidy_rule(source: str) -> str:
    """One thing on each line, whoever wrote the rule."""
    if not source.strip():
        return ""
    import yara_x

    out = io.BytesIO()
    try:
        yara_x.Formatter().format(io.BytesIO(source.strip().encode()), out)
    except Exception:  # a rule that cannot be tidied is still a rule
        return source.strip()
    return out.getvalue().decode("utf-8", "replace").strip() or source.strip()


def prepare(number: int, named: bool | None = None, sentence: str = "") -> Path | None:
    """A page that leads to GitHub: the address is too long for the systems that open one, or to be copied."""
    told = share(number, named, sentence)
    if not told:
        return None
    text, address = html.escape(told.text), html.escape(told.address)
    write(
        learning.ticket_page(number),
        '<!doctype html>\n<html><head><meta charset="utf-8"><meta name="referrer" content="no-referrer">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'">'
        f'<meta http-equiv="refresh" content="0;url={address}"><title>whatwillrun</title></head>'
        f'<body><p><a href="{address}">GitHub</a></p><pre>{text}</pre></body></html>\n',
    )
    return learning.ticket_page(number)
