"""The route of a file: what it is, what it contains, who knows it, what it is able to do, where it comes from."""

from __future__ import annotations

import json
import re
import secrets
import shutil
import struct
import sys
import time
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path

import pefile

from whatwillrun import families
from whatwillrun.catalog import Listing, Winget
from whatwillrun.fetch import Fetcher
from whatwillrun.languages import READERS
from whatwillrun.reputation import MalwareBazaar, registry_share
from whatwillrun.sniff import script_language

from . import (
    agents,
    behaviour,
    exits,
    inno,
    kinds,
    leads,
    learning,
    locks,
    observed,
    program,
    reverse,
    rules,
    sites,
    system,
    traces,
    unpack,
)
from .case import CONTEXT, DONE, GOOD, NOTE, ODD, PLAIN, PROOF, SERIOUS, YOURS, Case, Step, plain
from .commands import chain, read_script, weigh
from .documents import attachments, look_document
from .keys import key
from .obeyed import Obeyed
from .run import find, run
from .sources import engines, github_of, known_drivers, second_opinion
from .tools import Tool, catalogue
from .unpack import Item

_CHANNEL = re.compile(r"(?i)api/(?:v\d+/)?webhooks/|api\.telegram\.org/bot|hooks\.slack\.com")
_FREE = ("traces", "document", "script", "obeyed", "asked")  # the steps that wait for no other one
# What a program holds in its code is read by tools that take minutes: they start as soon as the programs to read are known.
_AFTER = {
    "dotnet": ("abilities",),
    "capa": ("abilities", "dotnet"),
    "floss": ("abilities", "dotnet", "capa"),
    "reverse": ("traces", "capa"),
    "leads": ("document",),
    "exits": ("traces", "floss"),
}
_TRACED = (
    "traces",
    "sends",
    "guards",
    "habits",
    "covert",
    "nature",
)  # the questions that the readable text answers
ASKED = 3  # files asked to VirusTotal: a free key allows four questions a minute, and the sandboxes take one
# Makers whose name a home-made certificate borrows: drivers, launchers, tools that everybody installs.
_MAKERS = (
    "nvidia", "intel", "amd", "advanced micro devices", "realtek", "logitech", "razer", "corsair", "asus", "asustek", "msi", "micro-star", "gigabyte", "hp", "dell", "lenovo",
    "samsung", "sony", "canon", "epson", "valve", "riot games", "epic games", "electronic arts", "ubisoft", "blizzard", "rockstar games", "mojang", "oracle", "zoom",
    "adobe", "mozilla", "google", "apple", "microsoft", "vmware", "cisco", "citrix", "teamviewer", "anydesk", "kaspersky", "eset", "bitdefender", "avast", "avg", "malwarebytes",
    "norton", "mcafee", "jetbrains", "autodesk", "videolan", "win.rar", "python software foundation", "github", "openai", "anthropic", "discord", "spotify", "telegram",
)  # fmt: skip
SHOWN = 3
READ_BY_CAPA, READ_BY_FLOSS = 15_000_000, 5_000_000  # bytes: beyond, they give no answer in time
MOST_FRAMES = 2_000  # compressed files taken out of the data of one program
ALONE, CONTENT = 420, 150  # seconds that capa gets: for what was given, and for what an installer carries
# Bytes. Beyond, a program (or the code of an application in one file) holds its manual, its messages and the names of what
# it protects from: measured on 51 installers of the week, two worrying words are then often two pages of its help.
TALKATIVE, BUNDLE = 3_000_000, 300_000
SMALL = 50_000_000  # bytes that an archive may hold to be opened before its turn
PROGRAMS = ("PE", "ELF", "COFF", "MachO", "Mach-O", "Ihex", "")  # what 7-Zip calls the formats of programs
READABLE = ("script", "web_page", "svg", "text", "web_shortcut")
DOCUMENTS = ("ole", "ooxml", "rtf", "pdf", "onenote", "shortcut", "web_shortcut", "svg", "web_page", "mail")


class FileRoute:
    def __init__(self, case: Case, password: str = "", quick: bool = False, web: Fetcher | None = None):
        self.case, self.password, self.quick = case, password, quick
        self.web = web or Fetcher()
        self.tools: dict[str, Tool] = catalogue()
        self.items: list[Item] = []
        self.programs: dict[int, program.Program] = {}
        self.known: dict[int, program.Program] = {}  # the same, as soon as one step has read them
        self.vouched: dict[int, str] = {}  # files that somebody I can name guarantees
        self.unread: set[int] = set()  # programs whose real code could not be read
        self.late: set[int] = set()  # the ones among them that are only too long to read, and not locked
        self.refused: set[int] = set()  # the ones among them that capa could not even begin
        self.ahead: dict[int, Future[tuple[str, list[unpack.Listed], unpack.Out | None]]] = {}
        self.links: list[str] = []  # web addresses found on the way
        self.leads: list[tuple[str, str]] = []  # a document, and an address on which its reader can press
        self.blind: list[str] = []  # the documents that could not be read whole
        self.to_read: dict[str, list[str]] = {}  # what Claude has to read, and why
        self.room = unpack.MOST_BYTES  # how much may still be written on the disk
        self.searching = float(unpack.PATIENCE)
        self.left: list[tuple[int, str]] = []  # what stayed closed in a file, said if nobody guarantees it
        self.marks: dict[str, list[str]] = {}  # the texts of each file that my list of traces recognised
        # Programs whose lock I opened, and what came out
        self.unlocked: dict[int, tuple[locks.Opened, Item]] = {}
        self.outs: dict[str, list[exits.Exit]] = {}  # where each file could send what it takes
        self.budget = exits.Budget()  # for the texts that are hidden in others
        self.obeyed: Obeyed | None = None  # a skill, a plugin: what an AI reads and starts
        self.few: Obeyed | None = None  # the scripts of a thing that has few of them, and is no skill
        self.hosts: list[str] = []  # who it talked to in a sandbox
        self.servers: list[tuple[str, str]] = []  # the ones that a register knows, with their malware

    # The route itself

    def follow(self, path: Path, name: str = "") -> None:
        say, plan = self.case.say, self.case.plan
        first = plan(
            "type",
            "identify",
            say("What is this file really?", "Quel fichier est-ce vraiment ?"),
            "Detect It Easy",
        )
        came = plan("came", "identify", say("Where did it come from?", "D'où est-il arrivé ?"), self._place())
        signed = plan("signed", "identify", say("Who signed it?", "Qui l'a signé ?"), "Authenticode")
        opened = plan("open", "open", say("What does it contain?", "Que contient-il ?"), "7-Zip")
        local = plan("antivirus", "known", say("What does the antivirus of this PC say?", "Que dit l'antivirus de ce PC ?"),
                     "Microsoft Defender" if system.defender() else "ClamAV")  # fmt: skip
        yara = plan("yara", "known", say("Does it look like a known malware?", "Ressemble-t-il à un malware connu ?"),
                    "YARA Forge")  # fmt: skip
        cymru = plan(
            "cymru",
            "known",
            say("Is it in the register of malware?", "Est-il au registre des malwares ?"),
            "Team Cymru",
        )
        second = plan(
            "filescan",
            "known",
            say("What do 16 other engines say?", "Que disent 16 autres antivirus ?"),
            "Filescan.io (OPSWAT)",
        )
        many = plan(
            "virustotal",
            "known",
            say("What do 70 antivirus engines say?", "Que disent 70 antivirus ?"),
            "VirusTotal",
        )
        bazaar = plan(
            "bazaar",
            "known",
            say("Has it been collected as malware?", "A-t-il été collecté comme malware ?"),
            "MalwareBazaar",
        )
        catalog = plan("winget", "known", say("Is it the official file?", "Est-ce le fichier officiel ?"),
                       say("winget, the software catalogue of Microsoft", "winget, le catalogue de logiciels de Microsoft"))  # fmt: skip
        elsewhere = plan("observed", "read", say("What did it do when it was run elsewhere, in a sandbox?", "Qu'a-t-il fait quand on l'a lancé ailleurs, dans un bac à sable ?"),
                         say("The sandboxes of VirusTotal", "Les bacs à sable de VirusTotal"))  # fmt: skip

        self._plan_claude()
        watch = system.plan_guard(self.case)
        self.items = [unpack.describe(1, path, name or path.name)]
        main = self.items[0]
        if main.kind == "text" and kinds.is_code(rules.decode(main.data), main.name):
            main.kind = "script"
        self.case.kind = main.kind
        self._show_items()
        with ThreadPoolExecutor(8) as pool:
            jobs = [
                pool.submit(self._do, first, self._type),
                pool.submit(self._do, came, self._came),
                pool.submit(self._do, local, self._antivirus),
            ]
            if watch:
                jobs.append(pool.submit(self._do, watch, lambda step: system.tell_guard(self.case, step)))
            pool.submit(self._do, opened, self._open).result()
            self._plan_reading()
            sure = pool.submit(self._do, signed, self._signed)
            counted = pool.submit(self._do, many, self._virustotal)
            jobs += [
                sure,
                counted,
                (ran := pool.submit(self._after, [sure, counted], elsewhere, self._observed)),
                pool.submit(self._do, yara, self._yara),
                pool.submit(self._do, cymru, self._cymru),
                pool.submit(self._do, second, self._filescan),
                (kept := pool.submit(self._do, bazaar, self._bazaar)),
                pool.submit(self._do, catalog, self._winget),
            ]
            made: dict[str, Future[None]] = {}
            for id, work in (("obeyed", self._obeyed), ("asked", self._asked), ("abilities", self._abilities), ("traces", self._traces), ("document", self._documents),
                             ("script", self._scripts), ("dotnet", self._dotnet), ("capa", self._capa), ("floss", self._floss), ("reverse", self._reverse), ("leads", self._leads), ("exits", self._exits)):  # fmt: skip
                step = self.case.step(id)
                if step:  # what a program is able to do is weighed with its signature, and its code is read after both
                    before = [
                        sure,
                        *(
                            [counted]
                            if id in ("capa", "floss", "reverse")
                            else [ran, kept]
                            if id == "exits"
                            else []
                        ),
                    ] + [made[one] for one in _AFTER.get(id, ()) if one in made]
                    made[id] = pool.submit(self._after, before if id not in _FREE else [], step, work)
            jobs += made.values()
            for job in jobs:
                job.result()
        self._show_items()

    def follow_fingerprint(self, sha256: str) -> None:
        """Without the file, only the registers can answer."""
        say, plan = self.case.say, self.case.plan
        self._plan_claude()
        self.items = [Item(1, sha256, "unknown", 1, sha256, "")]
        self.case.gap(
            say(
                "Only its fingerprint was given: the file itself was not looked at",
                "Je n'ai que son empreinte : le fichier lui-même n'a pas été regardé",
            )
        )
        steps = (
            (
                plan(
                    "cymru",
                    "known",
                    say("Is it in the register of malware?", "Est-il au registre des malwares ?"),
                    "Team Cymru",
                ),
                self._cymru,
            ),
            (
                plan(
                    "filescan",
                    "known",
                    say("What do 16 other engines say?", "Que disent 16 autres antivirus ?"),
                    "Filescan.io (OPSWAT)",
                ),
                self._filescan,
            ),
            (
                plan(
                    "virustotal",
                    "known",
                    say("What do 70 antivirus engines say?", "Que disent 70 antivirus ?"),
                    "VirusTotal",
                ),
                self._virustotal,
            ),
            (
                plan(
                    "bazaar",
                    "known",
                    say("Has it been collected as malware?", "A-t-il été collecté comme malware ?"),
                    "MalwareBazaar",
                ),
                self._bazaar,
            ),
        )
        with ThreadPoolExecutor(4) as pool:
            for job in [pool.submit(self._do, step, work) for step, work in steps]:
                job.result()

    def _plan_claude(self) -> list[Step]:
        """What a program cannot do."""
        say, ask = self.case.say, self.case.for_claude
        return [
            ask(
                "project",
                "origin",
                say("Who publishes it, and is this the real one?", "Qui le publie, et est-ce le vrai ?"),
            ),
            ask(
                "claims",
                "judge",
                say(
                    "Does what it does fit what it says it is?",
                    "Ce qu'il fait colle-t-il avec ce qu'il dit être ?",
                ),
            ),
            ask(
                "happens",
                "judge",
                say("What will happen if you open it?", "Que se passera-t-il si vous l'ouvrez ?"),
            ),
        ]

    def close(self) -> None:
        """Leave to Claude what a program cannot do, then give the answer of the rules."""
        say = self.case.say
        for step in self._plan_claude():
            step.state = YOURS
        self.case.contacted(self.web)
        covered = {item.number for item in self.items if item.number in self.vouched}
        for item in self.items:
            if item.parent in covered:
                covered.add(item.number)  # a file that comes from a guaranteed one
        if self.items[0].notes.get(
            "catalogue"
        ):  # the same bytes as in the catalogue: its home-made certificate adds nothing
            for found in self.case.findings:
                if found.family == CONTEXT and found.step == "signed" and not found.explained:
                    found.explained = say("this file is the one of the catalogue of Microsoft, byte for byte", "ce fichier est celui du catalogue de Microsoft, à l'octet près")  # fmt: skip
        for number, text in self.left:
            if number not in covered:
                self.case.gap(text, None, next((one.name for one in self.items if one.number == number), ""), unread=True)  # fmt: skip
        own = [
            item
            for item in self.runnable
            if item.runs and item.number not in covered and (not item.notes.get("signed") or item.number == 1)
        ]
        if self.items[0].runs:
            own = [item for item in own if item.number == 1]  # the rest comes with it
        unread = [item for item in own if item.number in self.unread - self.late - self._open_ones()]
        carried = []
        if (
            self.items[0].runs and 1 not in covered
        ):  # a locked program inside an installer is said, and by its name
            carried = [item for item in self._doubtful() if item.number != 1 and item.number not in covered and item.number in self.unread - self.late - self._open_ones()
                       and self._sealed(item)]  # fmt: skip
        self._doubt(own, unread)
        inside = [one for number, (_, one) in self.unlocked.items() if number not in covered]
        for number, (opened, one) in self.unlocked.items():
            if number not in covered and not opened.whole:
                self._doubt_part()
                self.case.gap(f"{Path(one.name).name}{say(':', ' :')} {self._still_closed(opened)}", None, one.name, unread=True)  # fmt: skip
        for item in [*own, *(one for one in inside if one.number not in {number for number, _ in self.left})]:
            if item.number in self.late:
                why = say("its code could not be read by capa", "capa n'a pas su lire son code") if item.number in self.refused else say(
                    "its code is too long to be read to the end", "son code est trop long pour être lu jusqu'au bout")  # fmt: skip
                self.case.gap(say(f"{item.name}: {why}, only some places of it were", f"{item.name} : {why}, seuls certains endroits l'ont été"), None, item.name, unread=True)  # fmt: skip
        self.case.keep("links.txt", "\n".join(dict.fromkeys(self.links)))
        if self.to_read:
            self.case.for_claude(
                "reading",
                "judge",
                say("Read the places that the route points at", "Lire les passages que la route désigne"),
            ).state = YOURS
        self._keep_reading()
        self._known_malware()
        self._silent_registers()
        learning.recall(self.case, self.items)
        self.case.verdict = rules.decide(
            self.case, [item.name for item in own], [item.name for item in [*unread, *carried]][:5]
        )
        self.case.save()

    def _sealed(self, item: Item) -> bool:
        """Small libraries that only point at others import nothing, and hide nothing."""
        packed = self.programs[item.number].packed if item.number in self.programs else ()
        return bool(item.notes.get("protector")) or bool({"random_code", "empty_code"} & set(packed)) or item.size > unpack.READ  # fmt: skip

    def _doubt(self, own: list[Item], unread: list[Item]) -> None:
        """`own`: files that nobody guarantees. The steps that could have done it show it, and so explain the answer."""
        step = self.case.step
        if any(item.kind in ("windows_program", "msi") and not item.notes.get("signed") for item in own):
            self._warn(step("signed"))
        if any(item.notes.get("virustotal") == "unknown" for item in own):
            self._warn(step("virustotal"))
        if unread:  # finding no trace in a code that nobody can read says nothing
            for id in _TRACED:
                place = step(id)
                if place and place.tone == GOOD:
                    place.tone = PLAIN
                    self.case.unable(place, self.case.say(
                        "nothing in the part that can be read, but its real code is locked: this proves nothing",
                        "rien dans la partie lisible, mais son vrai code est verrouillé : cela ne prouve rien"))  # fmt: skip

    def _open_ones(self) -> set[int]:
        """The locked programs whose code could be read once open. Not the ones that held another lock."""
        shut = self.unread - self.late
        return {number for number, (_, inside) in self.unlocked.items() if inside.number not in shut}

    def _doubt_part(self) -> None:
        """Most of the code was read, and not all of it: a green answer would say too much."""
        for id in _TRACED:
            place = self.case.step(id)
            if place and place.state == DONE and place.tone == GOOD:
                place.tone = PLAIN

    def _warn(self, step: Step | None) -> None:
        if step and step.state == DONE:
            self.case.worsen(step, ODD)

    def _read_later(self, path: str, why: str) -> None:
        path, why = plain(path), plain(why)
        with self.case._lock:
            told = self.to_read.setdefault(path, [])
            if why not in told:
                told.append(why)

    def _keep_reading(self) -> None:
        self.case.keep(
            "to-read.txt", "\n".join(f"{path}\n  " + "\n  ".join(why) for path, why in self.to_read.items())
        )

    def _do(self, step: Step, work: Callable[[Step], None]) -> None:
        with self.case.working(step):
            work(step)

    def _after(self, before: list[Future[None]], step: Step, work: Callable[[Step], None]) -> None:
        for job in before:
            job.result()
        self._do(step, work)

    def _plan_reading(self) -> None:
        """What is worth reading depends on what was found inside."""
        say, plan = self.case.say, self.case.plan
        found = {item.kind for item in self.items}
        readable = {item.name: item for item in self.items if item.kind in READABLE and item.size < 3_000_000}
        texts = (
            {name: rules.decode(item.data) for name, item in readable.items()}
            if len(readable) < 5_000
            else {}
        )
        by_name = {item.name: item for item in self.items}
        later = lambda name, why: self._read_later(by_name[name].path, f"{name}, {why}")  # noqa: E731
        self._plan_obeyed(by_name, texts, later)
        left = {
            name: text for name, text in texts.items() if not self.obeyed or name not in self.obeyed.files
        }
        self.few = Obeyed.small(self.case, left, later, rules.FEW)
        if "windows_program" in found:
            plan(
                "abilities",
                "read",
                say("What does it ask Windows for?", "Que demande-t-il à Windows ?"),
                "pefile",
            )
        if found & {
            "windows_program",
            "linux_program",
            "mac_program",
            "script",
            "text",
            "web_page",
            "unknown",
            "jar",
        }:
            self._plan_traces()
        if "script" in found:
            plan(
                "script",
                "read",
                say("What does this script do?", "Que fait ce script ?"),
                "whatwillrun, GuardDog",
            )
        if any(
            item.kind == "windows_program" and item.size < unpack.READ and b"BSJB" in item.data
            for item in self.items[:200]
        ):
            plan("dotnet", "read", say("Can its code be read again?", "Peut-on relire son code ?"), "ILSpy")
        # The pages of help of an installer lead to its site. A document that somebody sends in a ZIP is the thing itself.
        if self.items[0].kind in leads.LEADS or (not self.items[0].runs and found & set(leads.LEADS)):
            plan("leads", "read", say("Where do its links lead?", "Où mènent ses liens ?"),
                 say("filters and public registers", "filtres et registres publics"))  # fmt: skip
        if found & set(DOCUMENTS):
            plan(
                "document",
                "read",
                say("Does this document start something?", "Ce document lance-t-il quelque chose ?"),
                "oletools",
            )
        if found & {"windows_program", "linux_program"} and not self.quick:
            plan(
                "capa",
                "read",
                say("What is its code able to do?", "De quoi son code est-il capable ?"),
                "capa",
            )
            plan(
                "floss",
                "read",
                say("What does it hide in its code?", "Que cache-t-il dans son code ?"),
                "FLOSS",
            )
        if "windows_program" in found and not self.quick:
            plan("reverse", "read", say("What does its code do at the places that matter?", "Que fait son code aux endroits qui comptent ?"),
                 say("Its instructions, read with capstone", "Ses instructions, lues avec capstone"))  # fmt: skip

    def _plan_obeyed(
        self, items: dict[str, Item], texts: dict[str, str], later: Callable[[str, str], None]
    ) -> None:
        """A skill, a plugin or the rules of an AI, wherever they stand."""
        told = agents.obeyed(items, texts)
        if not told:
            return
        say, plan = self.case.say, self.case.plan
        self.obeyed = Obeyed(self.case, told, texts, lambda name: items[name].data, later)
        plan(
            "obeyed", "read", say("What does it make the AI do?", "Que fait-il faire à l'IA ?"), "whatwillrun"
        )
        plan("asked", "read", say("What does it ask to bring from the internet?", "Que demande-t-il d'aller chercher sur internet ?"), "whatwillrun")  # fmt: skip

    def _obeyed(self, step: Step) -> None:
        assert self.obeyed
        self.obeyed.read(step)

    def _asked(self, step: Step) -> None:
        assert self.obeyed
        self.obeyed.follow(step, lambda: chain(self.web), weigh)

    def _plan_traces(self) -> None:
        """One reading, and four questions: each gets its own answer."""
        say, plan = self.case.say, self.case.plan
        mine = say("The list of traces of whatwillrun", "La liste de traces de whatwillrun")
        plan("traces", "read", say("Does it look for passwords or accounts?", "Cherche-t-il des mots de passe ou des comptes ?"), mine)  # fmt: skip
        plan("sends", "read", say("Does it send something to somebody, or let them in?", "Envoie-t-il quelque chose à quelqu'un, ou le laisse-t-il entrer ?"), mine)  # fmt: skip
        plan("exits", "read", say("Where would what it takes go?", "Où partirait ce qu'il prendrait ?"),
             say("Its text, and the public registers", "Son texte, et les registres publics"))  # fmt: skip
        plan("guards", "read", say("Does it touch the protections of the PC?", "Touche-t-il aux protections du PC ?"), mine)  # fmt: skip
        plan("habits", "read", say("Does it settle in the PC, or bring something else?", "S'installe-t-il pour rester, ou va-t-il chercher autre chose ?"), mine)  # fmt: skip
        plan("covert", "read", say("Does it hide, lie, or use the PC for itself?", "Se cache-t-il, ment-il, ou se sert-il du PC pour lui ?"), mine)  # fmt: skip
        plan("nature", "read", say("Is it a tool for cheating, or one that reaches the heart of Windows?", "Est-ce un outil de triche, ou qui touche au cœur de Windows ?"), mine)  # fmt: skip

    def _tell_traces(self, step: Step, told: dict[str, str], where: str) -> None:
        """Each question of the traces gets its answer, in the same words as the question."""
        say = self.case.say
        nothing = {
            "traces": say(f"no: {where} names no place where passwords or accounts are kept", f"non : {where} ne cite aucun endroit où sont rangés des mots de passe ou des comptes"),
            "guards": say(f"no: {where} holds no command that cuts a protection", f"non : {where} ne contient aucune commande qui coupe une protection"),
            "sends": say(f"no: {where} names no hidden channel, and no program that drives a PC from afar", f"non : {where} ne cite aucun salon ou dépôt anonyme, ni programme qui pilote un PC à distance"),
            "habits": say(f"no: no sign of it in {where}", f"non : aucun signe dans {where}"),
            "covert": say(f"no: no sign of it in {where}", f"non : aucun signe dans {where}"),
            "nature": say(f"no: nothing of that kind in {where}", f"non : rien de ce genre dans {where}"),
        }  # fmt: skip
        for id, quiet in nothing.items():
            place = self.case.step(id)
            if not place:
                continue
            if place is step:
                step.result = told.get(id, "") or quiet
                self.case.good(step)
            else:
                with self.case.working(place):
                    place.result = told.get(id, "") or quiet
                    self.case.good(place)

    def _place(self) -> str:
        return "Windows" if system.defender() else self.case.say("The system", "Le système")

    @property
    def runnable(self) -> list[Item]:
        """The files that would run, the biggest programs first. Libraries come last."""
        order = {"windows_program": 0, "msi": 0, "script": 1, "shortcut": 1}
        library = rules.LIBRARY
        # Nobody else has ever seen what I opened myself.
        mine = [item for item in self.items if not item.notes.get("unlocked")]
        found = [item for item in mine if item.runs or item.kind in ("ole", "ooxml", "pdf")]
        return sorted(
            found,
            key=lambda one: (
                one.name.lower().endswith(library),
                order.get(one.kind, 2),
                one.depth,
                -one.size,
            ),
        )

    def _show_items(self) -> None:
        rows = []
        for item in self.items:
            row = {name: value for name, value in vars(item).items() if name not in ("path", "kept")}
            row |= {"disguises": list(item.disguises), "notes": dict(item.notes)}
            rows.append(row | {"vouched": self.vouched.get(item.number, "")})
        self.case.items = rows
        self.case.save()

    # Identify

    def _type(self, step: Step) -> None:
        main, say = self.items[0], self.case.say
        words = [rules.kind_name(main.kind, self.case.lang)]
        told = self._detect(main)
        if not self.tools["diec"].path():
            step.by = say("The start of the file", "Le début du fichier")
        words += told[:3]
        step.result = ", ".join(words) + f", {rules.size(main.size, self.case.lang)}"
        for trick in main.disguises:
            weight = SERIOUS if trick in ("spaces", "not_what_it_says") else PROOF
            self.case.find(weight, "disguise", rules.trick(trick, self.case.lang), step, main.name)
        locked = main.notes.get("protector")
        if locked:
            self.unread.add(main.number)
            self.case.find(NOTE, "hidden", say(f"Its code is locked by a protector ({locked})",
                                               f"Son code est verrouillé par un protecteur ({locked})"), step)  # fmt: skip

    def _detect(self, item: Item) -> list[str]:
        """The compiler, the installer or the protector, according to Detect It Easy."""
        path = self.tools["diec"].path()
        if not path or item.size > unpack.READ:
            return []
        asked = run([str(path), "-j", "-d", "-u", item.path], 60)
        try:
            detects = json.loads(asked.text).get("detects") or []
        except ValueError:
            return []
        self.case.keep(f"diec-{item.number}.json", asked.out)
        order = ("protector", "packer", "cryptor", "installer", "sfx", "compiler", "language", "linker")
        values = [value for found in detects for value in found.get("values") or ()]
        values = [v for v in values if str(v.get("type", "")).lower().strip("~() ") in order]
        values = [v for v in values if str(v.get("name", "")).lower() not in ("generic", "unknown", "")]
        values.sort(key=lambda v: order.index(str(v["type"]).lower().strip("~() ")))
        named = [
            str(v["name"]) for v in values if str(v["type"]).lower().strip("~() ") in ("protector", "cryptor")
        ]
        if item.kind == "windows_program" and item.size < unpack.READ and not self._program(item).dotnet:
            named = [
                one for one in named if not one.startswith(".NET")
            ]  # they lock .NET programs only: here it is a mistake
            if "VMProtect" in named and not locks.shaped(item.data):
                named.remove("VMProtect")  # it always adds a place for its own code, and there is none
                values = [v for v in values if str(v["name"]) != "VMProtect"]
            values = [v for v in values if not (str(v["name"]).startswith(".NET") and str(v["type"]).lower().strip("~() ") in ("protector", "cryptor"))]  # fmt: skip
        if named:
            item.notes["protector"] = named[0]
        return list(dict.fromkeys(f"{v['name']} {v.get('version') or ''}".strip() for v in values))

    def _came(self, step: Step) -> None:
        say = self.case.say
        told = system.came_from(Path(self.items[0].path))
        address = told.get("HostUrl") or told.get("ReferrerUrl") or ""
        if address.startswith("http"):
            step.result = say(f"downloaded from {_site(address)}", f"téléchargé depuis {_site(address)}")
            self.links += [value for value in told.values() if value.startswith("http")]
        elif told.get("ZoneId") == "3":
            step.result = say(
                "from the internet: Windows did not keep the address",
                "d'internet : Windows n'a pas gardé l'adresse",
            )
        else:
            step.result = say(
                "Windows kept no note of where it came from", "Windows n'a gardé aucune note de sa provenance"
            )

    def _signed(self, step: Step) -> None:
        say, main = self.case.say, self.items[0]
        targets = [item for item in self.runnable if item.kind in ("windows_program", "msi")][:200]
        if main.kind not in ("windows_program", "msi") and not targets:
            self.case.skip(
                step,
                say(
                    "not looked at: I only read the signature of Windows programs",
                    "pas regardé : je ne lis que la signature des programmes Windows",
                ),
            )
            return
        if sys.platform != "win32":
            self.case.unable(
                step, say("only Windows can check a signature", "seul Windows sait vérifier une signature")
            )
            return
        answers = system.signatures([Path(item.path) for item in targets], self.case.folder)
        if not answers:
            self.case.fail(step, say("Windows did not answer", "Windows n'a pas répondu"))
            return
        own, inside = "", []  # the thing itself, then the files that it carries
        for item in targets:
            told = answers.get(str(Path(item.path)), {})
            state = told.get("status", "")
            who = re.search(r"(?:^|, )(?:O|CN)=\"?([^,\"]+)", told.get("subject", ""))
            line = name = who[1] if who else "?"
            item.notes["signed"] = name if state == "Valid" else ""
            if state in ("HashMismatch", "NotTrusted", "UnknownError") and told.get("subject"):
                line = self._bad_signature(step, item, name, state, told.get("message", ""), told.get("chain", ""))  # fmt: skip
            elif state != "Valid":
                line = ""
            if item is main:
                own = line
            elif line and line not in inside:
                inside.append(line)
        inside = [line for line in inside if line != own]
        bare = sum(not item.notes.get("signed") for item in targets if item is not main)
        if inside and bare:
            inside = [*inside[:4], say(f"{bare} file(s) not signed", f"{bare} fichier(s) sans signature")]
        carried = ", ".join(inside[:5])
        if main in targets and (own or inside):
            step.result = own or say(
                f"nobody signed {Path(main.name).name}", f"personne n'a signé {Path(main.name).name}"
            )
            step.result += say(f". What it carries: {carried}", f". Ce qu'il contient : {carried}") if carried else ""  # fmt: skip
        else:
            step.result = carried or say("nobody: no publisher puts its name to it. Many small honest programs are in this case",
                                         "personne : aucun éditeur n'y met son nom. Beaucoup de petits programmes honnêtes sont dans ce cas")  # fmt: skip
        if main.notes.get("signed") or (main not in targets and not bare):
            self.case.good(step)

    def _bad_signature(
        self, step: Step, item: Item, name: str, state: str, message: str, chain: str = ""
    ) -> str:
        """Three different things: a file changed after its signature, a certificate taken back, and one that anybody can make."""
        say, find = self.case.say, self.case.find
        if state == "HashMismatch":
            find(SERIOUS, "signature", say(f"The file was changed after {name} signed it", f"Le fichier a été modifié après la signature de {name}"), step, item.name, kind="tricks")  # fmt: skip
            return say(
                f"the file was changed after {name} signed it",
                f"le fichier a été modifié après la signature de {name}",
            )
        if state == "NotTrusted" or re.search(r"\b(ExplicitDistrust|Revoked)\b", chain) or re.search(r"(?i)revok|révoqu|distrust|approuv\w+ explicitement", message):  # fmt: skip
            find(SERIOUS, "signature", say(f"The certificate of {name} was taken back or is refused by Windows", f"Le certificat de {name} a été retiré, ou Windows le refuse"), step, item.name)  # fmt: skip
            return say(f"certificate refused ({name})", f"certificat refusé ({name})")
        brand = next((one for one in (*(one for one in sites.BRANDS if len(one) >= 5), *_MAKERS) if re.search(rf"(?i)(?<!\w){re.escape(one)}(?!\w)", name)), "")  # fmt: skip
        if re.search(r"\bNotTimeValid\b", chain) and not re.search(
            r"\b(UntrustedRoot|PartialChain)\b", chain
        ):
            find(SERIOUS, CONTEXT, say(f"The certificate of {name} was over before the signature was dated: Windows no longer recognises it",
                 f"Le certificat de {name} est périmé et la signature n'est pas datée : Windows ne la reconnaît plus"), step, item.name)  # fmt: skip
            return say(
                f"{name}, with a certificate that is out of date", f"{name}, avec un certificat périmé"
            )
        if brand:
            find(SERIOUS, "signature", say(f"It is signed in the name of {name}, with a certificate that Windows does not recognise: anybody can make such a one",
                 f"Il est signé au nom de {name}, avec un certificat que Windows ne reconnaît pas : n'importe qui peut en fabriquer un"), step, item.name, kind="tricks")  # fmt: skip
        else:
            find(SERIOUS, CONTEXT, say(f"It is signed by {name}, with a certificate that nobody guarantees: this is worth no more than no signature",
                 f"Il est signé par {name}, avec un certificat que personne ne garantit : cela ne vaut pas mieux que pas de signature"), step, item.name)  # fmt: skip
        return say(
            f"{name}, with a certificate that nobody guarantees",
            f"{name}, avec un certificat que personne ne garantit",
        )

    # Open

    def _open(self, step: Step) -> None:
        say, main = self.case.say, self.items[0]
        seven = self._seven()
        waiting, told, shown = [main], [], time.monotonic()
        self.ahead = {}
        with ThreadPoolExecutor(8) as pool:
            while waiting:
                for one in waiting[:16] if seven else ():  # an installer can hold a thousand small archives
                    if (
                        one.number not in self.ahead
                        and one.kind in kinds.OPENS
                        and one.depth < unpack.DEEPEST
                    ):
                        self.ahead[one.number] = pool.submit(self._take_out, one, seven)
                item = waiting.pop(0)
                if item.depth >= unpack.DEEPEST or len(self.items) > unpack.MOST_FILES:
                    self.case.gap(
                        say(
                            f"{item.name}: too many levels, not opened",
                            f"{item.name} : trop de niveaux, pas ouvert",
                        ),
                        step,
                        unread=True,
                    )
                    continue
                before = len(self.items)
                try:
                    form = self._open_one(item, seven, step)
                except Exception as error:  # a damaged archive must not hide the next ones
                    form = ""
                    self._closed(item, step, f"{type(error).__name__}")
                new = self.items[before:]
                if form and new:
                    told.append(f"{form} ({len(new)})")
                waiting += [one for one in new if self._worth_opening(one)]
                if new and time.monotonic() - shown > 1:  # for the panel. All the files are written each time
                    self._show_items()
                    shown = time.monotonic()
        self._show_items()
        inside = self.items[1:]
        if not inside:
            step.result = say(
                "a single file: I found no other one inside",
                "un seul fichier : je n'en ai trouvé aucun autre à l'intérieur",
            )
            return
        running = sum(item.runs for item in inside)
        step.result = say(
            f"{len(inside)} file(s), {running} that can run",
            f"{len(inside)} fichier(s), dont {running} qui se lance(nt)",
        )
        step.result += f" · {' > '.join(dict.fromkeys(told))}"
        for item in inside:
            for trick in item.disguises:
                if trick != "not_what_it_says":
                    self.case.find(
                        PROOF if trick != "spaces" else SERIOUS,
                        "disguise",
                        rules.trick(trick, self.case.lang),
                        step,
                        item.name,
                    )

    def _worth_opening(self, item: Item) -> bool:
        name = item.name.lower()
        return (
            item.kind in kinds.OPENS
            or item.kind in ("ooxml", "mail")
            or (item.kind in ("unknown", "text") and kinds.extension(item.name) in kinds.ARCHIVES)
            or name.endswith(".asar")
            or (item.kind in ("linux_program", "mac_program") and _squeezed(item))
            or (
                item.kind == "windows_program"
                and (
                    (item.size > 200_000 and not name.endswith(rules.LIBRARY))
                    or item.notes.get("unlocked")
                    or _hollow(item)
                    or _squeezed(item)
                )
            )
        )

    def _seven(self) -> str:
        path = self.tools["7z"].path()
        usual = Path("C:/Program Files/7-Zip/7z.exe")
        return str(path or (usual if usual.is_file() else "") or find("7zz") or find("7z") or "")

    def _open_one(self, item: Item, seven: str, step: Step) -> str:
        say = self.case.say
        folder, carried = self.case.folder / "files" / str(item.number), ""
        if item.name.lower().endswith(".asar") and item.size < unpack.READ:
            data = item.data
            if unpack.is_asar(item.name, data):
                self._keep_all(item, folder, unpack.asar(data))
                return "Electron"
        if item.kind == "windows_program" and item.size < unpack.READ:
            data = item.data
            self._keep_all(item, folder, _python(item, data))
            if item.notes.get("made_with"):
                return "PyInstaller"
            told = self._program(item, data)
            self._keep_all(item, folder, [*told.inside, *_carried(item, data, told.inside)])
            told.inside = [(name, b"") for name, _ in told.inside]  # they are on the disk now
            if inno.made_with_it(data):
                return self._inno(item, folder, step)
            closed = (locks.hollow(data) or locks.squeezed(data)) and not item.notes.get("unlocked")
            carried = self._unlock(item, data, folder) if closed else ""
            carried = "zstd" if self._unfold(item, data, folder, seven, step) else carried
        if (
            item.kind in ("linux_program", "mac_program")
            and _squeezed(item)
            and not item.notes.get("unlocked")
        ):
            return self._unlock(item, item.data, folder)
        if item.kind == "mail":
            self._keep_all(item, folder, attachments(item.data))
            return "mail"
        if not seven:
            if item.kind in kinds.OPENS or self._worth_opening(item):
                self.case.gap(
                    say(
                        f"{item.name} was not opened: 7-Zip is missing",
                        f"{item.name} n'a pas été ouvert : il manque 7-Zip",
                    ),
                    step,
                )
            return ""
        early = self.ahead.pop(item.number, None)
        form, listed, out = early.result() if early else self._take_out(item, seven)
        if form in PROGRAMS:  # the sections of a program are not files
            if item.kind in kinds.OPENS or kinds.extension(item.name) in kinds.ARCHIVES:
                self._closed(item, step)
            return carried
        only = None
        if (form == "locked" or any(one.locked for one in listed)) and not self.password:
            self.case.gap(say(f"{item.name} is closed by a password: give it to me with --password",
                              f"{item.name} est fermé par un mot de passe : donnez-le-moi avec --password"), step, item.name, unread=True)  # fmt: skip
            self.case.find(NOTE, "hidden", say(
                "An archive with a password hides its content from antivirus engines",
                "Une archive à mot de passe cache son contenu aux antivirus"), step, item.name)  # fmt: skip
            only = [one.name for one in listed if not one.locked]
            if not only:
                return say("locked", "verrouillé")
        if sum(one.size for one in listed) > self.room or len(listed) > unpack.MOST_FILES:
            open_ones = [one.name for one in listed if only is None or one.name in only]
            only = [name for name in open_ones if kinds.extension(name) in kinds.RUNS][:2_000]
            self.case.gap(say(f"{item.name} is too big ({len(listed)} files): only what can run was taken out",
                              f"{item.name} est trop gros ({len(listed)} fichiers) : je n'en ai sorti que ce qui peut se lancer"), step)  # fmt: skip
            if not only:
                return form
        draft = folder / "out"
        if out and (only or out.too_much):
            shutil.rmtree(draft, ignore_errors=True)
            out = None
        out = out or unpack.extract(seven, item.path, draft, self.password, only, self.room)
        single = kinds.extension(item.name) == "lzma" or item.kind in (
            "gzip",
            "bzip2",
            "xz",
            "zstd",
            "archive",
        )
        alone = out.count == 1 and single
        taken = []
        # 7-Zip writes setup.bat_ for "setup.bat.", and Windows gives setup.bat to the person.
        written = {re.sub(r"[ .]+(?=/|$)", lambda end: "_" * len(end[0]), one.name.replace("\\", "/")): one.name.replace("\\", "/")
                   for one in listed}  # fmt: skip
        # "setup.bat_" beside "setup.bat.": nobody can tell which copy is which.
        given = {one.name.replace("\\", "/") for one in listed}
        twins = len(written) < len(given) or any(
            name != real and name in given for name, real in written.items()
        )
        for path in sorted(draft.rglob("*")):
            name = str(path.relative_to(draft)).replace("\\", "/")
            name = written.get(name, name)
            if (
                alone and item.number != 1 and name == Path(item.path).stem
            ):  # named after my copy, whose name says nothing
                name = Path(item.name.replace("\\", "/")).name
            ending = kinds.extension(name)
            if (
                alone and ending in kinds.ARCHIVES and ending == kinds.extension(item.name)
            ):  # setup.bat.xz holds setup.bat
                name = name.rpartition(".")[0] + (".tar" if ending in ("tgz", "txz", "tbz2") else "")
            taken.append((path, name))
        self.room -= self._adopt(item, taken)
        if item.kind == "windows_program":
            return (
                form  # an installer keeps its program outside of its archive: nobody guarantees it for that
            )
        links = sum(one.link for one in listed)
        if out.wrong_password:
            self._closed(
                item, step, say("this password is not the right one", "ce mot de passe n'est pas le bon")
            )
        elif out.too_much:
            self._closed(item, step, say("it becomes too big", "il devient trop gros"))
        elif twins or out.count < (len(only) if only else len(listed) - links) or not (out.whole or (links and out.only_links)):  # fmt: skip
            self._closed(item, step)
        elif item.kind == "tar" and only is None and not links and unpack.only_files(Path(item.path)):
            item.notes["opened"] = "whole"  # a tar adds nothing to its files: they are read one by one
        return form

    def _take_out(self, item: Item, seven: str) -> tuple[str, list[unpack.Listed], unpack.Out | None]:
        """What 7-Zip sees inside, and its files when the archive is small: a big one is weighed first."""
        form, listed = unpack.contents(seven, item.path, self.password)
        small = len(listed) <= 1_000 and sum(one.size for one in listed) <= SMALL
        if form in (*PROGRAMS, "locked") or not small or any(one.locked for one in listed):
            return form, listed, None
        folder = self.case.folder / "files" / str(item.number) / "out"
        return form, listed, unpack.extract(seven, item.path, folder, self.password, None, SMALL)

    def _unlock(self, item: Item, data: bytes, folder: Path) -> str:
        """A program whose code is not on the disk. What comes out is read by every other step, like any other file."""
        say = self.case.say
        step = self.case.plan("unlock", "open", say("Its code is locked: can it be opened here?", "Son code est verrouillé : peut-on l'ouvrir ici ?"),
                              "whatwillrun")  # fmt: skip
        before, name, opened = step.result, Path(item.name), None
        with self.case.working(step):
            why, count = "", len(self.items)
            if locks.squeezed(data[:4_096], data[-4_096:]):
                opened, why = self._unsqueeze(item, folder)
            opened = (locks.vmprotect(opened.data) or opened) if opened else locks.vmprotect(data)
            if opened:
                self._keep_all(item, folder, [(f"{name.stem}-unlocked{name.suffix}", opened.data)])
            if not opened or len(self.items) == count:
                told = why or say("no: I only know how to open UPX, and VMProtect up to 3.10. This lock opens once the program runs, and nothing is run here",
                                  "non : je ne sais ouvrir qu'UPX, et VMProtect jusqu'à la 3.10. Ce verrou s'ouvre quand le programme tourne, et rien n'est lancé ici")  # fmt: skip
                step.result = " · ".join(filter(None, [before, told if item.number == 1 else f"{name.name}{say(':', ' :')} {told}"]))  # fmt: skip
                self.unread.add(item.number)
                if not self.unlocked:
                    self.case.unable(step, step.result)
                return ""
            inside = self.items[count]
            inside.notes["unlocked"] = opened.by
            self.unlocked[item.number] = opened, inside
            size = rules.size(opened.size, self.case.lang)
            told = say(f"yes, the compression of {opened.by} was undone without running anything: {size} came out",
                       f"oui, la compression de {opened.by} a été défaite sans rien lancer : {size} en sont sortis")  # fmt: skip
            told += "" if opened.whole else f". {self._still_closed(opened)}"
            step.result = " · ".join(filter(None, [before, told if item.number == 1 else f"{name.name}{say(':', ' :')} {told}"]))  # fmt: skip
        return opened.by if opened else ""

    def _unsqueeze(self, item: Item, folder: Path) -> tuple[locks.Opened | None, str]:
        """UPX undoes what UPX did, unless somebody changed the file on purpose so that it cannot."""
        say, tool = self.case.say, self.tools["upx"].path()
        if not tool:
            return None, say("no: it is compressed with UPX, and the tool that undoes it is not installed", "non : il est compressé avec UPX, et l'outil qui la défait n'est pas installé")  # fmt: skip
        folder.mkdir(parents=True, exist_ok=True)
        opened = locks.upx(str(tool), Path(item.path), folder / "upx.part", self.room)
        if not isinstance(opened, str):
            return opened, ""
        if opened == "other":
            return None, say("no: it holds the mark of UPX, and UPX does not recognise it", "non : il porte la marque d'UPX, et UPX ne le reconnaît pas")  # fmt: skip
        if opened == "changed":
            self.case.find(NOTE, "hidden", say(
                "It is compressed with UPX, then was changed so that UPX itself can no longer open it",
                "Il est compressé avec UPX, puis a été modifié pour qu'UPX lui-même ne puisse plus l'ouvrir"), None, item.name)  # fmt: skip
            return None, say("no: it is compressed with UPX, and was changed so that it cannot be undone", "non : il est compressé avec UPX, et a été modifié pour qu'on ne puisse pas la défaire")  # fmt: skip
        return None, say("no: it is compressed with UPX, and becomes too big or takes too long", "non : il est compressé avec UPX, et devient trop gros ou prend trop de temps")  # fmt: skip

    def _still_closed(self, opened: locks.Opened) -> str:
        """What the lock keeps, counted: a person must not take a part for the whole."""
        say = self.case.say

        def number(value: int) -> str:
            return (say("more than ", "plus de ") if opened.cut else "") + f"{value:,}".replace(
                ",", say(",", "\u202f")
            )

        among = (
            say(f" out of {number(opened.functions)}", f" sur {number(opened.functions)}")
            if opened.functions
            else ""
        )
        kept = say(f"{number(opened.kept)} function(s){among} stay in a language that only {opened.by} understands",
                   f"{number(opened.kept)} fonction(s){among} reste(nt) dans un langage que seul {opened.by} comprend") if opened.kept else ""  # fmt: skip
        hidden = say(f"{number(opened.hidden)} call(s) to Windows do not say what they ask for",
                     f"{number(opened.hidden)} appel(s) à Windows ne dise(nt) pas ce qu'il(s) demande(nt)") if opened.hidden else ""  # fmt: skip
        first = say(
            f"the code that {opened.by} runs first was not read",
            f"le code que {opened.by} lance en premier n'a pas été lu",
        )
        return say(", and ", ", et ").join(filter(None, [kept, hidden])) or first

    def _unfold(self, item: Item, data: bytes, folder: Path, seven: str, step: Step) -> int:
        """Take out the files that a program keeps compressed in its own data. How many could be read.

        7-Zip gets them all at once: programs made with Bun hold hundreds of small pieces, which need a
        dictionary of Bun and stay closed. They make one line, and not one alarm each.
        """
        began = time.monotonic()
        places = list(unpack.frames(data, began + self.searching))
        self.searching -= (
            time.monotonic() - began
        )  # for the whole check: an archive can hold many such programs
        if self.searching <= 0:
            self.left.append((item.number, self.case.say(
                f"{item.name}: its data was made to be too long to search", f"{item.name} : ses données sont faites pour être trop longues à fouiller")))  # fmt: skip
        if not places:
            return 0
        opened, out = 0, None
        if seven:
            draft = folder / "frames"
            draft.mkdir(parents=True, exist_ok=True)
            for number, (start, end) in enumerate(places[:MOST_FRAMES], 1):
                (draft / f"{number}.zst").write_bytes(data[start:end])
            out = unpack.extract(seven, str(draft / "*.zst"), folder / "unfolded", room=self.room)
            shutil.rmtree(draft, ignore_errors=True)
            taken = []
            for number in range(1, len(places) + 1):
                path = folder / "unfolded" / str(number)
                if not path.is_file():
                    continue
                if str(number) in out.failed or out.too_much or not path.stat().st_size:
                    path.unlink(missing_ok=True)
                    continue
                taken.append((path, f"{Path(item.name).stem}-{number}"))
            self.room -= self._adopt(item, taken)
            opened = len(taken)
        if out and out.too_much:
            self._closed(item, step, self.case.say("it becomes too big", "il devient trop gros"))
        elif opened < len(places):
            count = len(places) - opened
            self.left.append((item.number, self.case.say(
                f"{item.name}: {count} compressed piece(s) of its data could not be opened",
                f"{item.name} : une partie de ses données compressées n'a pas pu être ouverte ({count} fois)")))  # fmt: skip
        return opened

    def _inno(self, item: Item, folder: Path, step: Step) -> str:
        """7-Zip does not open the installers made with Inno Setup: one honest installer out of six is one of them."""
        say, path = self.case.say, self.tools["innounp"].path()
        if not path:
            self.case.gap(say(f"{item.name} is an installer made with Inno Setup, and the tool that opens them is missing",
                              f"{item.name} est un installateur fait avec Inno Setup, et l'outil qui les ouvre n'est pas là"), step, unread=True)  # fmt: skip
            return ""
        out, taken = inno.extract(str(path), item.path, folder / "inno", self.password, self.room)
        self.room -= self._adopt(item, taken)
        if out.script:
            self.case.keep(f"setup-{item.number}.txt", out.script)
        if out.wrong_password:
            self._closed(item, step, say("a password is needed: give it with --password", "il faut un mot de passe : donnez-le avec --password"))  # fmt: skip
        elif not taken or out.too_much or not out.whole:
            self._closed(
                item, step, say("it becomes too big", "il devient trop gros") if out.too_much else ""
            )
        if item.number == 1 or self.items[0].kind == "zip":
            for text, how in inno.plans(out, self.case.lang):
                self.case.expect(text, how)
        if (
            taken and out.whole
        ):  # its own code is the same in every installer of this kind: what it carries is read
            item.notes["made_with"] = "Inno Setup"
        return "Inno Setup" if taken else ""

    def _program(self, item: Item, data: bytes | None = None) -> program.Program:
        """Four steps ask for the same one, and a big one takes seconds."""
        if item.number not in self.known:
            self.known[item.number] = program.read(item.data if data is None else data)
        return self.known[item.number]

    def _closed(self, item: Item, step: Step, why: str = "") -> None:
        """An archive of which a part stayed closed: nobody looked at what is there."""
        reason = f" ({why})" if why else ""
        self.case.gap(
            self.case.say(
                f"{item.name} could not be opened entirely{reason}",
                f"{item.name} n'a pas pu être ouvert en entier{reason}",
            ),
            step,
            item.name,
            unread=True,
        )

    def _keep_all(self, parent: Item, folder: Path, parts: Iterable[tuple[str, bytes]]) -> None:
        """Write what my own readers took out of a file, then take it in."""
        written: list[tuple[Path, str]] = []
        try:
            for name, body in parts:
                number = len(self.items) + len(written) + 1
                if number > unpack.MOST_FILES + 1 or len(body) > self.room:
                    self.case.gap(self.case.say(f"{parent.name} holds too many files, or too big: the rest was not read",
                                                f"{parent.name} contient trop de fichiers, ou trop gros : le reste n'a pas été lu"))  # fmt: skip
                    return
                self.room -= len(body)
                folder.mkdir(parents=True, exist_ok=True)
                path = folder / f"{number}.part"
                path.write_bytes(body)
                written.append((path, name))
        finally:  # what came out before a damaged part is looked at too
            self._adopt(parent, written)

    def _adopt(self, parent: Item, taken: list[tuple[Path, str]]) -> int:
        """Take files in, under a name that a double click cannot start. How many bytes they hold.

        Several at once: Windows scans each file when it is opened, and an installer holds thousands of them.
        """

        def one(place: int, told: tuple[Path, str]) -> Item | OSError | None:
            path, name = told
            try:
                if path.is_symlink() or not path.is_file():
                    return None
                # Not made from its own name: setup.bat.part beside setup.bat would keep the second one out of the check.
                safe = path.with_name(f"{parent.number}-{place}.{secrets.token_hex(4)}.part")
                path.rename(safe)
                return unpack.describe(0, safe, name, parent.number, parent.depth + 1)
            except OSError as error:
                return error

        size, names, removed = 0, {item.name for item in self.items}, []
        with ThreadPoolExecutor(8) as pool:
            for (_, name), item in zip(taken, pool.map(one, range(len(taken)), taken), strict=True):
                if isinstance(item, Item):
                    item.number = len(self.items) + 1
                    if (
                        item.name in names
                    ):  # each archive can hold a run.bat: the signs of one never replace those of another
                        item.name = f"{parent.name}/{item.name}"
                    if item.name in names:
                        item.name = f"{item.number}/{item.name}"
                    names.add(item.name)
                    self.items.append(item)
                    size += item.size
                elif getattr(item, "winerror", 0) in (
                    225,
                    226,
                ):  # Windows refuses to open a file in which its antivirus sees a virus
                    removed.append(name)
                elif item:
                    self.case.gap(self.case.say(f"{name} could not be read", f"{name} n'a pas pu être lu"), None, name, unread=True)  # fmt: skip
        self._removed(parent, removed)
        return size

    def _removed(self, parent: Item, names: list[str]) -> None:
        """What the antivirus of the PC took away before anybody could read it: its opinion, and a hole in the check."""
        if not names:
            return
        say, count, alone = self.case.say, len(names), len(names) == 1
        shown = ", ".join(names[:SHOWN]) + ("…" if count > SHOWN else "")
        self.case.find(SERIOUS, "antivirus", say(
            "The antivirus of this PC removed this file when it was taken out: one antivirus alone is no proof" if alone else
            f"The antivirus of this PC removed {count} of its files when they were taken out: one antivirus alone is no proof",
            "L'antivirus de ce PC a retiré ce fichier dès sa sortie : un antivirus seul n'est pas une preuve" if alone else
            f"L'antivirus de ce PC a retiré {count} de ses fichiers dès leur sortie : un antivirus seul n'est pas une preuve"),
            None, names[0] if alone else parent.name, counted=True)  # fmt: skip
        self.case.gap(say(f"{shown} could not be read: the antivirus of this PC removed it" if alone else f"{count} files could not be read, the antivirus of this PC removed them: {shown}",
                          f"{shown} n'a pas pu être lu : l'antivirus de ce PC l'a retiré" if alone else f"{count} fichiers n'ont pas pu être lus, l'antivirus de ce PC les a retirés : {shown}"),
                      None, names[0] if alone else parent.name, unread=True)  # fmt: skip

    # Known

    def _antivirus(self, step: Step) -> None:
        say, main = self.case.say, self.items[0]
        state, names, ran = system.scan(Path(main.path))
        if ran.out:
            self.case.keep("antivirus.txt", ran.out)
        if state == "found":
            sure = [name for name in names if not rules.vague_threat(name)]
            step.result = ", ".join(names[:SHOWN]) or say("a threat", "une menace")
            if sure:
                step.result += say(
                    ". One antivirus alone is no proof", ". Un antivirus seul n'est pas une preuve"
                )
                self.case.find(SERIOUS, "antivirus", say(f"{step.by} calls it {', '.join(sure[:SHOWN])}: one antivirus alone is no proof",
                               f"{step.by} l'appelle {', '.join(sure[:SHOWN])} : un antivirus seul n'est pas une preuve"), step, counted=True)  # fmt: skip
            else:
                step.result += say(
                    ", a name that does not say what it does", ", un nom qui ne dit pas ce qu'il fait"
                )
                self.case.find(SERIOUS, "antivirus", say(
                    f"{step.by} distrusts it, without saying what it does ({', '.join(names[:SHOWN])})",
                    f"{step.by} s'en méfie, sans dire ce qu'il fait ({', '.join(names[:SHOWN])})"), step, counted=True)  # fmt: skip
        elif state == "clean":
            step.result = say("no threat known", "aucune menace connue")
            guard = system.guard() if system.defender() else None
            if guard and guard.age > system.STALE:
                step.tone = ODD
                step.result += say(f", but its lists are {guard.age} days old", f", mais ses listes ont {guard.age} jours")  # fmt: skip
            self.case.good(step)
        elif state == "none":
            self.case.unable(step, say(f"{step.by} is switched off: the other steps do the work",
                                       f"{step.by} est coupé : les autres étapes font le travail")
                           if system.defender() else say("no antivirus to ask", "pas d'antivirus à interroger"))  # fmt: skip
        else:
            self.case.fail(step, say("it did not answer", "il n'a pas répondu"))

    def _yara(self, step: Step) -> None:
        say = self.case.say
        found = rules.yara(self.tools["yara-forge"], self.items)
        if found is None:
            self.case.unable(step, say("the rules are not installed", "les règles ne sont pas installées"))
            self.case.gap(say("The YARA rules are missing", "Il manque les règles YARA"), step)
            return
        count, hits, late = found
        step.by = f"YARA Forge ({count:,} {say('rules', 'règles')})".replace(",", " ")
        for item, name, score, what, link in hits:
            weight = NOTE if name in rules.ORDINARY_PARTS else self._yara_weight(item, score)
            self.case.find(
                weight,
                "yara",
                f"{name} : {what}" if self.case.lang == "fr" else f"{name}: {what}",
                step,
                item.name,
                link,
            )
        heavy = [name for item, name, score, *_ in hits if name not in rules.ORDINARY_PARTS and self._yara_weight(item, score) != NOTE]  # fmt: skip
        light = [name for _, name, *_ in hits if name not in heavy]
        step.result = (
            (say("yes: ", "oui : ") + ", ".join(list(dict.fromkeys(heavy))[:SHOWN]))
            if heavy
            else say(
                f"no: no family of malware is recognised in {len(self.items)} file(s)",
                f"non : aucune famille de malware n'est reconnue dans {len(self.items)} fichier(s)",
            )
        )
        if light and not heavy:
            step.result += say(
                f". Told without any weight: {light[0]}", f". Signalé sans que cela pèse : {light[0]}"
            )
        for item in late:
            self.case.gap(
                say(f"{item.name}: too slow to compare", f"{item.name} : comparaison trop lente"), step
            )
        self.case.good(step)

    def _yara_weight(self, item: Item, score: int) -> str:
        return PROOF if score >= 85 else SERIOUS if score >= 70 else NOTE

    def _absent(self, count: int) -> str:
        say = self.case.say
        if count == 1:
            return say("no: its fingerprint is not there", "non : son empreinte n'y est pas")
        return say(f"no: none of the {count} fingerprints asked is there", f"non : aucune des {count} empreintes demandées n'y est")  # fmt: skip

    def _cymru(self, step: Step) -> None:
        say = self.case.say
        asked = self.runnable[:60] or self.items[:1]
        with ThreadPoolExecutor(8) as pool:
            shares = list(pool.map(lambda item: registry_share(self.web, item.sha256), asked))
        silent = shares.count(None)
        if silent == len(asked):
            self.case.fail(step, say("no answer", "pas de réponse"))
            return
        if silent:
            self.case.gap(say(f"Team Cymru did not answer for {silent} file(s)",
                              f"Team Cymru n'a pas répondu pour {silent} fichier(s)"), step)  # fmt: skip
        known = [(item, share) for item, share in zip(asked, shares, strict=True) if share]
        for item, share in known:
            # This register gives a share and no name: it can worry, and never prove.
            self.case.find(SERIOUS if share >= 20 else NOTE, "reputation", say(
                f"{share} % of the engines of Team Cymru distrust it, and it does not say why",
                f"{share} % des antivirus de Team Cymru s'en méfient, sans dire pourquoi"), step, item.name, counted=True)  # fmt: skip
        step.result = ", ".join(
            f"{Path(item.name).name} : {share} %" for item, share in known[:SHOWN]
        ) or self._absent(len(asked))
        self.case.good(step)

    def _votes(
        self, place: str, rows: list[tuple[Item, int, int, str]], unknown: list[Item], silent: int
    ) -> str:
        """What the engines say, the thing itself first, then the files that somebody reports. The others are counted."""
        say, main = self.case.say, self.items[0]

        def told(item: Item, bad: int, count: int, when: str) -> str:
            day = "/".join(reversed(when.split("-"))) if self.case.lang == "fr" else when
            return f"{Path(item.name).name}{say(':', ' :')} {bad}/{count}{f' ({day})' if when else ''}"

        lines = []
        others = [item for item in unknown if item is not main]
        name = Path(others[0].name).name if len(others) == 1 else say(f"{len(others)} files that it carries", f"{len(others)} fichiers qu'il contient")  # fmt: skip
        nothing = say(": its engines have nothing to say, good or bad", " : ses antivirus n'ont donc rien à en dire, ni bon ni mauvais")  # fmt: skip
        if main in unknown:
            also = say(f", nor {name}", f", ni {name}") if others else ""
            own = Path(main.name).name  # a link has the name of its site, and the file has its own
            lines.append(say(f"{own} was never sent to {place}{also}", f"{own} n'a jamais été envoyé à {place}{also}") + nothing)  # fmt: skip
        shown = [row for row in rows if row[0] is main or row[1]]
        quiet = [row for row in rows if row not in shown]
        if len(quiet) <= 3:
            shown, quiet = shown + quiet, []
        lines += [told(*row) for row in sorted(shown, key=lambda row: (row[0] is not main, -row[1]))[:6]]
        if quiet:
            lines.append(say(f"no alarm on {len(quiet)} other files that it carries",
                             f"aucune alerte sur {len(quiet)} autres fichiers qu'il contient"))  # fmt: skip
        if others and main not in unknown:
            lines.append(say(f"unknown to {place}: {name}", f"inconnu de {place} : {name}" if len(others) == 1 else f"inconnus de {place} : {name}"))  # fmt: skip
        if silent:
            lines.append(say(f"{silent} not asked", f"{silent} non demandé(s)"))
        return " · ".join(lines)

    def _filescan(self, step: Step) -> None:
        say = self.case.say
        asked = self.runnable[:12] or self.items[:1]
        with ThreadPoolExecutor(3) as pool:
            answers = list(
                pool.map(lambda item: second_opinion(self.web, item.sha256) if item.size else None, asked)
            )
        if not any(answers):
            self.case.fail(step, say("no answer", "pas de réponse"))
            return
        rows: list[tuple[Item, int, int, str]] = []
        unknown: list[Item] = []
        silent = 0
        for item, told in zip(asked, answers, strict=True):
            if not told or not told[1]:
                unknown += [item] if told else []
                silent += not told and bool(item.size)
                continue
            bad, count, when = told
            rows.append((item, bad, count, when))
            if bad:
                # One engine alone is only a hint, and several without a name are no proof.
                self.case.find(SERIOUS if bad >= 3 else NOTE, "reputation", say(
                    f"{bad} of the {count} engines of Filescan.io distrust(s) it, without saying why",
                    f"{bad} antivirus sur {count} s'en méfie(nt) chez Filescan.io, sans dire pourquoi"), step, item.name, counted=True)  # fmt: skip
                self.case.worsen(step, ODD)
        silent += max(0, len(self.runnable) - len(asked))
        step.result = self._votes("Filescan.io", rows, unknown, silent)
        given = next((told for item, told in zip(asked, answers, strict=True) if item.number == 1), None)
        if (given and given[1]) or not (unknown or silent):
            self.case.good(step)

    def _virustotal(self, step: Step) -> None:
        say, main = self.case.say, self.items[0]
        step.link = f"https://www.virustotal.com/gui/file/{main.sha256}"
        engine = engines(self.web)
        if not engine.ready:
            self.case.unable(
                step,
                say("not connected: it is free, and optional", "pas connecté : c'est gratuit, et facultatif"),
            )
            return
        asked = list({item.number: item for item in [main, *self.runnable]}.values())[
            : ASKED if not engine.token else 40
        ]
        rows: list[tuple[Item, int, int, str]] = []
        unknown: list[Item] = []
        worth: dict[int, str] = {}  # what the number of engines hides
        clean: set[int] = set()
        for item in asked:
            told = engine.look_up(item.sha256)
            if told.state in ("limited", "bad_key", "no_answer", "offline"):
                reason = {"limited": say("today's questions are used up: the other steps do the work",
                                         "questions du jour épuisées : les autres étapes font le travail"),
                          "bad_key": say("the key is refused", "la clé est refusée")}.get(
                              told.state, say("no answer", "pas de réponse"))  # fmt: skip
                if not rows and not unknown:
                    self.case.unable(step, reason)
                    return
                break
            if told.state == "unknown":
                unknown.append(item)
                item.notes["virustotal"] = "unknown"
                continue
            item.notes["virustotal"] = f"{told.malicious}/{told.engines}"
            rows.append((item, told.malicious, told.engines, ""))
            if told.state == "detected":
                weight, text, harm = rules.engines_say(told, self.case.lang)
                self.case.find(weight, "reputation", text, step, item.name, kind=harm, counted=True)
                worth[item.number] = rules.worth(told.opinions, self.case.lang)
            elif told.state == "doubt":  # one or two engines: no proof, and worth a look
                self.case.worsen(step, ODD)
            elif told.state == "clean" and not told.closed:
                clean.add(item.number)
                if told.sources >= 10:
                    self.vouched[item.number] = "VirusTotal"
            if told.revoked:
                self.case.find(
                    SERIOUS,
                    "signature",
                    say("Its certificate was withdrawn", "Son certificat a été retiré"),
                    step,
                    item.name,
                )
        everything = len({item.number for item in [main, *self.runnable]})
        step.result = self._votes("VirusTotal", rows, unknown, everything - len(rows) - len(unknown))
        why = worth.get(main.number) or next(filter(None, worth.values()), "")
        step.result += f" · {why}" if why else ""
        if main.number in clean or len(clean) == len({one.number for one in [main, *self.runnable]}):
            self.case.good(step)

    def _bazaar(self, step: Step) -> None:
        say = self.case.say
        if not key("abusech"):
            self.case.unable(
                step,
                say("no key: it is free, and optional", "pas de clé : elle est gratuite, et facultative"),
            )
            return
        source = MalwareBazaar(self.web, key("abusech"))
        asked = self.runnable[:20] or self.items[:1]
        with ThreadPoolExecutor(4) as pool:
            answers = list(pool.map(lambda item: source.look_up(item.sha256), asked))
        known = [(item, told) for item, told in zip(asked, answers, strict=True) if told.state == "malware"]
        for (
            item,
            told,
        ) in known:  # people send there what they distrust: only a name says that somebody looked at it
            met = families.named(told.family) if told.family else None
            self.servers += told.servers
            self.case.find(PROOF if told.family else SERIOUS, "reputation", say(
                f"MalwareBazaar keeps it under the name of a malware: {told.family}" if told.family else "Somebody sent it to MalwareBazaar, a collection of malware, without giving it a name",
                f"MalwareBazaar le garde sous le nom d'un malware : {told.family}" if told.family else "Quelqu'un l'a envoyé à MalwareBazaar, une collection de malwares, sans lui donner de nom"),
                step, item.name, kind=met.harm if met else "")  # fmt: skip
        if all(told.state in ("bad_key", "no_answer", "offline") for told in answers):
            self.case.fail(step, say("no answer", "pas de réponse"))
        else:
            step.result = ", ".join(told.family or item.name for item, told in known) or self._absent(
                len(asked)
            )
            if all(told.state == "unknown" for told in answers):
                self.case.good(step)

    def _winget(self, step: Step) -> None:
        say, main = self.case.say, self.items[0]
        if main.kind not in ("windows_program", "msi", "zip", "installer"):
            self.case.skip(step, say("not looked for: winget only knows Windows programs", "pas cherché : winget ne connaît que des programmes Windows"))  # fmt: skip
            return
        address = next((link for link in self.links if link.startswith("https://")), "")
        github = github_of(self.web)
        names: tuple[str, ...] = ()
        if main.kind == "windows_program" and main.size < unpack.READ:
            own = self._program(main).told
            names = tuple(
                own[label]
                for label in ("ProductName", "CompanyName", "FileDescription", "ProductVersion")
                if own.get(label)
            )
        told: Listing = Winget(self.web, github).look_up(address, main.name, main.sha256, names)
        if told.state == "file":
            self.vouched[main.number] = "winget"
            main.notes["catalogue"] = "same"
            step.result = say(f"yes, the one of {told.package}", f"oui, celui de {told.package}")
        elif told.state == "site":
            self.vouched[main.number] = "winget"
            step.result = say(
                f"same site as {told.package}, another version",
                f"même site que {told.package}, autre version",
            )
        elif told.state == "changed":
            step.result = say(
                f"same address as {told.package}, another file",
                f"même adresse que {told.package}, autre fichier",
            )
            self.case.find(
                SERIOUS,
                "origin",
                say("The official file has another fingerprint", "Le fichier officiel a une autre empreinte"),
                step,
            )
        else:
            step.result = say("I cannot tell this way: it is not in winget, where most small programs are not",
                              "impossible à dire de cette façon : il n'est pas dans winget, où la plupart des petits logiciels ne sont pas")  # fmt: skip
        if main.number in self.vouched and told.state in ("file", "site"):
            self.case.good(step)

    # Read

    def _abilities(self, step: Step) -> None:
        say = self.case.say
        lines: list[str] = []
        usual = 0
        programs = [one for one in self.items if one.kind == "windows_program"]
        drivers = (
            known_drivers(self.web) if any(one.name.lower().endswith(".sys") for one in programs) else {}
        )
        for item in programs[:80]:
            if item.sha256 in drivers:
                self.case.find(PROOF if drivers[item.sha256] == "malicious" else SERIOUS, "kernel", say(
                    f"Known {drivers[item.sha256]} driver (LOLDrivers)", "Pilote connu pour sa faille ou malveillant (LOLDrivers)"), step, item.name,
                    nature="driver" if drivers[item.sha256] == "vulnerable" else "")  # fmt: skip
            if item.size > unpack.READ:
                self.unread.add(item.number)
                continue
            told = self._program(item)
            self.programs[item.number] = told
            if item.notes.get(
                "unlocked"
            ):  # the same program: its rights and its names were judged with the locked one
                # Only the parts that VMProtect leaves closed are counted apart. Behind UPX, a closed part is another lock.
                spared = _spared(told) if item.notes["unlocked"] == "VMProtect" else set()
                if {"random_code", "empty_code"} & set(told.packed) - spared:
                    self.unread.add(item.number)
                continue
            rules.judge_program(self.case, step, item, told, item.notes.get("signed", ""))
            if (
                told.packed
                and set(told.packed) & {"few_imports", "random_code", "empty_code"}
                and item.notes.get("made_with") != "PyInstaller"
            ):
                self.unread.add(item.number)
            words = rules.abilities(told, self.case.lang)
            if item.number != 1 and not words:
                usual += 1
            elif len(lines) < SHOWN:
                claimed = [told.told.get(key, "") for key in ("FileDescription", "CompanyName")]
                if item.number == 1 and any(claimed):  # anybody can write what they want there
                    who = ", ".join(filter(None, claimed))
                    words.insert(0, say(f"calls itself “{who}”", f"se présente comme « {who} »"))
                name = f"{Path(item.name).name} : " if len(self.items) > 1 else ""
                lines.append(name + (", ".join(words) or say("nothing unusual", "rien d'inhabituel")))
            if item.number == 1:
                self._expect_of(told, bool(item.notes.get("signed")))
        if usual:
            lines.append(say(f"nothing unusual in {usual} other program(s)", f"rien d'inhabituel dans {usual} autre(s) programme(s)"))  # fmt: skip
        step.result = " · ".join(lines)
        self.case.keep("programs.json", json.dumps(
            {self.items[n - 1].name: {k: v for k, v in asdict(p).items() if k != "inside"} for n, p in self.programs.items()},
            ensure_ascii=False, indent=1))  # fmt: skip

    def _expect_of(self, told: program.Program, signed: bool) -> None:
        """What the program itself announces to Windows, before any reading of its code."""
        say, expect = self.case.say, self.case.expect
        if told.admin in ("requireAdministrator", "highestAvailable"):
            expect(say("Windows will ask for the rights of an administrator", "Windows demandera les droits d'administrateur"),
                   say("written in its settings (manifest)", "écrit dans ses réglages (manifeste)"))  # fmt: skip
        if not signed and told.kind == "exe":
            bad = any(one.step == "signed" and one.item == self.items[0].name for one in self.case.findings)
            expect(say("Windows may warn you that nobody knows its publisher", "Windows peut vous avertir que son éditeur est inconnu"),
                   say("Windows does not recognise its signature", "Windows ne reconnaît pas sa signature") if bad else say("nobody signed it", "personne ne l'a signé"))  # fmt: skip

    def _traces(self, step: Step) -> None:
        say = self.case.say
        everything: dict[str, list[dict[str, str]]] = {}
        acts: set[str] = set()
        found_links: set[str] = set()
        spoken: dict[str, list[str]] = {}
        for item in self.items:
            if not item.runs and (
                item.kind in ("image", "sound", "video", "font", "empty")
                or item.name.startswith("modules/")
                or item.notes.get("opened")
            ):
                continue
            try:
                data = item.data
            except OSError:  # an antivirus can take it away while it is read
                self.case.gap(say(f"{item.name} went away before it was read: an antivirus may have removed it",
                                  f"{item.name} a disparu avant d'être lu : un antivirus l'a peut-être retiré"), step, item.name, unread=True)  # fmt: skip
                continue
            readable = item.kind in READABLE and b"\0" not in data[:4096]
            text = rules.decode(data).splitlines() if readable else traces.strings(data)
            given = item.number == 1 or (item.depth == 1 and self.items[0].kind in kinds.OPENS)
            if readable and given and item.kind in ("text", "script") and kinds.is_coded("\n".join(text)):
                self.case.gap(say(f"{item.name} looks like a text, and most of it is coded: another program must unfold it, and I cannot say what it holds",
                                  f"{item.name} a l'air d'un texte, et une grande partie est codée : un autre programme doit la déplier, et je ne peux pas dire ce qu'elle contient"), step, item.name, unread=True)  # fmt: skip
            seen = traces.look([*text, item.notes.get("modules", "")])
            if (
                item.kind == "script" or item.kind in kinds.OPENS
            ):  # it tells somebody something, in the channel that they give it
                for one in seen:
                    if one.group == "drops" and traces.GIVEN.search(one.text):
                        self.case.find(NOTE, "drops", say(f"It can write in a channel that you give it: {one.name}", f"Il peut écrire dans un salon que vous lui donnez : {one.name}"), step, item.name)  # fmt: skip
                seen = [one for one in seen if one.group != "drops" or not traces.GIVEN.search(one.text)]
            lies, said = traces.misleads(text)
            if lies:
                spoken[item.name] = said
                quote = " / ".join(f"« {one[:110]} »" for one in said[:2])
                self.case.find(SERIOUS, "deceives", say(
                    f"It writes to the AI that examines it, to deceive it: {quote}",
                    f"Il écrit à l'IA qui l'examine, pour la tromper : {quote}"), self.case.step("covert") or step, item.name)  # fmt: skip
            found_links.update(traces.addresses(text)[:200])
            seen += self._ways_out(item.name, text, seen)
            if seen:
                everything[item.name] = [asdict(one) for one in seen]
                if item.kind == "script" and rules.STARTS_PROGRAMS.search("\n".join(text)):
                    acts.add(item.name)
        self.links += sorted(found_links)[:200]
        self.case.keep("traces.json", json.dumps(everything, ensure_ascii=False, indent=1))
        self.case.keep("addresses.txt", "\n".join(sorted(found_links)))
        # A page of help inside an archive tells what to type. It runs nothing: its words only say where to read. But one
        # that asks to cut a protection is a trap by itself, and one that a script uses is a part of that script.
        used = any(item.runs and item.kind in ("script", "shortcut") for item in self.items)
        help_pages = {item.name: item.number for item in self.items if item.depth and not item.runs and not used
                      and kinds.extension(item.name) in ("md", "txt", "rst", "adoc") and rules.only_help(everything.get(item.name, ()))}  # fmt: skip
        big = {item.name for item in self.items if item.size > (TALKATIVE if item.kind != "script" else BUNDLE) and item.kind not in DOCUMENTS}  # fmt: skip
        told = rules.judge_traces(
            self.case,
            step,
            everything,
            source=frozenset(help_pages),
            big=frozenset(big),
            able=frozenset(acts),
        )
        for name, number in help_pages.items():
            if any(one["group"] == "brings" for one in everything.get(name, ())):
                self.left.append((number, say(f"{name} tells to paste a command that runs a script of the web at once: check that command before you use it",
                                              f"{name} dit de coller une commande qui lance aussitôt un script du web : à vérifier avant de s'en servir")))  # fmt: skip
        if spoken:
            self.case.keep(
                "written-for-ai.txt", "\n\n".join("\n".join([name, *said]) for name, said in spoken.items())
            )
            lie = say("holds a text written to deceive an AI", "contient un texte écrit pour tromper une IA")
            told["covert"] = " · ".join(filter(None, [lie, told.get("covert", "")]))
        self.marks = {
            name: [one["text"] for one in seen if one["group"] != "game"] for name, seen in everything.items()
        }
        self._tell_traces(step, told, say("its readable text", "son texte lisible"))

    def _ways_out(self, name: str, lines: list[str], seen: list[traces.Trace]) -> list[traces.Trace]:
        """Keep where it could send things. A channel that is hidden counts like one that is written as it is."""
        found = exits.find(lines, any(one.group == "secrets" for one in seen), self.budget)
        if found:
            self.outs.setdefault(name, []).extend(one for one in found if one not in self.outs.get(name, ()))
        met = {one.name for one in seen}
        return [traces.Trace("drops", exits.GROUPS[one.kind], f"{exits.PLACES[one.kind][0]}, {exits.HIDDEN[one.hidden][0]}")
                for one in found if one.hidden and one.kind in exits.GROUPS and exits.GROUPS[one.kind] not in met]  # fmt: skip

    def _exits(self, step: Step) -> None:
        """Its readable text, what a sandbox saw, and what the registers know: three ways to the same answer."""
        say, french, lines = self.case.say, self.case.lang == "fr", []
        for name, found in self.outs.items():
            for one in found:
                told = exits.PLACES[one.kind][french] + (f" ({one.where})" if one.where else "")
                told += f", {exits.HIDDEN[one.hidden][french]}" if one.hidden else ""
                where = say("read in its text", "lu dans son texte") + (f" ({Path(name).name})" if len(self.items) > 1 else "")  # fmt: skip
                lines.append(told)
                self.case.expect(
                    say(f"It can send things to {told}", f"Il peut envoyer des choses à {told}"), where
                )
        places = [one.where.rpartition("//")[2].split(":")[0] for found in self.outs.values() for one in found if one.kind == "server"]  # fmt: skip
        own = key("abusech")
        known = (
            exits.threatfox(own, self.items[0].sha256, places)
            if own and self.items and self.items[0].sha256
            else []
        )
        rows = [(place, malware, "tria.ge", "") for place, malware in self.servers]
        rows += [(one.where, one.malware, "ThreatFox", one.link) for one in known or () if one.sure >= 75]
        own_places = {one.where for one in known or () if one.seen}
        for place, malware, by, link in rows[:5]:
            met = families.named(malware) if malware else None
            lines.append(say(f"{place}, known as a server of {malware or 'malware'} ({by})", f"{place}, connu comme serveur de {malware or 'malware'} ({by})"))  # fmt: skip
            told = (say(f"It holds the address of {place}, which {by} knows as a server of {malware or 'malware'}",
                        f"Il contient l'adresse de {place}, que {by} connaît comme un serveur de {malware or 'malware'}") if place in own_places else
                    say(f"{by} knows this very file, with a server of {malware or 'malware'}: {place}",
                        f"{by} connaît ce fichier précis, avec un serveur de {malware or 'malware'} : {place}"))  # fmt: skip
            self.case.find(
                PROOF if malware else SERIOUS,
                "reputation",
                told,
                step,
                link=link,
                kind=met.harm if met else "",
            )
        if self.hosts:
            shown = ", ".join(dict.fromkeys(self.hosts[:3]))
            lines.append(
                say(f"in a sandbox, it talked to {shown}", f"dans un bac à sable, il a contacté {shown}")
            )
        self.case.keep("exits.json", json.dumps({name: [asdict(one) for one in found] for name, found in self.outs.items()}, ensure_ascii=False, indent=1))  # fmt: skip
        if self.budget.cut:
            self.case.gap(say("It holds so much coded text that all of it was not read", "Il contient tant de texte codé que tout n'a pas été lu"), step, unread=True)  # fmt: skip
        if not lines:  # another step can have seen one in its own way
            lines = [one.text for one in self.case.findings if one.family == "drops"][:2]
        shut = self.unread - self.late - self._open_ones()
        if lines:
            step.result = " · ".join(dict.fromkeys(lines[:6]))
        elif shut & {item.number for item in self.runnable}:
            self.case.unable(step, say("nobody can tell: its real code is locked", "impossible à dire : son vrai code est verrouillé"))  # fmt: skip
        else:
            step.result = say("no channel, no anonymous site and no hidden server in what could be read",
                              "aucun salon, aucun site anonyme et aucun serveur caché dans ce qui a pu être lu")  # fmt: skip

    def _silent_registers(self) -> None:
        """These registers only repeat what engines say. When one of them answered, the silence of another changes nothing:
        a free service that is down, or tired of so many questions, must not make every file doubtful."""
        ids = ("cymru", "filescan", "virustotal", "bazaar")
        steps = [one for one in map(self.case.step, ids) if one]
        if any(one.state == DONE for one in steps if one.id != "bazaar"):
            self.case.gaps = [gap for gap in self.case.gaps if gap.step not in ids or gap.unread]

    def _known_malware(self) -> None:
        """What a malware that has a name takes, and where it is described: "Lumma" alone tells nothing to a person."""
        by = {
            "reputation",
            "yara",
        }  # not the antivirus of the PC: it is alone, and calls honest tools malware too
        for found in sorted((one for one in self.case.findings if one.family in by and one.weight != NOTE), key=lambda one: one.weight != PROOF):  # fmt: skip
            met = families.named(re.split(r" ?: ", found.text)[0] if found.family == "yara" else found.text)
            if not met:
                continue
            say, taken = self.case.say, met.taken(self.case.lang)
            who = "MITRE ATT&CK" if "mitre" in met.link else "Malpedia"
            sure = found.weight == PROOF
            head = say(f"This malware is {met.name}" if sure else f"It looks like {met.name}", f"Ce malware est {met.name}" if sure else f"Il ressemble à {met.name}")  # fmt: skip
            if taken:
                head += say(
                    f", known to take {', '.join(taken[:4])}", f", connu pour prendre {', '.join(taken[:4])}"
                )
            else:
                head += say(f", {behaviour.name(met.harm, 'en')}", f", {behaviour.name(met.harm, 'fr')}")
            self.case.expect(head, f"{who}, {met.link}")
            return

    def _scripts(self, step: Step) -> None:
        """PowerShell, batch and shell are followed line by line. For the others, GuardDog shows Claude where to read."""
        say = self.case.say
        found = [item for item in self.items if item.kind == "script"]
        scripts = [item for item in found if item.size < 15_000_000][:2_000]
        if len(scripts) < len(found):
            self.case.gap(say(f"{len(found) - len(scripts)} script(s) too big or too many, not read",
                              f"{len(found) - len(scripts)} script(s) trop gros ou en trop, pas lu(s)"), step)  # fmt: skip
        lines, texts = [], {}
        for item in scripts:
            text = rules.decode(item.data)
            language = kinds.SCRIPTS.get(kinds.extension(item.name)) or script_language(text, item.name)
            if language in READERS and len(lines) < 100:
                report = read_script(self.case, step, text, language, item.name)
                count = len([one for one in report.steps if not one.elsewhere]) - 1
                lines.append(
                    f"{Path(item.name).name} ({language})"
                    + (say(f", {count} more step(s)", f", {count} étape(s) de plus") if count > 0 else "")
                )
                self._read_later(item.path, f"{item.name}, {language}")
            else:
                texts[item.name] = text
        if self.few:
            self.few.thefts(step)
        path = self.tools["guarddog"].path()
        if texts and path:
            hits, _ = rules.guarddog(path, texts)
            self.case.keep("guarddog.json", json.dumps(hits, ensure_ascii=False, indent=1))
            places = {item.name: item.path for item in scripts}
            for name, rule, what, sure in hits:
                if sure or len(texts) <= 3:
                    self._read_later(places[name], f"{name}, GuardDog {rule} : {what}")
                if sure and len(texts) <= 3:  # alone, a script has no reason to look like that
                    harm, said = rules.guarddog_says(rule, what, self.case.lang)
                    channel = rule == "threat_network_exfil_messenger"
                    if channel and all(traces.GIVEN.search(one) for one in texts[name].splitlines() if _CHANNEL.search(one)):  # fmt: skip
                        continue
                    self.case.find(
                        SERIOUS,
                        "drops"
                        if channel
                        else "starts",  # the list of traces says it too: one act is one sign
                        say(f"This script {said}", f"Ce script {said}"),
                        step,
                        name,
                        kind=harm,
                    )
        for item in scripts[:3]:
            if item.name in texts:
                self._read_later(item.path, item.name)
        if texts:
            lines.append(
                say(
                    f"{len(texts)} file(s) that Claude reads next",
                    f"{len(texts)} fichier(s) que Claude va lire ensuite",
                )
            )
        step.result = " · ".join(lines[:4])
        if texts and not (path or len(texts) < len(scripts)):
            step.by = "whatwillrun"
            self.case.unable(step, say("I cannot follow this language, and GuardDog is not installed: Claude has to read it", "je ne sais pas suivre ce langage, et GuardDog n'est pas installé : c'est à Claude de le lire"))  # fmt: skip

    def _dotnet(self, step: Step) -> None:
        """A .NET program keeps enough information to give its code back."""
        say, path = self.case.say, self._tool("ilspycmd", step)
        if not path:
            return
        chosen = [item for item in self.runnable if item.kind == "windows_program" and item.size < unpack.READ and not item.notes.get("signed")
                  and self._program(item).dotnet][:3]  # fmt: skip
        if not chosen:
            self.case.skip(step, say("nothing to read again: its .NET programs are signed by their maker",
                                     "rien à relire : ses programmes .NET sont signés par leur éditeur"))  # fmt: skip
            return
        with ThreadPoolExecutor(3) as pool:
            answers = list(
                pool.map(
                    lambda item: run(
                        [path, "--disable-updatecheck", item.path],
                        150,
                        more={"DOTNET_CLI_TELEMETRY_OPTOUT": "1"},
                    ),
                    chosen,
                )
            )
        lines = []
        for item, ran in zip(chosen, answers, strict=True):
            name, count = Path(item.name).name, ran.out.count(b"\n")
            if ran.code != 0 or count < 5:
                lines.append(
                    say(f"{name}: no, its code is scrambled", f"{name} : non, son code est brouillé")
                )
                self.unread.add(item.number)
                continue
            kept = self.case.keep(f"code-{item.number}.cs.txt", ran.out)
            self._read_later(
                str(self.case.folder / kept), say(f"code of {item.name}", f"code de {item.name}")
            )
            lines.append(
                say(
                    f"{name}: yes, {count} lines that Claude can read",
                    f"{name} : oui, {count} lignes que Claude peut lire",
                )
            )
        step.result = " · ".join(lines)

    def _documents(self, step: Step) -> None:
        lines, starts = [], False
        office = {item.number for item in self.items if item.kind == "ooxml"}
        found = [one for one in self.items if one.kind in DOCUMENTS]
        if len(found) > 1_000:
            self.case.gap(self.case.say(f"{len(found) - 1_000} documents were not read",
                                        f"{len(found) - 1_000} documents n'ont pas été lus"), step)  # fmt: skip
        for item in found[:1_000]:
            if item.kind == "ole" and item.parent in office:
                continue  # its macros and its objects were read with the document that holds it
            before, seen = len(self.case.gaps), len(self.case.findings)
            try:
                told, links = look_document(self.case, step, item)
            except Exception as error:  # a broken shortcut must not hide the one that comes after it
                self.case.gap(self.case.say(f"{item.name} could not be read: it is damaged ({type(error).__name__})",
                                            f"{item.name} n'a pas pu être lu : il est abîmé ({type(error).__name__})"), step, item.name, unread=True)  # fmt: skip
                self.blind.append(item.name)
                continue
            self.links += links
            self.leads += [(item.name, link) for link in links]
            if len(self.case.gaps) > before:
                self.blind.append(item.name)
            macros = self.case.folder / "evidence" / f"macros-{item.number}.txt"
            if macros.is_file():
                self._read_later(str(macros), self.case.say("its macros", "ses macros"))
            new = self.case.findings[seen:]
            starts |= item.kind in ("shortcut", "web_shortcut") and bool(told)
            starts |= any(one.weight != NOTE and one.family in ("macro", "remote", "active", "object", "command", "starts", "smuggling") for one in new)  # fmt: skip
            if told and len(lines) < SHOWN:
                lines.append((f"{Path(item.name).name} : " if len(self.items) > 1 else "") + told)
        say, found = self.case.say, " · ".join(lines)
        if starts:
            step.result = say(f"yes: {found}", f"oui : {found}") if found else say("yes, it loads something from elsewhere when it opens", "oui, il charge quelque chose d'ailleurs à l'ouverture")  # fmt: skip
        else:  # the answer first, then what it holds
            step.result = say("no, nothing starts by itself", "non, rien ne se lance tout seul") + (say(f". It holds: {found}", f". Il contient : {found}") if found else "")  # fmt: skip
        if not lines:
            self.case.good(step)

    def _leads(self, step: Step) -> None:
        if self.case.step("document").state == "failed":  # type: ignore[union-attr]
            self.blind.append(self.case.name)
        leads.look(self.case, self.web, step, self.leads, self.blind)

    def _slow(self, most: int = READ_BY_CAPA) -> list[Item]:
        """The programs worth several minutes: those that nobody guarantees and whose code can be read."""
        return [item for item in self._doubtful() if item.size < most and item.number not in self.unread and not item.notes.get("made_with")][:3]  # fmt: skip

    def _doubtful(self) -> list[Item]:
        """Not the libraries that many people have and no engine reports: a big installer carries dozens of them."""
        found = [item for item in self.runnable if item.kind in ("windows_program", "linux_program") and not item.notes.get("signed")
                 and (item.number == 1 or item.number not in self.vouched)]  # fmt: skip
        found += [self.unlocked[item.number][1] for item in found if item.number in self.unlocked]
        return sorted(found, key=lambda item: item.number != 1 and item.name.lower().endswith((".dll", ".pyd", ".so")))  # fmt: skip

    def _none_to_read(self, step: Step, most: int) -> None:
        """Why this tool read nothing. "No program" says nothing to a person: is there none, or could I not read it?"""
        say = self.case.say
        left = [item for item in self._doubtful() if item.number not in self.unlocked]
        if not left:
            self.case.skip(step, say("not needed: its programs are signed by their maker, or known to many people without any alarm", "pas nécessaire : ses programmes sont signés par leur éditeur, ou connus de beaucoup de gens sans aucune alerte"))  # fmt: skip
            return
        shut = next(
            (one for one in left if not one.notes.get("made_with")), left[0]
        )  # the wrapping does not answer for it
        first, name = shut, Path(shut.name).name
        limit, size = rules.size(most, self.case.lang), rules.size(first.size, self.case.lang)
        made = first.notes.get("made_with", "")
        if made:
            self.case.skip(step, say(f"not needed: {name} is made with {made}, and what it carries is read apart", f"pas nécessaire : {name} est fait avec {made}, et ce qu'il transporte est lu à part"))  # fmt: skip
        elif first.number in self.unread - self.late:
            lock = first.notes.get("protector", "")
            by = f" ({lock})" if lock else ""
            self.case.unable(step, say(f"I could not read it: the real code of {name} is locked or compressed{by}. That does not mean that it does nothing",
                                       f"je n'ai pas pu le lire : le vrai code de {name} est verrouillé ou compressé{by}. Cela ne veut pas dire qu'il ne fait rien"))  # fmt: skip
        elif first.number in self.late:
            self.case.unable(step, say(f"I could not read it to the end: the code of {name} is too long", f"je n'ai pas pu le lire jusqu'au bout : le code de {name} est trop long"))  # fmt: skip
        else:
            self.case.unable(step, say(f"I could not read it with this tool: {name} is too big ({size}, and it stops at {limit})",
                                       f"je n'ai pas pu le lire avec cet outil : {name} est trop gros ({size}, et il s'arrête à {limit})"))  # fmt: skip

    def _patience(self, item: Item) -> int:
        return CONTENT if item.depth and self.items[0].kind in ("windows_program", "msi") else ALONE

    def _tool(self, id: str, step: Step) -> str:
        path = self.tools[id].path()
        if not path:
            self.case.unable(step, self.case.say("this tool is not installed: check.py setup install brings it", "cet outil n'est pas installé : check.py setup install l'apporte"))  # fmt: skip
            return ""
        return str(path)

    def _capa(self, step: Step) -> None:
        say, path = self.case.say, self._tool("capa", step)
        if not path:
            return
        chosen = self._slow()
        if not chosen:
            self._none_to_read(step, READ_BY_CAPA)
            return
        lines = []
        with ThreadPoolExecutor(3) as pool:
            answers = list(pool.map(lambda item: run([path, "-j", "-q", item.path], self._patience(item)), chosen))  # fmt: skip
        for item, ran in zip(chosen, answers, strict=True):
            name = Path(item.name).name
            try:
                told = json.loads(ran.text)
            except ValueError:
                self.unread.add(item.number)
                if item.number != 1:
                    self.left.append((item.number, say(f"{item.name}: its code could not be read to the end",
                                                       f"{item.name} : son code n'a pas pu être lu jusqu'au bout")))  # fmt: skip
                spent = f"{self._patience(item) / 60:.2g}"
                why = (
                    say(
                        f"I could not read it to the end: not finished after {spent} minutes",
                        f"je n'ai pas pu le lire jusqu'au bout : pas fini après {spent.replace('.', ',')} minutes",
                    )
                    if ran.late
                    else say("this tool could not read it", "cet outil n'a pas su le lire")
                )
                lines.append(f"{name} : {why}")
                self.late.add(item.number)
                if not ran.late:
                    self.refused.add(item.number)
                continue
            self.case.keep(f"capa-{item.number}.json", ran.out)
            lines.append(
                (f"{name} : " if len(chosen) > 1 else "") + rules.judge_capa(self.case, step, item, told)
            )
        if all(item.number in self.late for item in chosen):
            self.case.unable(step, " · ".join(lines))
            return
        step.result = " · ".join(lines)

    def _floss(self, step: Step) -> None:
        say, path = self.case.say, self._tool("floss", step)
        if not path:
            return
        chosen = self._slow(READ_BY_FLOSS)[:2]
        if not chosen:
            self._none_to_read(step, READ_BY_FLOSS)
            return
        lines = []
        with ThreadPoolExecutor(2) as pool:
            answers = list(
                pool.map(lambda one: run([path, "-j", "-q", "--no", "static", "--", one.path], 300), chosen)
            )
        for item, ran in zip(chosen, answers, strict=True):
            name = f"{Path(item.name).name}{say(': ', ' : ')}" if len(chosen) > 1 else ""
            try:
                told = json.loads(ran.text)["strings"]
            except (ValueError, KeyError):
                lines.append(
                    name
                    + say(
                        "I could not read it to the end: not finished after 5 minutes",
                        "je n'ai pas pu le lire jusqu'au bout : pas fini après 5 minutes",
                    )
                    if ran.late
                    else say("this tool could not read it", "cet outil n'a pas su le lire")
                )
                continue
            self.case.keep(f"floss-{item.number}.json", ran.out)
            hidden = [
                str(row.get("string", ""))
                for part in ("decoded_strings", "stack_strings", "tight_strings")
                for row in told.get(part) or ()
            ]
            seen = traces.look(hidden)
            built = exits.find(hidden, any(one.group == "secrets" for one in seen), self.budget)
            self.outs.setdefault(item.name, []).extend(
                exits.Exit(one.kind, one.where, "built") for one in built
            )
            if seen:
                rules.judge_traces(self.case, step, {item.name: [asdict(one) for one in seen]}, hidden=True)
            self.links += traces.addresses(hidden)
            worth = ", ".join(one.name for one in seen[:SHOWN])
            lines.append(
                say("no hidden text", "aucun texte caché") if not hidden
                else say(f"{len(hidden)} text(s) that it builds as it runs", f"{len(hidden)} texte(s) qu'il fabrique en tournant")
                + (say(f", some of them worrying: {worth}", f", dont certains inquiétants : {worth}") if seen
                   else say(", nothing worrying in them", ", rien d'inquiétant dedans"))
            )  # fmt: skip
        step.result = " · ".join(lines)
        if not any(
            (self.case.folder / "evidence" / f"floss-{item.number}.json").is_file() for item in chosen
        ):
            self.case.unable(step, step.result)

    def _reverse(self, step: Step) -> None:
        """A program that shows something serious, or that capa could not read whole, is read there, for Claude."""
        say = self.case.say
        left = [
            item
            for item in self._doubtful()
            if item.kind == "windows_program" and not item.notes.get("made_with")
        ]
        locked = self.unread - self.late
        serious = {one.item for one in self.case.findings if one.weight != NOTE and one.family not in (CONTEXT, "signature")}  # fmt: skip
        chosen = [item for item in left if item.number not in locked and item.size < unpack.READ and not self._program(item).dotnet
                  and (item.number in self.late or item.size >= READ_BY_CAPA or item.name in serious)][:2]  # fmt: skip
        if not chosen:
            grave = next((item for item in left if item.name in serious), None)
            own = self.items[0].notes.get("signed", "")
            net = next((item for item in left if item.number not in locked and item.size < unpack.READ and self._program(item).dotnet), None)  # fmt: skip
            whole = [item for item in left if (self.case.folder / "evidence" / f"capa-{item.number}.json").is_file()]  # fmt: skip
            wrapped = [item for item in self.runnable if item.notes.get("made_with")]
            if any(item.number in locked for item in left):
                self.case.unable(step, say("its real code is locked: there is nothing to read at these places from outside",
                                           "son vrai code est verrouillé : de l'extérieur, il n'y a rien à lire à ces endroits"))  # fmt: skip
            elif net:
                self.case.skip(step, say("not needed: it is a .NET program, whose code was read again above", "pas nécessaire : c'est un programme .NET, dont le code est relu plus haut"))  # fmt: skip
            elif left and len(whole) == len(left) and not grave:
                self.case.skip(step, say("not needed: capa read its whole code, without anything serious", "pas nécessaire : capa a lu tout son code, sans rien de sérieux"))  # fmt: skip
            elif left:
                self.case.unable(step, say(f"I did not know where to read: capa did not read {Path(left[0].name).name}", f"je n'ai pas su où lire : capa n'a pas lu {Path(left[0].name).name}"))  # fmt: skip
            elif own:
                self.case.skip(step, say(f"not needed: {own} signed it", f"pas nécessaire : {own} l'a signé"))
            elif wrapped:
                made = wrapped[0].notes["made_with"]
                self.case.skip(step, say(f"not needed: its wrapping is the one of {made}, and the files that it holds are signed or known", f"pas nécessaire : son enveloppe est celle de {made}, et les fichiers qu'elle contient sont signés ou connus"))  # fmt: skip
            else:
                self.case.skip(step, say("not needed: its programs are signed, or known to many people", "pas nécessaire : ses programmes sont signés, ou connus de beaucoup de gens"))  # fmt: skip
            return
        lines = []
        for item in chosen:
            name = Path(item.name).name
            try:
                found, text = reverse.read(
                    item.data, [*(one[:80] for one in self.marks.get(item.name, ())), *reverse.TELLING]
                )
            except (ValueError, struct.error, AttributeError, pefile.PEFormatError):
                found, text = [], ""
            if not found:
                lines.append(
                    say(f"{name}: no such place found", f"{name} : aucun endroit de ce genre trouvé")
                )
                continue
            kept = self.case.keep(f"functions-{item.number}.txt", text)
            if text.startswith(reverse.CUT):
                self.case.gap(say(f"{item.name}: the reading of its instructions was stopped after {reverse.PATIENCE} seconds",
                                  f"{item.name} : la lecture de ses instructions a été arrêtée après {reverse.PATIENCE} secondes"), step, item.name, unread=True)  # fmt: skip
            self._read_later(str(self.case.folder / kept), say(f"code of {item.name}, where it matters", f"code de {item.name}, là où cela compte"))  # fmt: skip
            cites = ", ".join(dict.fromkeys(cited.partition("!")[2] or cited[:40] for one in found for cited in one.cites))  # fmt: skip
            lines.append(say(f"{name}: {len(found)} place(s) that Claude has to read ({cites[:160]})",
                             f"{name} : {len(found)} endroit(s) que Claude doit lire ({cites[:160]})"))  # fmt: skip
        step.result = " · ".join(lines)

    def _observed(self, step: Step) -> None:
        """What it did when somebody else ran it. It never clears a file: malware can notice a sandbox and stay quiet."""
        say, own = self.case.say, key("virustotal")
        if not own:
            self.case.unable(step, say("this needs a personal key of VirusTotal, which is free. Without it I do not know what it does once started",
                                       "il faut une clé personnelle VirusTotal, gratuite. Sans elle, je ne sais pas ce qu'il fait une fois lancé"))  # fmt: skip
            return
        main = self.items[0]
        # A library alone does nothing: what a sandbox saw of it says nothing of the program that uses it.
        asked = [item for item in self.runnable if not item.name.lower().endswith((".dll", ".pyd", ".so", ".node", ".sys"))]  # fmt: skip
        known = {
            item.number: item
            for item in [main, *asked]
            if item.notes.get("virustotal", "unknown") != "unknown"
        }
        chosen = [item for item in known.values() if not item.notes.get("signed")][:2]
        if not chosen and main.notes.get("signed"):
            self.case.skip(
                step, say("not needed: its maker signed it", "pas nécessaire : son éditeur l'a signé")
            )
            return
        never = say("nobody has run it in a public sandbox yet: what it really does was not seen",
                    "personne ne l'a encore lancé dans un bac à sable public : ce qu'il fait vraiment n'a pas été observé")  # fmt: skip
        lines, silent = [], ""
        for item in chosen:
            report, why = observed.ask(self.web, own, item.sha256)
            if report:
                lines.append(self._tell_observed(step, item, report))
            elif why != "unknown":
                silent = say("today's questions are used up", "les questions du jour sont épuisées") if why == "limited" else say("no answer", "pas de réponse")  # fmt: skip
        if not lines:
            if not chosen and not silent and "virustotal" not in main.notes:
                asked_vt = self.case.step("virustotal")
                silent = say("VirusTotal was not asked", "VirusTotal n'a pas été interrogé") + (f" ({asked_vt.result})" if asked_vt and asked_vt.result else "")  # fmt: skip
            self.case.unable(step, silent or never)
            return
        step.link = f"https://www.virustotal.com/gui/file/{chosen[0].sha256}/behavior"
        step.result = " · ".join(lines)

    def _tell_observed(self, step: Step, item: Item, report: observed.Report) -> str:
        say, name = self.case.say, Path(item.name).name
        day = "/".join(reversed(report.when.split("-"))) if self.case.lang == "fr" else report.when
        boxes = ", ".join(report.boxes[:3])
        how = say(f"seen in a sandbox on {day} ({boxes})", f"vu dans un bac à sable le {day} ({boxes})")
        self.case.keep(
            f"observed-{item.number}.json", json.dumps(asdict(report), ensure_ascii=False, indent=1)
        )
        if report.told or report.starts:
            self._read_later(str(self.case.folder / "evidence" / f"observed-{item.number}.json"), how)
        if not item.name.lower().endswith((".exe", ".msi")):  # that is how a sandbox starts a library
            report.starts = [one for one in report.starts if not re.search(r"(?i)\b(rundll32|regsvr32|loaddll)", one)]  # fmt: skip
        self.hosts += report.hosts
        seen = traces.look(report.lines)
        self._ways_out(item.name, report.lines, seen)
        before = say("Seen in a sandbox, it ", "Vu dans un bac à sable, il ")
        if seen:
            rules.judge_traces(self.case, step, {item.name: [asdict(one) for one in seen]}, before=before)
        if report.accused:
            # Measured on 60 honest programs and 60 malware of the week: two sandboxes agreed against 17 of the 49 malware
            # that they had run, and against none of the 26 honest ones.
            named = sorted((one for one in report.names if not re.search(r"(?i)generic|suspicious|maldoc|unknown", one)), key=lambda one: not behaviour.called(one))  # fmt: skip
            family, count = f" ({named[0]})" if named else "", len(report.accused)
            weight = PROOF if count >= 3 or (count == 2 and named) else SERIOUS if count == 2 else NOTE
            self.case.find(weight, "reputation", say(
                f"{len(report.accused)} sandbox(es) call it malicious after running it: {', '.join(report.accused[:3])}{family}",
                f"{len(report.accused)} bac(s) à sable le juge(nt) malveillant après l'avoir lancé : {', '.join(report.accused[:3])}{family}"), step, item.name)  # fmt: skip
        did = []
        for english, french, rows in (
            ("It starts", "Il lance", report.starts), ("It installs a service of Windows", "Il installe un service de Windows", report.services),
            ("It talks to", "Il contacte", report.hosts), ("It writes programs on the disk", "Il écrit des programmes sur le disque", report.programs),
        ):  # fmt: skip
            if rows:
                more = f" (+{len(rows) - 3})" if len(rows) > 3 else ""
                shown = f"{', '.join(rows[:3])}{more}"
                self.case.expect(say(f"{english}: {shown}", f"{french} : {shown}"), how, "sandbox")
                did.append(say(f"{english.lower()} {rows[0]}", f"{french.lower()} {rows[0]}"))
        if any(one.group == "stays" for one in seen):
            self.case.expect(
                say("It starts again each time the PC starts", "Il se relance à chaque démarrage du PC"),
                how,
                "sandbox",
            )
        quiet = say("nothing visible. Malware can notice a sandbox and stay quiet", "rien de visible. Un malware peut reconnaître un bac à sable et se taire")  # fmt: skip
        head = f"{name}{say(', ', ', ')}" if item.number != 1 else ""
        return f"{head}{say('on', 'le')} {day}, {say('in', 'dans')} {len(report.boxes)} {say('sandbox(es)', 'bac(s) à sable')}{say(': ', ' : ')}{', '.join(did[:3]) or quiet}"  # fmt: skip


def _python(item: Item, data: bytes) -> Iterator[tuple[str, bytes]]:
    for name, body in unpack.pyinstaller(data):
        item.notes["made_with"] = "PyInstaller"
        if name.lower().endswith(".pyz") and "modules" not in item.notes:
            item.notes["modules"] = " ".join(unpack.pyz(body))[:200_000]
        yield name, body


def _carried(item: Item, data: bytes, inside: list[tuple[str, bytes]]) -> Iterator[tuple[str, bytes]]:
    """The programs that another one keeps in its code or behind it. The ones of its resources are already out."""
    known = {body[:4_096] for _, body in inside}
    for number, (start, end) in enumerate(unpack.programs(data), 1):
        body = data[start:end]
        if body[:4_096] not in known:
            library = body[struct.unpack_from("<I", body, 0x3C)[0] + 23] & 0x20
            yield f"{Path(item.name).stem}-inside-{number}.{'dll' if library else 'exe'}", body


def _spared(told: program.Program) -> set[str]:
    """In an opened copy, the first place holds the code: the others may stay random or empty, and are counted apart."""
    code = told.sections[0] if told.sections else None
    return {"random_code", "empty_code"} if code and code.size and code.entropy <= 7.2 else set()


def _hollow(item: Item) -> bool:
    """A small file or a library is only opened when its code is missing: an installer holds hundreds of them."""
    try:
        with open(item.path, "rb") as stream:
            return locks.hollow(stream.read(65_536))
    except OSError:
        return False


def _squeezed(item: Item) -> bool:
    """Whether UPX packed it: only its two ends are read."""
    try:
        with open(item.path, "rb") as stream:
            start = stream.read(4_096)
            stream.seek(max(0, item.size - 4_096))
            return locks.squeezed(start, stream.read(4_096))
    except OSError:
        return False


def _site(address: str) -> str:
    return re.sub(r"^https?://([^/]+).*$", r"\1", address)
