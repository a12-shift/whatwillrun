"""The route of a file: what it is, what it contains, who knows it, what it is able to do, where it comes from."""

from __future__ import annotations

import json
import re
import shutil
import sys
import time
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path

from whatwillrun.catalog import Listing, Winget
from whatwillrun.fetch import Fetcher
from whatwillrun.languages import READERS
from whatwillrun.reputation import MalwareBazaar, registry_share
from whatwillrun.sniff import script_language

from . import kinds, learning, program, rules, system, traces, unpack
from .case import DONE, NOTE, ODD, PLAIN, PROOF, SERIOUS, YOURS, Case, Step, plain
from .commands import read_script
from .documents import attachments, look_document
from .keys import key
from .run import find, run
from .sources import engines, github_of, known_drivers, second_opinion
from .tools import Tool, catalogue
from .unpack import Item

_FREE = ("traces", "document", "script")  # the steps that wait for no other one
# What a program holds in its code is read by tools that take minutes: they start as soon as the programs to read are known.
_AFTER = {"dotnet": ("abilities",), "capa": ("abilities", "dotnet"), "floss": ("abilities", "dotnet", "capa")}
ASKED = 4  # files asked to VirusTotal: a free key allows four questions a minute
SHOWN = 3
MOST_FRAMES = 2_000  # compressed files taken out of the data of one program
ALONE, CONTENT = 420, 150  # seconds that capa gets: for what was given, and for what an installer carries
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
        self.ahead: dict[int, Future[tuple[str, list[unpack.Listed], unpack.Out | None]]] = {}
        self.links: list[str] = []  # web addresses found on the way
        self.to_read: dict[str, list[str]] = {}  # what Claude has to read, and why
        self.room = unpack.MOST_BYTES  # how much may still be written on the disk
        self.left: list[tuple[int, str]] = []  # what stayed closed in a file, said if nobody guarantees it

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
        catalog = plan(
            "winget", "known", say("Is it the official file?", "Est-ce le fichier officiel ?"), "winget"
        )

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
            jobs += [
                sure,
                pool.submit(self._do, yara, self._yara),
                pool.submit(self._do, cymru, self._cymru),
                pool.submit(self._do, second, self._filescan),
                pool.submit(self._do, many, self._virustotal),
                pool.submit(self._do, bazaar, self._bazaar),
                pool.submit(self._do, catalog, self._winget),
            ]
            made: dict[str, Future[None]] = {}
            for id, work in (("abilities", self._abilities), ("traces", self._traces), ("document", self._documents),
                             ("script", self._scripts), ("dotnet", self._dotnet), ("capa", self._capa), ("floss", self._floss)):  # fmt: skip
                step = self.case.step(id)
                if step:  # what a program is able to do is weighed with its signature, and its code is read after both
                    before = [sure] + [made[one] for one in _AFTER.get(id, ()) if one in made]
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
        for number, text in self.left:
            if number not in covered:
                self.case.gap(text, None, unread=True)
        own = [
            item
            for item in self.runnable
            if item.runs and item.number not in covered and (not item.notes.get("signed") or item.number == 1)
        ]
        if self.items[0].runs:
            own = [item for item in own if item.number == 1]  # the rest comes with it
        unread = [item for item in own if item.number in self.unread]
        self._doubt(own, unread)
        self.case.keep("links.txt", "\n".join(dict.fromkeys(self.links)))
        if self.to_read:
            self.case.for_claude(
                "reading",
                "judge",
                say("Read the places that the route points at", "Lire les passages que la route désigne"),
            ).state = YOURS
        self._keep_reading()
        learning.recall(self.case, self.items)
        self.case.verdict = rules.decide(
            self.case, [item.name for item in own], [item.name for item in unread][:5]
        )
        self.case.save()

    def _doubt(self, own: list[Item], unread: list[Item]) -> None:
        """`own`: files that nobody guarantees. The steps that could have done it show it, and so explain the answer."""
        step = self.case.step
        if any(item.kind in ("windows_program", "msi") and not item.notes.get("signed") for item in own):
            self._warn(step("signed"))
        if any(item.notes.get("virustotal") == "unknown" for item in own):
            self._warn(step("virustotal"))
        if unread:  # finding no trace in a code that nobody can read says nothing
            self.case.worsen(step("traces"), PLAIN)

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
            plan("traces", "read", say("Does it look for passwords or accounts?", "Cherche-t-il des mots de passe ou des comptes ?"),
                 say("My list of traces", "Ma liste de traces"))  # fmt: skip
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

    def _place(self) -> str:
        return "Windows" if system.defender() else self.case.say("The system", "Le système")

    @property
    def runnable(self) -> list[Item]:
        """The files that would run, the biggest programs first. Libraries come last."""
        order = {"windows_program": 0, "msi": 0, "script": 1, "shortcut": 1}
        library = (".dll", ".sys", ".node", ".pyd")
        found = [item for item in self.items if item.runs or item.kind in ("ole", "ooxml", "pdf")]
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
        locks = [
            str(v["name"]) for v in values if str(v["type"]).lower().strip("~() ") in ("protector", "cryptor")
        ]
        if locks:
            item.notes["protector"] = locks[0]
        return list(dict.fromkeys(f"{v['name']} {v.get('version') or ''}".strip() for v in values))

    def _came(self, step: Step) -> None:
        say = self.case.say
        told = system.came_from(Path(self.items[0].path))
        address = told.get("HostUrl") or told.get("ReferrerUrl") or ""
        if address.startswith("http"):
            step.result = say(f"downloaded from {_site(address)}", f"téléchargé depuis {_site(address)}")
            self.links += [value for value in told.values() if value.startswith("http")]
        elif told.get("ZoneId") == "3":
            step.result = say("from the internet, address not kept", "d'internet, sans l'adresse")
        else:
            step.result = say("no trace of its origin", "aucune trace de son origine")

    def _signed(self, step: Step) -> None:
        say, main = self.case.say, self.items[0]
        targets = [item for item in self.runnable if item.kind in ("windows_program", "msi")][:40]
        if main.kind not in ("windows_program", "msi") and not targets:
            self.case.skip(
                step, say("this kind of file is not signed", "ce genre de fichier ne se signe pas")
            )
            return
        if sys.platform != "win32":
            self.case.skip(step, say("only Windows can check it", "seul Windows sait la vérifier"))
            return
        answers = system.signatures([Path(item.path) for item in targets], self.case.folder)
        if not answers:
            self.case.fail(step, say("Windows did not answer", "Windows n'a pas répondu"))
            return
        lines = []
        for item in targets:
            told = answers.get(str(Path(item.path)), {})
            state = told.get("status", "")
            who = re.search(r"(?:^|, )(?:O|CN)=\"?([^,\"]+)", told.get("subject", ""))
            name = who[1] if who else "?"
            item.notes["signed"] = name if state == "Valid" else ""
            if state == "Valid":
                lines.append(name)
            elif state in ("HashMismatch", "NotTrusted", "UnknownError") and told.get("subject"):
                self.case.find(SERIOUS, "signature", say(
                    f"The signature of {name} is not valid: the file was changed or the certificate is not recognised",
                    f"La signature de {name} n'est pas valable : fichier modifié ou certificat non reconnu"), step, item.name)  # fmt: skip
                lines.append(say(f"broken signature ({name})", f"signature cassée ({name})"))
        unsigned = sum(not item.notes.get("signed") for item in targets)
        if not lines:
            step.result = say("nobody", "personne")
        else:
            step.result = ", ".join(dict.fromkeys(lines)) + (
                say(f", {unsigned} file(s) not signed", f", {unsigned} fichier(s) sans signature")
                if unsigned
                else ""
            )
            if main.notes.get("signed") or not unsigned:
                self.case.good(step)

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
            step.result = say("nothing to open", "rien à ouvrir")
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
            or name.endswith(".asar")
            or (
                item.kind == "windows_program"
                and item.size > 200_000
                and not name.endswith((".dll", ".sys", ".node", ".pyd"))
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
            self._keep_all(item, folder, told.inside)
            told.inside = [(name, b"") for name, _ in told.inside]  # they are on the disk now
            carried = "zstd" if self._unfold(item, data, folder, seven, step) else ""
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
            if item.kind in kinds.OPENS:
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
        alone = out.count == 1 and item.kind in ("gzip", "bzip2", "xz", "zstd", "archive")
        taken = []
        for path in sorted(draft.rglob("*")):
            name = str(path.relative_to(draft)).replace("\\", "/")
            ending = kinds.extension(name)
            if alone and ending == kinds.extension(item.name):  # setup.bat.xz holds setup.bat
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
        elif out.count < (len(only) if only else len(listed) - links) or not (out.whole or links):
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

    def _unfold(self, item: Item, data: bytes, folder: Path, seven: str, step: Step) -> int:
        """Take out the files that a program keeps compressed in its own data. How many could be read.

        7-Zip gets them all at once: programs made with Bun hold hundreds of small pieces, which need a
        dictionary of Bun and stay closed. They make one line, and not one alarm each.
        """
        places = list(unpack.frames(data))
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
                f"{item.name} : {count} morceau(x) compressé(s) de ses données n'ont pas pu être ouverts")))  # fmt: skip
        return opened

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

        def one(told: tuple[Path, str]) -> Item | OSError | None:
            path, name = told
            try:
                if path.is_symlink() or not path.is_file():
                    return None
                safe = path if path.suffix == ".part" else path.with_name(path.name + ".part")
                if safe != path:
                    path.rename(safe)
                return unpack.describe(0, safe, name, parent.number, parent.depth + 1)
            except OSError as error:
                return error

        size = 0
        with ThreadPoolExecutor(8) as pool:
            for (_, name), item in zip(taken, pool.map(one, taken), strict=True):
                if isinstance(item, Item):
                    item.number = len(self.items) + 1
                    self.items.append(item)
                    size += item.size
                elif getattr(item, "winerror", 0) in (
                    225,
                    226,
                ):  # Windows refuses to open a file that holds a virus
                    self.case.find(PROOF, "antivirus", self.case.say(
                        "The antivirus of this PC removed this file when it was taken out",
                        "L'antivirus de ce PC a retiré ce fichier dès sa sortie"), None, name)  # fmt: skip
                elif item:
                    self.case.gap(self.case.say(f"{name} could not be read", f"{name} n'a pas pu être lu"))
        return size

    # Known

    def _antivirus(self, step: Step) -> None:
        say, main = self.case.say, self.items[0]
        state, names, ran = system.scan(Path(main.path))
        if ran.out:
            self.case.keep("antivirus.txt", ran.out)
        if state == "found":
            sure = [name for name in names if not rules.vague_threat(name)]
            step.result = ", ".join(names[:SHOWN]) or say("a threat", "une menace")
            self.case.find(PROOF if sure else SERIOUS, "antivirus", say(f"{step.by} reports it: {step.result}",
                           f"{step.by} le signale : {step.result}"), step)  # fmt: skip
        elif state == "clean":
            step.result = say("no threat", "aucune menace")
            guard = system.guard() if system.defender() else None
            if guard and guard.age > system.STALE:
                step.tone = ODD
                step.result += say(f", but its lists are {guard.age} days old", f", mais ses listes ont {guard.age} jours")  # fmt: skip
            self.case.good(step)
        elif state == "none":
            self.case.skip(step, say(f"{step.by} is switched off: the other steps do the work",
                                     f"{step.by} est coupé : les autres étapes font le travail")
                           if system.defender() else say("no antivirus to ask", "pas d'antivirus à interroger"))  # fmt: skip
        else:
            self.case.fail(step, say("it did not answer", "il n'a pas répondu"))

    def _yara(self, step: Step) -> None:
        say = self.case.say
        found = rules.yara(self.tools["yara-forge"], self.items)
        if found is None:
            self.case.skip(step, say("rules not installed", "règles non installées"))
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
        step.result = ", ".join(dict.fromkeys(name for _, name, *_ in hits[:SHOWN])) or say(
            f"no known family in {len(self.items)} file(s)",
            f"aucune famille connue dans {len(self.items)} fichier(s)",
        )
        for item in late:
            self.case.gap(
                say(f"{item.name}: too slow to compare", f"{item.name} : comparaison trop lente"), step
            )
        self.case.good(step)

    def _yara_weight(self, item: Item, score: int) -> str:
        return PROOF if score >= 85 else SERIOUS if score >= 70 else NOTE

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
            weight = PROOF if share >= 40 else SERIOUS if share >= 20 else NOTE
            self.case.find(weight, "reputation", say(f"Reported by {share} % of the engines of Team Cymru",
                           f"Signalé par {share} % des antivirus de Team Cymru"), step, item.name)  # fmt: skip
        step.result = ", ".join(
            f"{Path(item.name).name} : {share} %" for item, share in known[:SHOWN]
        ) or say(f"{len(asked)} fingerprint(s), none is there", f"{len(asked)} empreinte(s), aucune n'y est")
        self.case.good(step)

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
        lines, unknown, silent = [], 0, 0
        for item, told in zip(asked, answers, strict=True):
            if not told or not told[1]:
                unknown += bool(told)
                silent += not told and bool(item.size)
                continue
            bad, count, when = told
            lines.append(f"{Path(item.name).name} : {bad}/{count} ({when})")
            if bad:
                weight = (
                    PROOF if bad >= 8 else SERIOUS if bad >= 3 else NOTE
                )  # one engine alone is only a hint
                self.case.find(weight, "reputation", say(f"{bad} of {count} engines: reported",
                               f"{bad} antivirus sur {count} le signale(nt)"), step, item.name)  # fmt: skip
                self.case.worsen(step, ODD)
        if unknown:
            lines.append(say(f"{unknown} file(s) never seen there", f"{unknown} fichier(s) jamais vu(s)"))
        silent += max(0, len(self.runnable) - len(asked))
        if silent:
            lines.append(say(f"{silent} without an answer", f"{silent} sans réponse"))
        step.result = " · ".join(lines)
        given = next((told for item, told in zip(asked, answers, strict=True) if item.number == 1), None)
        if (given and given[1]) or not (unknown or silent):
            self.case.good(step)

    def _virustotal(self, step: Step) -> None:
        say, main = self.case.say, self.items[0]
        step.link = f"https://www.virustotal.com/gui/file/{main.sha256}"
        engine = engines(self.web)
        if not engine.ready:
            self.case.skip(step, say("not connected (free, optional)", "pas connecté (gratuit, facultatif)"))
            return
        asked = list({item.number: item for item in [main, *self.runnable]}.values())[
            : ASKED if not engine.token else 40
        ]
        lines, silent, clean = [], 0, set()
        for item in asked:
            told = engine.look_up(item.sha256)
            name = Path(item.name).name
            if told.state in ("limited", "bad_key", "no_answer", "offline"):
                reason = {"limited": say("today's questions are used up: the other steps do the work",
                                         "questions du jour épuisées : les autres étapes font le travail"),
                          "bad_key": say("the key is refused", "la clé est refusée")}.get(
                              told.state, say("no answer", "pas de réponse"))  # fmt: skip
                if not lines:
                    self.case.skip(step, reason)
                    return
                break
            if told.state == "unknown":
                silent += 1
                item.notes["virustotal"] = "unknown"
                continue
            item.notes["virustotal"] = f"{told.malicious}/{told.engines}"
            lines.append(f"{name} : {told.malicious}/{told.engines}")
            if told.state in ("malware", "detected"):
                family = f" ({told.family})" if told.family else ""
                self.case.find(PROOF if told.state == "malware" else SERIOUS, "reputation", say(
                    f"{told.malicious} of {told.engines} engines report it{family}",
                    f"{told.malicious} antivirus sur {told.engines} le signalent{family}"), step, item.name)  # fmt: skip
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
        if silent:
            lines.append(say(f"{silent} file(s) never seen there", f"{silent} fichier(s) jamais vu(s)"))
        if len(self.runnable) > len(asked):
            lines.append(
                say(
                    f"{len(self.runnable) - len(asked)} not asked",
                    f"{len(self.runnable) - len(asked)} non demandé(s)",
                )
            )
        step.result = " · ".join(lines)
        if main.number in clean or len(clean) == len({one.number for one in [main, *self.runnable]}):
            self.case.good(step)

    def _bazaar(self, step: Step) -> None:
        say = self.case.say
        if not key("abusech"):
            self.case.skip(step, say("no key (free, optional)", "pas de clé (gratuite, facultative)"))
            return
        source = MalwareBazaar(self.web, key("abusech"))
        asked = self.runnable[:20] or self.items[:1]
        with ThreadPoolExecutor(4) as pool:
            answers = list(pool.map(lambda item: source.look_up(item.sha256), asked))
        known = [(item, told) for item, told in zip(asked, answers, strict=True) if told.state == "malware"]
        for item, told in known:
            self.case.find(PROOF, "reputation", say(f"Collected as malware ({told.family or '?'})",
                           f"Collecté comme malware ({told.family or '?'})"), step, item.name)  # fmt: skip
        if all(told.state in ("bad_key", "no_answer", "offline") for told in answers):
            self.case.fail(step, say("no answer", "pas de réponse"))
        else:
            step.result = ", ".join(told.family or item.name for item, told in known) or say(
                f"{len(asked)} fingerprint(s), none is there", f"{len(asked)} empreinte(s), aucune n'y est"
            )
            if all(told.state == "unknown" for told in answers):
                self.case.good(step)

    def _winget(self, step: Step) -> None:
        say, main = self.case.say, self.items[0]
        if main.kind not in ("windows_program", "msi", "zip", "installer"):
            self.case.skip(step, say("only for Windows programs", "seulement pour les programmes Windows"))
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
            step.result = say("not in the catalogue", "pas dans le catalogue")
        if main.number in self.vouched and told.state in ("file", "site"):
            self.case.good(step)

    # Read

    def _abilities(self, step: Step) -> None:
        say = self.case.say
        lines: list[str] = []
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
            rules.judge_program(self.case, step, item, told, item.notes.get("signed", ""))
            if (
                told.packed
                and set(told.packed) & {"few_imports", "random_code", "empty_code"}
                and not item.notes.get("made_with")
            ):
                self.unread.add(item.number)
            if len(lines) < SHOWN:
                words = rules.abilities(told, self.case.lang)
                claimed = [told.told.get(key, "") for key in ("FileDescription", "CompanyName")]
                if item.number == 1 and any(claimed):  # anybody can write what they want there
                    who = ", ".join(filter(None, claimed))
                    words.insert(0, say(f"calls itself “{who}”", f"se présente comme « {who} »"))
                name = f"{Path(item.name).name} : " if len(self.items) > 1 else ""
                lines.append(name + (", ".join(words) or say("nothing remarkable", "rien de notable")))
        step.result = " · ".join(lines)
        self.case.keep("programs.json", json.dumps(
            {self.items[n - 1].name: {k: v for k, v in asdict(p).items() if k != "inside"} for n, p in self.programs.items()},
            ensure_ascii=False, indent=1))  # fmt: skip

    def _traces(self, step: Step) -> None:
        say = self.case.say
        everything: dict[str, list[dict[str, str]]] = {}
        found_links: set[str] = set()
        spoken: dict[str, list[str]] = {}
        for item in self.items:
            if not item.runs and (
                item.kind in ("image", "sound", "video", "font", "empty")
                or item.name.startswith("modules/")
                or item.notes.get("opened")
            ):
                continue
            data = item.data
            readable = item.kind in READABLE and b"\0" not in data[:4096]
            text = rules.decode(data).splitlines() if readable else traces.strings(data)
            seen = traces.look([*text, item.notes.get("modules", "")])
            lies, said = traces.misleads(text)
            if lies:
                spoken[item.name] = said
                quote = " / ".join(f"« {one[:110]} »" for one in said[:2])
                self.case.find(SERIOUS, "deceives", say(
                    f"It writes to the AI that examines it, to deceive it: {quote}",
                    f"Il écrit à l'IA qui l'examine, pour la tromper : {quote}"), step, item.name)  # fmt: skip
            found_links.update(traces.addresses(text)[:200])
            if seen:
                everything[item.name] = [asdict(one) for one in seen]
        self.links += sorted(found_links)[:200]
        self.case.keep("traces.json", json.dumps(everything, ensure_ascii=False, indent=1))
        self.case.keep("addresses.txt", "\n".join(sorted(found_links)))
        told = rules.judge_traces(self.case, step, everything)
        if spoken:
            self.case.keep(
                "written-for-ai.txt", "\n\n".join("\n".join([name, *said]) for name, said in spoken.items())
            )
            told = say("text written to deceive an AI", "texte écrit pour tromper une IA") + (
                f" · {told}" if told else ""
            )
        step.result = told or say("no known trace", "aucune trace connue")
        self.case.good(step)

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
        path = self.tools["guarddog"].path()
        if texts and path:
            hits, _ = rules.guarddog(path, texts)
            self.case.keep("guarddog.json", json.dumps(hits, ensure_ascii=False, indent=1))
            places = {item.name: item.path for item in scripts}
            for name, rule, what, sure in hits:
                if sure or len(texts) <= 3:
                    self._read_later(places[name], f"{name}, GuardDog {rule} : {what}")
                if sure and len(texts) <= 3:  # alone, a script has no reason to look like that
                    self.case.find(SERIOUS, "starts", what, step, name)
        for item in scripts[:3]:
            if item.name in texts:
                self._read_later(item.path, item.name)
        if texts:
            lines.append(
                say(
                    f"{len(texts)} file(s) for Claude to check",
                    f"{len(texts)} fichier(s) à vérifier par Claude",
                )
            )
        step.result = " · ".join(lines[:4])

    def _dotnet(self, step: Step) -> None:
        """A .NET program keeps enough information to give its code back."""
        say, path = self.case.say, self._tool("ilspycmd", step)
        if not path:
            return
        chosen = [item for item in self.runnable if item.kind == "windows_program" and item.size < unpack.READ and not item.notes.get("signed")
                  and self._program(item).dotnet][:3]  # fmt: skip
        if not chosen:
            self.case.skip(step, say("no .NET program to read", "aucun programme .NET à relire"))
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
                lines.append(f"{name} : {say('no', 'non')}")
                self.unread.add(item.number)
                continue
            kept = self.case.keep(f"code-{item.number}.cs.txt", ran.out)
            self._read_later(
                str(self.case.folder / kept), say(f"code of {item.name}", f"code de {item.name}")
            )
            lines.append(say(f"{name}: {count} lines", f"{name} : {count} lignes"))
        step.result = " · ".join(lines)

    def _documents(self, step: Step) -> None:
        lines = []
        office = {item.number for item in self.items if item.kind == "ooxml"}
        found = [one for one in self.items if one.kind in DOCUMENTS]
        if len(found) > 1_000:
            self.case.gap(self.case.say(f"{len(found) - 1_000} documents were not read",
                                        f"{len(found) - 1_000} documents n'ont pas été lus"), step)  # fmt: skip
        for item in found[:1_000]:
            if item.kind == "ole" and item.parent in office:
                continue  # its macros and its objects were read with the document that holds it
            told, links = look_document(self.case, step, item)
            self.links += links
            macros = self.case.folder / "evidence" / f"macros-{item.number}.txt"
            if macros.is_file():
                self._read_later(str(macros), self.case.say("its macros", "ses macros"))
            if told and len(lines) < SHOWN:
                lines.append((f"{Path(item.name).name} : " if len(self.items) > 1 else "") + told)
        step.result = " · ".join(lines) or self.case.say(
            "nothing starts by itself", "rien ne se lance tout seul"
        )
        if not lines:
            self.case.good(step)

    def _slow(self) -> list[Item]:
        """The programs worth several minutes: those that nobody guarantees and whose code can be read."""
        return [item for item in self.runnable if item.kind in ("windows_program", "linux_program")
                and item.size < 15_000_000 and item.number not in self.unread
                and not item.notes.get("signed") and not item.notes.get("made_with")][:3]  # fmt: skip

    def _patience(self, item: Item) -> int:
        return CONTENT if item.depth and self.items[0].kind in ("windows_program", "msi") else ALONE

    def _tool(self, id: str, step: Step) -> str:
        path = self.tools[id].path()
        if not path:
            self.case.skip(step, self.case.say("not installed", "pas installé"))
            return ""
        return str(path)

    def _capa(self, step: Step) -> None:
        say, path = self.case.say, self._tool("capa", step)
        if not path:
            return
        chosen = self._slow()
        if not chosen:
            self.case.skip(step, say("no program that it can read", "aucun programme qu'il puisse lire"))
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
                    self.left.append((item.number, say(f"{item.name}: capa could not read its code",
                                                       f"{item.name} : capa n'a pas pu lire son code")))  # fmt: skip
                spent = f"{self._patience(item) / 60:.2g}"
                why = (
                    say(
                        f"not finished after {spent} minutes",
                        f"pas fini après {spent.replace('.', ',')} minutes",
                    )
                    if ran.late
                    else say("it could not read it", "il n'a pas su le lire")
                )
                lines.append(f"{name} : {why}")
                continue
            self.case.keep(f"capa-{item.number}.json", ran.out)
            lines.append(
                (f"{name} : " if len(chosen) > 1 else "") + rules.judge_capa(self.case, step, item, told)
            )
        step.result = " · ".join(lines)

    def _floss(self, step: Step) -> None:
        say, path = self.case.say, self._tool("floss", step)
        if not path:
            return
        chosen = [item for item in self._slow() if item.size < 5_000_000][:2]
        if not chosen:
            self.case.skip(step, say("no program that it can read", "aucun programme qu'il puisse lire"))
            return
        lines = []
        with ThreadPoolExecutor(2) as pool:
            answers = list(
                pool.map(lambda one: run([path, "-j", "-q", "--no", "static", "--", one.path], 300), chosen)
            )
        for item, ran in zip(chosen, answers, strict=True):
            try:
                told = json.loads(ran.text)["strings"]
            except (ValueError, KeyError):
                lines.append(
                    say("not finished after 5 minutes", "pas fini après 5 minutes")
                    if ran.late
                    else say("it could not read it", "il n'a pas su le lire")
                )
                continue
            self.case.keep(f"floss-{item.number}.json", ran.out)
            hidden = [
                str(row.get("string", ""))
                for part in ("decoded_strings", "stack_strings", "tight_strings")
                for row in told.get(part) or ()
            ]
            seen = traces.look(hidden)
            if seen:
                rules.judge_traces(self.case, step, {item.name: [asdict(one) for one in seen]}, hidden=True)
            self.links += traces.addresses(hidden)
            lines.append(
                say(f"{len(hidden)} hidden texts", f"{len(hidden)} textes cachés")
                + (f" ({', '.join(one.name for one in seen[:SHOWN])})" if seen else "")
            )
        step.result = " · ".join(lines)


def _python(item: Item, data: bytes) -> Iterator[tuple[str, bytes]]:
    for name, body in unpack.pyinstaller(data):
        item.notes["made_with"] = "PyInstaller"
        if name.lower().endswith(".pyz") and "modules" not in item.notes:
            item.notes["modules"] = " ".join(unpack.pyz(body))[:200_000]
        yield name, body


def _site(address: str) -> str:
    return re.sub(r"^https?://([^/]+).*$", r"\1", address)
