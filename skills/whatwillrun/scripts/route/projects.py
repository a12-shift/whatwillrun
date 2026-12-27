"""The route of a project: a folder, a GitHub repository, a package, an extension, a skill or an MCP server."""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from whatwillrun import target as reader
from whatwillrun.fetch import Fetcher
from whatwillrun.github import Origin
from whatwillrun.render import to_json

from . import agents, history, kinds, learning, nature, registries, rules, startup, system, traces, unpack
from .case import CONTEXT, NOTE, ODD, PROOF, SERIOUS, YOURS, Case, Step, plain
from .commands import Target, chain, weigh
from .files import FileRoute
from .obeyed import Obeyed
from .registries import Got
from .sources import github_of
from .unpack import Item

HEAVY = 150_000  # kilobytes: the history of a bigger repository is not brought
PROGRAMS = (
    "windows_program",
    "linux_program",
    "mac_program",
    "msi",
    "jar",
    "apk",
    "shortcut",
    "help",
    "wasm",
)
TEXT = 15_000_000
_OWN_FOLDERS = ("node_modules", ".venv", "venv", "target", "__pycache__")  # made by the tools of the person
_ASIDE = re.compile(
    r"(?i)(^|/)(tests?|__tests__|spec|fixtures?|testdata|examples?|docs?|bench|benchmarks?|locales?|i18n)/|\.(md|mdx|rst|txt|map|lock|yar|yara|sum)$"
)
# Commands that bring something, hide what they do, or carry their own code.
_FOLLOWED = re.compile(r"(?i)https?://|\biex\b|\birm\b|\biwr\b|-enc|base64|\beval\b|certutil|mshta|\bcurl\b|\bwget\b|\\\\\w|"
                       r"\b(powershell|pwsh)\b|\bcmd(\.exe)?\s+/|\b(node|bun|deno|python3?|py|perl|ruby|php|(ba|z)?sh)\s+(-\w+\s+)*(-[a-z]*[ecrp]|--eval|--print|eval)\s")  # fmt: skip
# In a script that an AI can start, only these ones weigh: no honest skill of my measures has one. To download, to send a
# message or to start with the PC is what many are made for, and obeyed.py says when it goes with something worse.
_GRAVE = {
    "threat_network_reverse_shell": "control", "threat_process_cryptomining": "mines", "threat_runtime_keylogging": "spy", "threat_process_memory": "secrets",
    "threat_process_injection_dll": "hidden", "threat_process_powershell_encoded": "hidden", "threat_filesystem_destruction": "damage",
    "threat_runtime_self_propagation": "damage",
}  # fmt: skip
_CHANNELS = re.compile(
    "|".join(shape for name, shape in traces.TRACES["drops"].items() if name != "tunnel"), re.IGNORECASE
)
_FR = {"install": "à l'installation", "open": "à l'ouverture du dossier", "session": "à chaque session", "load": "dès que Claude charge la skill",
       "build": "à la compilation"}  # fmt: skip
_EN = {"install": "during the installation", "open": "when the folder is opened", "session": "in each session",
       "load": "as soon as Claude loads the skill", "build": "when it is built"}  # fmt: skip


class ProjectRoute(FileRoute):
    def __init__(self, case: Case, quick: bool = False, web: Fetcher | None = None):
        super().__init__(case, "", quick, web)
        self.github = github_of(self.web)
        self.got = Got()
        self.texts: dict[str, str] = {}
        self.direct: dict[str, str] = {}  # the same, without what its own archives hold
        self.starts: list[startup.Start] = []
        self.first: set[str] = set()  # files that run during the installation
        self.ran: set[str] = set()  # the same, with the scripts that an AI can start
        self.repository = ""
        self.ref = ""  # the branch, the tag or the commit that was asked

    @property
    def runnable(self) -> list[Item]:
        return sorted(
            (item for item in self.items if item.kind in PROGRAMS), key=lambda one: (one.depth, -one.size)
        )

    def follow_project(self, target: Target) -> None:
        say, plan = self.case.say, self.case.plan
        self.case.kind = target.kind
        what = plan(
            "what",
            "identify",
            say("What is this project?", "Qu'est-ce que ce projet ?"),
            say("Its own files", "Ses propres fichiers"),
        )
        maker = plan(
            "maker",
            "identify",
            say("Who publishes it, and since when?", "Qui le publie, et depuis quand ?"),
            "GitHub",
        )
        got = plan(
            "copy",
            "open",
            say("Bring a copy, without installing it", "En rapporter une copie, sans l'installer"),
            "git",
        )
        listed = plan("listed", "known", say("Is it already reported?", "Est-il déjà signalé ?"), "OSV.dev")
        carried = plan(
            "carried", "known", say("And what it brings along?", "Et ce qu'il amène avec lui ?"), "OSV.dev"
        )
        local = plan("antivirus", "known", say("What does the antivirus of this PC say?", "Que dit l'antivirus de ce PC ?"),
                     "Microsoft Defender" if system.defender() else "ClamAV")  # fmt: skip
        yara = plan(
            "yara",
            "known",
            say("Does it look like a known malware?", "Ressemble-t-il à un malware connu ?"),
            "YARA Forge",
        )
        alone = plan("starts", "read", say("What starts without being asked?", "Qu'est-ce qui démarre sans qu'on le demande ?"),
                     say("Its settings", "Ses réglages"))  # fmt: skip
        secret = plan("hidden", "read", say("Is there a text hidden for an AI?", "Y a-t-il un texte caché pour une IA ?"),
                      say("The list of traps of whatwillrun", "La liste de pièges de whatwillrun"))  # fmt: skip
        code = plan(
            "code",
            "read",
            say("Which places of the code must be read?", "Quels passages du code faut-il lire ?"),
            "GuardDog",
        )
        fresh = plan("fresh", "origin", say("Did people have time to examine this version?", "A-t-on eu le temps d'examiner cette version ?"),
                     say("Its date", "Sa date"))  # fmt: skip
        self._plan_traces()
        words, others = (
            self.case.step("traces"),
            [self.case.step(id) for id in ("exits", "guards", "habits", "nature")],
        )

        self._plan_claude()
        with self.case.working(got):
            self._copy(got, target)
        if not self.items:
            for step in (what, carried, local, yara, alone, secret, code, fresh, words, *others):
                self.case.unable(step, say("no copy to look at", "pas de copie à regarder"))  # type: ignore[arg-type]
            self._do(maker, self._maker)
            self._do(listed, self._listed)
            return
        if self.repository:
            plan("readme", "read", say("What do its README and its releases make people run?", "Que font lancer son README et ses versions publiées ?"),
                 "whatwillrun")  # fmt: skip
            plan(
                "released",
                "origin",
                say(
                    "Do its published files come from this code?",
                    "Ses fichiers publiés viennent-ils de ce code ?",
                ),
                "GitHub",
            )
        if (Path(self.items[0].path) / ".git").is_dir():
            plan(
                "history",
                "read",
                say("What was removed from it?", "Qu'est-ce qui en a été retiré ?"),
                "git log",
            )
        if self._extension():
            plan("rights", "read", say("What is it allowed to do in the browser?", "Qu'a-t-il le droit de faire dans le navigateur ?"),
                 "manifest.json")  # fmt: skip
        if self.runnable:
            plan(
                "signed",
                "identify",
                say("Who signed its programs?", "Qui a signé ses programmes ?"),
                "Authenticode",
            )
            plan(
                "cymru",
                "known",
                say(
                    "Are its programs in the register of malware?",
                    "Ses programmes sont-ils au registre des malwares ?",
                ),
                "Team Cymru",
            )
            plan(
                "filescan",
                "known",
                say("What do 16 other engines say?", "Que disent 16 autres antivirus ?"),
                "Filescan.io (OPSWAT)",
            )
            plan(
                "virustotal",
                "known",
                say("What do 70 antivirus engines say?", "Que disent 70 antivirus ?"),
                "VirusTotal",
            )
            plan(
                "abilities",
                "read",
                say("What do its programs ask Windows for?", "Que demandent ses programmes à Windows ?"),
                "pefile",
            )
            if not self.quick and any(
                item.kind in ("windows_program", "linux_program") for item in self.runnable
            ):
                plan(
                    "capa",
                    "read",
                    say("What is their code able to do?", "De quoi leur code est-il capable ?"),
                    "capa",
                )
        self._plan_obeyed({item.name: item for item in self.items[1:]}, self.texts, self._read_later)
        # What runs during the installation is weighed more than the rest: every other step needs to know it.
        self.starts = [one for one in startup.starts(self.direct, target.kind == "package")
                       if one.when == "install" or not _ASIDE.search(one.place.rpartition("/")[0] + "/")]  # fmt: skip
        self.first = startup.run_at_install([one for one in self.starts if one.when != "build"], self.direct)
        self.ran = self.first | (self.obeyed.scripts if self.obeyed else set())
        plain_ones = {
            name: text
            for name, text in self.texts.items()
            if not _ASIDE.search(name) and name not in self.ran
        }
        self.few = Obeyed.small(self.case, plain_ones, self._read_later, rules.FEW)
        with ThreadPoolExecutor(8) as pool:
            sure = pool.submit(self._do, step, self._signed) if (step := self.case.step("signed")) else None
            jobs = [
                pool.submit(self._do, step, work) for id, work in (
                    ("what", self._what), ("maker", self._maker), ("listed", self._listed), ("carried", self._carried),
                    ("antivirus", self._antivirus), ("yara", self._yara), ("hidden", self._hidden), ("traces", self._traces),
                    ("readme", self._readme), ("released", self._released), ("fresh", self._fresh), ("history", self._history), ("rights", self._rights),
                    ("cymru", self._cymru), ("filescan", self._filescan), ("virustotal", self._virustotal), ("obeyed", self._obeyed), ("asked", self._asked),
                ) if (step := self.case.step(id))
            ]  # fmt: skip
            able = self.case.step("abilities")
            if sure and able:
                jobs.append(pool.submit(self._after, [sure], able, self._abilities))
            self._do(alone, self._starts)
            self._do(code, self._code)
            for job in jobs:
                job.result()
            slow = self.case.step("capa")
            if slow:
                self._do(slow, self._capa)
        self._show_items()

    def _plan_claude(self) -> list[Step]:
        say, ask = self.case.say, self.case.for_claude
        return [
            ask(
                "project",
                "origin",
                say("Is it the real one, and not a copy?", "Est-ce le vrai, et pas une copie ?"),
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
                say("What will happen if you install it?", "Que se passera-t-il si vous l'installez ?"),
            ),
        ]

    def finish(self) -> None:
        say = self.case.say
        for step in self._plan_claude():
            step.state = YOURS
        if self.items:
            self.case.for_claude(
                "reading",
                "judge",
                say("Read the places that the route points at", "Lire les passages que la route désigne"),
            ).state = YOURS
        self.case.contacted(self.web)
        self._keep_reading()
        self.case.keep("links.txt", "\n".join(dict.fromkeys(self.links)))
        unknown = [
            item for item in self.runnable if item.number not in self.vouched and not item.notes.get("signed")
        ]
        self._doubt(unknown, [])
        self._silent_registers()
        learning.recall(self.case, self.items)
        if self.obeyed and self.obeyed.several:
            for found in self.case.findings:
                home = self.obeyed.files.get(found.item)
                found.place = "" if home is None else home or "."
        self.case.verdict = rules.decide(self.case, [item.name for item in unknown], [])
        self.case.save()

    # Open

    def _copy(self, step: Step, target: Target) -> None:
        say, folder = self.case.say, self.case.folder / "files" / "project"
        part = ""
        if target.kind == "folder":
            step.by = say("This folder", "Ce dossier")
            folder = Path(target.value)
            settings = history.settings(folder)
            origin = re.search(r'(?s)\[remote "origin"\][^\[]*?\burl\s*=\s*(\S+)', settings)
            self.repository = registries._github(origin[1]) if origin else ""
            for name in history.programs(folder, settings):
                self.case.gap(say(f"Its .git folder names a program that git would start here: {name}",
                                  f"Son dossier .git nomme un programme que git lancerait ici : {name}"), step)  # fmt: skip
        elif target.kind == "repository":
            self.repository, ref, part = _where(target.value)
            self.ref = ref
            told, _ = self.github._json(f"/repos/{self.repository}")
            light = int(told.get("size") or 0) > HEAVY
            problem = registries.clone(self.repository, ref, folder, light)
            if problem:
                self.case.fail(
                    step, problem, say(f"The copy failed: {problem}", f"La copie a échoué : {problem}")
                )
                return
            if light:
                self.case.gap(
                    say(
                        "Big repository: its history was not read",
                        "Gros dépôt : son historique n'a pas été lu",
                    ),
                    step,
                )
            step.link = f"https://github.com/{self.repository}"
        else:
            registry = target.more["registry"]
            step.by = {
                "npm": "npm",
                "pypi": "PyPI",
                "vscode": "VS Code Marketplace",
                "openvsx": "Open VSX",
                "chrome": "Chrome Web Store",
            }[registry]
            self.got = registries.bring(self.web, registry, target.name, folder)
            self.repository, step.link = self.got.repository, self.got.page
            if self.got.problem:
                reason = {"http_404": say("not in the catalogue, or removed from it", "absent du catalogue, ou retiré"),
                          "not_served": say("the store does not give it to a recent Chrome", "la boutique ne le donne plus à un Chrome récent")}.get(
                              self.got.problem, self.got.problem)  # fmt: skip
                self.case.fail(step, reason, say(f"No copy: {reason}", f"Pas de copie : {reason}"))
                return
            if self.got.lost:
                self.case.gap(say(f"{len(self.got.lost)} file(s) could not be taken out: {', '.join(self.got.lost[:3])}",
                                  f"{len(self.got.lost)} fichier(s) n'ont pas pu être sortis : {', '.join(self.got.lost[:3])}"), step)  # fmt: skip
        self._gather(folder / part if part else folder, target, step)

    def _gather(self, folder: Path, target: Target, step: Step) -> None:
        say = self.case.say
        self.items = [Item(1, target.name, "folder", 0, "", str(folder))]
        paths, left = [], dict.fromkeys(_OWN_FOLDERS, 0)
        for path in sorted(folder.rglob("*")):
            inside = path.relative_to(folder).parts
            if not path.is_file() and not path.is_symlink():
                continue
            if inside[0] == ".git" and target.kind != "package":
                continue  # its settings and its history have their own steps
            if target.kind == "folder" and len(inside) > 1 and inside[0] in left:
                left[inside[0]] += 1
            elif path.is_symlink():
                if not path.resolve().is_relative_to(folder.resolve()):
                    self.case.gap(say(f"{inside[-1]} points outside of the project, not followed",
                                      f"{inside[-1]} pointe hors du projet, pas suivi"), step)  # fmt: skip
            else:
                paths.append(path)
        for name, count in left.items():
            if count:
                self.case.gap(say(f"The folder {name} was not read ({count} file(s))",
                                  f"Le dossier {name} n'a pas été lu ({count} fichier(s))"), step)  # fmt: skip
        if not paths:
            self.items = []
            self.case.gap(say("There is nothing in it", "Il n'y a rien dedans"), step)
            return
        if len(paths) > unpack.MOST_FILES:
            self.case.gap(
                say(
                    f"Only {unpack.MOST_FILES} of {len(paths)} files were read",
                    f"{unpack.MOST_FILES} fichiers lus sur {len(paths)}",
                ),
                step,
            )
            paths = paths[: unpack.MOST_FILES]
        with ThreadPoolExecutor(8) as pool:
            names = [str(path.relative_to(folder)).replace("\\", "/") for path in paths]
            self.items += pool.map(
                lambda one: unpack.describe(one[0], one[1], one[2], 1, 1),
                zip(range(2, len(paths) + 2), paths, names, strict=True),
            )
        waiting = [item for item in self.items[1:] if self._holds(item)]
        while waiting:
            item, before = waiting.pop(0), len(self.items)
            if item.depth >= unpack.DEEPEST or before > unpack.MOST_FILES:
                self._closed(item, step, say("too many levels or files", "trop de niveaux ou de fichiers"))
                continue
            try:
                self._open_one(item, self._seven(), step)
            except Exception as error:  # a damaged archive must not hide the next ones
                self._closed(item, step, type(error).__name__)
            waiting += [one for one in self.items[before:] if self._holds(one)]
        long = []
        for item in self.items[1:]:
            if item.kind in ("text", "script", "web_page", "svg", "web_shortcut", "mail"):
                if item.size >= TEXT:
                    long.append(item.name)
                    continue
                self.texts[item.name] = rules.decode(item.data)
                if item.depth <= 1:
                    self.direct[item.name] = self.texts[item.name]
        if long:
            self.case.gap(say(f"{len(long)} text(s) too big to be read: {', '.join(long[:3])}",
                              f"{len(long)} texte(s) trop gros pour être lu(s) : {', '.join(long[:3])}"), step)  # fmt: skip
        total = sum(item.size for item in self.items if item.depth <= 1)
        step.result = say(
            f"{len(paths)} file(s), {rules.size(total, 'en')}",
            f"{len(paths)} fichier(s), {rules.size(total, 'fr')}",
        )
        if self.runnable:
            step.result += say(
                f", {len(self.runnable)} ready-made program(s)",
                f", dont {len(self.runnable)} programme(s) tout prêt(s)",
            )
        self._show_items()

    def _holds(self, item: Item) -> bool:
        return item.size > 0 and item.kind in kinds.OPENS - {"help", "msi", "installer"}

    def _adopt(self, parent: Item, taken: list[tuple[Path, str]]) -> int:
        """In a project, a file keeps the name of its archive: it must not take the place of another one."""
        return super()._adopt(parent, [(path, f"{parent.name}/{name}") for path, name in taken])

    def _show_items(self) -> None:
        """A project may hold thousands of files: the case keeps the programs and the ones to read."""
        kept = {item.number for item in self.runnable} | {
            item.number for item in self.items if item.name in self.to_read or item.name in self.ran
        }
        everything, self.items = (
            self.items,
            self._shown(kept),
        )
        try:
            super()._show_items()
        finally:
            self.items = everything

    def _shown(self, kept: set[int]) -> list[Item]:
        """The files that something accuses come before the limit: without them, nobody could say what goes with what."""
        named = {one.item for one in self.case.findings if one.weight != NOTE}
        rows = [item for item in self.items if item.number in kept or item.depth == 0]
        rows.sort(key=lambda item: item.depth != 0 and plain(item.name) not in named)
        return sorted(rows[:400], key=lambda item: item.number)

    # Identify

    def _what(self, step: Step) -> None:
        say, names = self.case.say, {path.lower(): path for path in self.direct}
        kinds = []
        if any(re.search(r"(^|/)\.claude-plugin/plugin\.json$", path) for path in names):
            kinds.append(say("Claude Code plugin", "plugin Claude Code"))
        if any(re.search(r"(^|/)skill\.md$", path) for path in names):
            count = sum(path.endswith("skill.md") for path in names)
            kinds.append(say(f"{count} skill(s)", f"{count} skill(s)"))
        manifest = self._extension()
        package = startup._json(self.direct.get(self._nearest("package.json"), ""))
        if manifest:
            kinds.append(say("browser extension", "extension de navigateur"))
        elif "vscode" in (package.get("engines") or {}):
            kinds.append(say("VS Code extension", "extension VS Code"))
        elif package:
            kinds.append(say("npm package", "paquet npm"))
        if self._nearest("pyproject.toml") or self._nearest("setup.py") or self._nearest("PKG-INFO"):
            kinds.append(say("Python package", "paquet Python"))
        if self._nearest("cargo.toml"):
            kinds.append(say("Rust program", "programme Rust"))
        if self._nearest("go.mod"):
            kinds.append(say("Go program", "programme Go"))
        if any(path.endswith((".sln", ".csproj", ".vcxproj")) for path in names):
            kinds.append(say("Visual Studio project", "projet Visual Studio"))
        if any("modelcontextprotocol" in self.direct[path] or re.search(r"\bfastmcp\b|\bmcp\.server\b", self.direct[path])
               for path in self.direct if path.endswith((".json", ".toml", ".py", ".ts", ".js"))):  # fmt: skip
            kinds.append(say("MCP server", "serveur MCP"))
        self._says(step, package)
        about = self.got.version or str(package.get("version") or "")
        step.result = ", ".join(kinds) or say("source code", "code source")
        if about:
            step.result += f", version {about}"

    def _says(self, step: Step, package: dict[str, Any]) -> None:
        """A cheat or a spoofer says so: in its name, its description or the first lines of its README."""
        told, _ = self.github._json(f"/repos/{self.repository}") if self.repository else ({}, "")
        readme = self.direct.get(self._nearest("README.md") or self._nearest("README.txt"), "")
        own = [self.case.name.replace("-", " ").replace("_", " "), told.get("description"), " ".join(told.get("topics") or ()).replace("-", " "),
               package.get("description"), *[line for line in readme.splitlines() if line.strip()][:12]]  # fmt: skip
        family, effect, words = nature.says("\n".join(str(one) for one in own if one))
        if family:
            self.case.find(SERIOUS, family, self.case.say(f"It says it itself: {words}", f"Il le dit lui-même : {words}"), step, nature=effect)  # fmt: skip

    def _nearest(self, name: str) -> str:
        found = [
            path
            for path in self.direct
            if path.lower().rpartition("/")[2] == name.lower()
            and not _ASIDE.search(path.lower().rpartition("/")[0] + "/")
        ]
        return min(found, key=lambda path: path.count("/"), default="")

    def _extension(self) -> dict[str, Any]:
        for path in sorted((path for path in self.direct if path.endswith("manifest.json")), key=len):
            told = startup._json(self.direct[path])
            if isinstance(told.get("manifest_version"), int):
                return told
        return {}

    def _maker(self, step: Step) -> None:
        say, got = self.case.say, self.got
        lines = []
        if got.name:
            since = say(f" since {got.created}", f" depuis le {_day(got.created)}") if got.created else ""
            lines.append(f"{got.publisher or got.name}{since}")
            if got.installs:
                shown = f"{int(got.installs):,}".replace(",", " ") if got.installs.isdigit() else got.installs
                per = say(" a week", " par semaine") if got.ecosystem == "npm" else ""
                lines.append(say(f"{shown} installations{per}", f"{shown} installations{per}"))
            step.by, step.link = self.case.step("copy").by, got.page  # type: ignore[union-attr]
            fresh = _age(got.created)
            if fresh is not None and fresh < 30:
                self.case.find(
                    NOTE,
                    "origin",
                    say(
                        f"Published for the first time {fresh} days ago",
                        f"Publié pour la première fois il y a {fresh} jours",
                    ),
                    step,
                )
        if got.ecosystem in ("npm", "PyPI"):
            imitated = startup.lookalike(got.name, self._famous(got.ecosystem))
            if imitated:
                self.case.find(SERIOUS, "disguise", say(f"Its name looks like the one of a famous package: {imitated}",
                               f"Son nom ressemble à celui d'un paquet connu : {imitated}"), step)  # fmt: skip
        if self.repository:
            told, error = self.github._json(f"/repos/{self.repository}")
            if error:
                lines.append(
                    say(
                        f"repository {self.repository}: GitHub did not answer",
                        f"dépôt {self.repository} : GitHub n'a pas répondu",
                    )
                )
                if error == "http_404":
                    self.case.find(SERIOUS, "origin", say(f"The repository that it announces does not exist: {self.repository}",
                                   f"Le dépôt qu'il annonce n'existe pas : {self.repository}"), step)  # fmt: skip
            else:
                login = str((told.get("owner") or {}).get("login", ""))
                if got.name and login.lower() != self.repository.split("/")[0].lower():
                    self.case.find(NOTE, "origin", say(f"The repository that it announces now belongs to {login}",
                                   f"Le dépôt qu'il annonce appartient maintenant à {login}"), step)  # fmt: skip
                person, _ = self.github._json(f"/users/{login}")
                lines.append(say(f"{login}, account since {str(person.get('created_at', ''))[:4]}, {person.get('public_repos', '?')} project(s)",
                                 f"{login}, compte depuis {str(person.get('created_at', ''))[:4]}, {person.get('public_repos', '?')} projet(s)"))  # fmt: skip
                lines.append(say(f"repository since {told['created_at'][:10]}, last change {told['pushed_at'][:10]}",
                                 f"dépôt depuis le {_day(told['created_at'])}, dernier changement le {_day(told['pushed_at'])}"))  # fmt: skip
                if not step.link:
                    step.link = f"https://github.com/{self.repository}"
                if told.get("fork"):
                    parent = (told.get("parent") or {}).get("full_name", "?")
                    self.case.find(
                        NOTE,
                        "origin",
                        say(f"It is a copy (fork) of {parent}", f"C'est une copie (fork) de {parent}"),
                        step,
                    )
                if told.get("archived"):
                    lines.append(say("archived", "archivé"))
        step.result = " · ".join(lines) or say("nobody is named", "personne n'est nommé")

    def _fresh(self, step: Step) -> None:
        """A trap put in a known package is mostly found within days. Waiting costs nothing, and changes no answer."""
        say, got, french = self.case.say, self.got, self.case.lang == "fr"
        version, day, (old, since), alone, newer = got.version, got.updated, got.rested, got.alone, ""
        if not got.name and self.repository:
            rows = self._releases()
            version = (
                self.ref
                if self.ref in rows
                else ""
                if self.ref
                else max(rows, key=lambda tag: rows[tag], default="")
            )
            day, (old, since) = rows.get(version, "")[:10], registries.rested(rows, version)
            alone = len(rows) == 1
            if (
                version and not self.ref
            ):  # the copy that is read here is the code of today, and not the one of the release
                told, _ = self.github._json(f"/repos/{self.repository}")
                newer = str(told.get("pushed_at") or "")[:10]
        age = _age(day)
        if age is None or age < 0:
            self.case.skip(step, say("its date is not known", "sa date n'est pas connue") if version or self.ref else say("nothing was published", "rien n'a été publié"))  # fmt: skip
            return
        out = say(
            f"version {version} is out for {age} day(s)",
            f"la version {version} est sortie il y a {age} jour(s)",
        )
        if age >= registries.REST:
            step.result = out
            if newer > day:
                step.result += say(f". The code that was read here is newer: its last change is of {newer}", f". Le code lu ici est plus récent : dernier changement le {_day(newer)}")  # fmt: skip
            else:
                self.case.good(step)
            return
        until = f"{date.fromisoformat(day) + timedelta(days=registries.REST):%Y-%m-%d}"
        wait = say(f"wait until {until}", f"attendez le {_day(until)}")
        weak = self._holes(old) if old and got.ecosystem in ("npm", "PyPI") else 0
        other = ""
        if old and weak:
            other = say(f". Version {old} is older, and has {weak} known hole(s): this one may correct them",
                        f". La version {old} est plus ancienne, et a {weak} faille(s) connue(s) : celle-ci les corrige peut-être")  # fmt: skip
        elif old and weak is not None:
            other = say(f", or take version {old}, out since {since}", f", ou prenez la version {old}, sortie le {_day(since)}")  # fmt: skip
        elif alone:
            other = say(". It is the first one", ". C'est la première")
        step.result = f"{out}. {wait[0].upper()}{wait[1:]}{other}" if french else f"{out}: {wait}{other}"
        step.tone = ODD
        self.case.find(NOTE, CONTEXT, say(f"Version {version} is out for {age} day(s): traps put in a known package are mostly found within a week",
                       f"La version {version} n'a que {age} jour(s) : les pièges glissés dans un paquet connu sont presque tous trouvés en moins d'une semaine"), step)  # fmt: skip

    def _releases(self) -> dict[str, str]:
        """The versions that the repository published, and their day. Neither trials nor drafts."""
        text, _ = self.github._ask(f"/repos/{self.repository}/releases?per_page=30")
        try:
            told = json.loads(text or "[]")
        except ValueError:
            return {}
        known = [one for one in told if isinstance(one, dict)] if isinstance(told, list) else []
        return {str(one.get("tag_name")): str(one.get("published_at") or "") for one in known
                if not one.get("prerelease") and not one.get("draft")}  # fmt: skip

    def _holes(self, version: str) -> int | None:
        """How many holes are known in this version. None: nobody answered, and it is not advised."""
        told, problem = registries.post("https://api.osv.dev/v1/query",
                                  {"package": {"name": self.got.name, "ecosystem": self.got.ecosystem}, "version": version})  # fmt: skip
        return None if problem else len(told.get("vulns") or ())

    # Known

    def _listed(self, step: Step) -> None:
        say, got = self.case.say, self.got
        if got.flag:
            step.by = got.flag.split(" (")[0]
            weight = SERIOUS if "policy" in got.flag or "Untrustworthy" in got.flag else PROOF
            step.result = say("removed or blocked as dangerous", "retiré ou bloqué car dangereux")
            self.case.find(weight, "reputation", say(f"{got.flag} blocks it", f"{got.flag} le bloque"), step)
            return
        if not got.ecosystem or not got.version:
            self.case.skip(step, say("only for packages", "seulement pour les paquets"))
            return
        told, problem = registries.post("https://api.osv.dev/v1/query",
                                        {"package": {"name": got.name, "ecosystem": got.ecosystem}, "version": got.version})  # fmt: skip
        if problem:
            self.case.fail(step, problem)
            return
        ids = [str(one["id"]) for one in told.get("vulns") or ()]
        bad = [one for one in ids if one.startswith("MAL-")]
        for one in bad:
            step.link = f"https://osv.dev/vulnerability/{one}"
            self.case.find(
                PROOF,
                "reputation",
                say(f"Registered as malicious ({one})", f"Enregistré comme malveillant ({one})"),
                step,
            )
        step.result = ", ".join(bad) or (say(f"not as malware. {len(ids)} known hole(s)", f"pas comme malware. {len(ids)} faille(s) connue(s)") if ids
                                         else say("no: this version is in no report", "non : cette version ne figure dans aucun signalement"))  # fmt: skip
        if ids and not bad:
            self.case.worsen(step, ODD)
        self.case.good(step)

    def _carried(self, step: Step) -> None:
        say = self.case.say
        exact, loose = startup.dependencies(self.direct)
        away = startup.brought_from_elsewhere(self.direct)
        if away:
            self.case.gap(say(f"It brings {len(away)} package(s) from an address, outside of the catalogues: {', '.join(away[:3])}",
                              f"Il amène {len(away)} paquet(s) depuis une adresse, hors des catalogues : {', '.join(away[:3])}"), step)  # fmt: skip
        asked = sorted(loose)[:300]
        with ThreadPoolExecutor(16) as pool:
            latest = dict(zip(asked, pool.map(self._latest, asked), strict=True))
        missing = [name for (_, name), version in latest.items() if version == "404"]
        exact |= {
            (system, name, version)
            for (system, name), version in latest.items()
            if version not in ("", "404")
        }
        silent = [name for (_, name), version in latest.items() if not version] + [
            n for _, n in sorted(loose)[300:]
        ]
        if silent:
            self.case.gap(say(f"{len(silent)} package(s) that it brings could not be checked: {', '.join(silent[:3])}",
                              f"Pas de réponse sur {len(silent)} paquet(s) qu'il amène : {', '.join(silent[:3])}"), step)  # fmt: skip
        for name in missing[:5]:
            self.case.find(
                NOTE,
                "origin",
                say(
                    f"It asks for a package that does not exist: {name}",
                    f"Il demande un paquet qui n'existe pas : {name}",
                ),
                step,
            )
        if not exact:
            step.result = (
                say("not checked", "pas contrôlé")
                if away or silent
                else say("it brings nothing", "il n'amène rien")
            )
            self.case.good(step)
            return
        known, bad, weak = sorted(exact), [], 0
        for start in range(0, len(known), 1000):
            part = known[start : start + 1000]
            told, problem = registries.post("https://api.osv.dev/v1/querybatch", {
                "queries": [{"package": {"ecosystem": s, "name": n}, "version": v} for s, n, v in part]})  # fmt: skip
            if problem:
                self.case.fail(
                    step,
                    problem,
                    say("The dependencies were not checked", "Les dépendances n'ont pas été contrôlées"),
                )
                return
            for (_, name, version), answer in zip(part, told.get("results") or (), strict=False):
                ids = [str(one["id"]) for one in (answer or {}).get("vulns") or ()]
                bad += [(name, version, one) for one in ids if one.startswith("MAL-")]
                weak += bool(ids)
        for name, version, id in bad:
            self.case.find(PROOF, "reputation", say(f"It brings {name} {version}, registered as malicious ({id})",
                           f"Il amène {name} {version}, enregistré comme malveillant ({id})"), step)  # fmt: skip
        step.result = say(f"{len(known)} package(s), none is malicious", f"{len(known)} paquet(s), aucun malveillant") if not bad else ", ".join(
            name for name, *_ in bad)  # fmt: skip
        if weak and not bad:
            step.result += say(f", {weak} with a known hole", f", {weak} avec une faille connue")
        elif not bad:
            self.case.good(step)

    def _latest(self, one: tuple[str, str]) -> str:
        system, name = one
        address = (
            f"https://registry.npmjs.org/{name.replace('/', '%2f')}/latest"
            if system == "npm"
            else f"https://pypi.org/pypi/{name}/json"
        )
        told, problem = registries._json(self.web, address)
        return (
            "404"
            if problem == "http_404"
            else str(told.get("version") or (told.get("info") or {}).get("version") or "")
        )

    def _famous(self, ecosystem: str) -> list[str]:
        path = self.tools["guarddog"].path()
        if not path:
            return []
        told = json.loads(
            (
                path.parent.parent / "metadata" / "resources" / f"top_{ecosystem.lower()}_packages.json"
            ).read_text("utf-8")
        )
        return [str(one) for one in told["packages"]][:6_000]

    # Read

    def _starts(self, step: Step) -> None:
        say = self.case.say
        when = _FR if self.case.lang == "fr" else _EN
        for one in self.starts:
            if one.command == "setup.py":
                continue
            self._read_later(one.place, f"{when[one.when]} : {one.command}"[:300])
            # A command that brings something from the internet, or hides what it does, is followed like any other.
            if _FOLLOWED.search(one.command) and not one.copies:
                command = re.sub(r"^[\w -]+: ", "", one.command)
                report = chain(self.web).follow(
                    reader.Target("command", command, reader.guess_language(command))
                )
                weigh(self.case, step, report, one.place)
                if one.when in ("load", "build", "open"):
                    self.case.find(SERIOUS, "starts", say(f"It brings something from the internet {when[one.when]}: {one.command[:120]}",
                                   f"Va chercher quelque chose sur internet {when[one.when]} : {one.command[:120]}"), step, one.place)  # fmt: skip
        for one in startup.lost(self.starts, self.direct):
            self.case.gap(say(f"{one.place} starts a file that is not in it: {one.command[:120]}",
                              f"{one.place} lance un fichier qui n'y est pas : {one.command[:120]}"), step, one.place)  # fmt: skip
        for path in self.first:
            self._read_later(path, when["install"])
        self.case.keep(
            "starts.json", json.dumps([asdict(one) for one in self.starts], ensure_ascii=False, indent=1)
        )
        groups: dict[str, int] = {}
        for one in self.starts:
            groups[one.when] = groups.get(one.when, 0) + 1
        step.result = ", ".join(f"{count} {when[name]}" for name, count in groups.items()) or say(
            "nothing: no file runs by itself", "rien : aucun fichier ne se lance tout seul"
        )
        for one in self.starts[:4]:
            if one.command != "setup.py" and one.when != "build":
                self.case.expect(say(f"It runs a command {when[one.when]}: {one.command[:120]}", f"Il lance une commande {when[one.when]} : {one.command[:120]}"),
                                 say(f"written in {one.place}", f"écrit dans {one.place}"))  # fmt: skip
        if not groups:
            self.case.good(step)

    def _hidden(self, step: Step) -> None:
        say = self.case.say
        found = startup.hidden(self.texts)
        said = {
            "tags": (
                "Invisible letters that only an AI reads",
                "Lettres invisibles, que seule une IA lit",
                PROOF,
            ),
            "selectors": (
                "Code hidden in invisible characters",
                "Code caché dans des caractères invisibles",
                PROOF,
            ),
            "zero": ("Long run of invisible characters", "Longue suite de caractères invisibles", SERIOUS),
            "backwards": (
                "Characters that show the code in another order",
                "Caractères qui affichent le code dans un autre ordre",
                SERIOUS,
            ),
            "comment": (
                "Order hidden in a comment of the page",
                "Consigne cachée dans un commentaire de la page",
                SERIOUS,
            ),
            "soothes": (
                "A sentence that asks an AI to trust this code",
                "Phrase qui demande à une IA de faire confiance à ce code",
                SERIOUS,
            ),
            "pretends": (
                "A false message of the system, so that an AI stops looking",
                "Un faux message du système, pour qu'une IA arrête de chercher",
                SERIOUS,
            ),
            "ciphered": (
                "A page of it hides its own text under a cipher, with the key beside it",
                "Une de ses pages cache son propre texte sous un code, avec la clé à côté",
                SERIOUS,
            ),
            "order": ("A sentence that gives orders to an AI", "Phrase qui donne des ordres à une IA", NOTE),
        }
        for one in found[:60]:
            english, french, weight = said[one.what]
            if _ASIDE.search(one.path.rpartition("/")[0] + "/") and weight != PROOF:
                weight = NOTE
            self.case.find(
                weight,
                "hidden",
                f"{say(english, french)} ({one.path}:{one.line}) {one.text[:120]}",
                step,
                one.path,
            )
            self._read_later(
                one.path, f"{say(english, french)}, {say('line', 'ligne')} {one.line} : {one.text}"
            )
        counts = {what: sum(one.what == what for one in found) for what in said}
        step.result = ", ".join(f"{say(*said[what][:2])} ({count})" for what, count in counts.items() if count) or say(
            f"none in {len(self.texts)} text(s)", f"aucun dans {len(self.texts)} texte(s)")  # fmt: skip
        self.case.good(step)

    def _code(self, step: Step) -> None:
        """These rules also ring on honest packages (pip, npm, Pylance): alone, they only say where to read."""
        say, path = self.case.say, self.tools["guarddog"].path()
        if self.few:
            self.few.thefts(step)
        if not path:
            self.case.unable(step, say("the rules are not installed", "les règles ne sont pas installées"))
            return
        found, late = rules.guarddog(
            path,
            {name: text for name, text in self.texts.items() if name in self.ran or not _ASIDE.search(name)},
        )
        for name in late:
            self.case.gap(say(f"{name}: too slow to compare", f"{name} : comparaison trop lente"), step)
        heavy = {
            name for name, rule, _, sure in found if sure and rule in _GRAVE and name in self.ran - self.first
        }
        real = {(name, rule) for name, rule, *_ in rules.guarddog(path, {name: agents.without_cleaning(agents.without_patterns(self.texts[name])) for name in heavy})[0]} if heavy else set()  # fmt: skip
        for name, rule, what, sure in found:
            harm, said = rules.guarddog_says(rule, what, self.case.lang)
            if sure or name in self.first:
                self._read_later(name, f"GuardDog {rule} : {said}")
            if sure and name in self.first and rule != "threat_npm_preinstall_script":
                self.case.find(SERIOUS, "starts", say(f"A file that runs during the installation {said}",
                               f"Un fichier lancé à l'installation {said}"), step, name, kind=harm)  # fmt: skip
            elif sure and (name, rule) in real:
                self.case.find(SERIOUS, _GRAVE[rule], say(f"A script that the AI can start {said}",
                               f"Un script que l'IA peut lancer {said}"), step, name, kind=harm)  # fmt: skip
        self.case.keep("guarddog.json", json.dumps(found, ensure_ascii=False, indent=1))
        places = len({name for name, _, _, sure in found if sure or name in self.first})
        step.result = (
            say(f"{places} file(s) that Claude has to read", f"{places} fichier(s) que Claude doit lire")
            if places
            else say(
                "none: no passage looks like the ones of known traps",
                "aucun : aucun passage ne ressemble à ceux des pièges connus",
            )
        )
        if not places:
            self.case.good(step)

    def _traces(self, step: Step) -> None:
        """In a source code, these words are pointers: the file that holds them goes to the reading list."""
        say = self.case.say
        everything, links = {}, set()
        for name, text in self.texts.items():
            if name not in self.ran and (_ASIDE.search(name) or name.endswith(".json")):
                continue
            lines = text.splitlines()
            links.update(traces.addresses(lines)[:100])
            seen = traces.look(lines)
            seen += self._ways_out(name, lines, seen)
            if name in self.ran - self.first and seen:
                for one in seen:
                    self._read_later(name, f"{one.name} : {one.text[:120]}")
                seen = self._acts(name, text, seen)
            if seen:
                everything[name] = [asdict(one) for one in seen]
                for one in seen:
                    self._read_later(name, f"{one.name} : {one.text[:120]}")
        if len(self.runnable) > 200:
            self.case.gap(say(f"{len(self.runnable) - 200} programs were not read",
                              f"{len(self.runnable) - 200} programmes n'ont pas été lus"), step)  # fmt: skip
        for item in self.runnable[:200]:
            lines = traces.strings(item.data)
            seen = traces.look(lines)
            seen += self._ways_out(item.name, lines, seen)
            if seen:
                everything[item.name] = [asdict(one) for one in seen]
        self.links += sorted(links)[:400]
        self.case.keep("traces.json", json.dumps(everything, ensure_ascii=False, indent=1))
        source = frozenset(set(self.texts) - self.ran)
        told = rules.judge_traces(self.case, step, everything, source=source)
        self._tell_traces(step, told, say("its code", "son code"))
        place = self.case.step("exits")
        if place:
            self._do(place, self._exits)

    def _acts(self, name: str, text: str, seen: list[traces.Trace]) -> list[traces.Trace]:
        """Among the words of a script that an AI can start, the ones that do something. The patterns of a scanner do not,
        nor do words in a program that starts no other one. The channel that the person gives to be told of something is theirs."""
        if kinds.SCRIPTS.get(kinds.extension(name), "") in ("shell", "powershell", "batch") or text.startswith("#!/bin/"):  # fmt: skip
            return [one for one in seen if one.group != "drops" or not traces.GIVEN.search(one.text)]
        # A key that is read is said by obeyed.py, with what the script does with it.
        plain_text = agents.without_patterns(text)
        real = {(one.group, one.name) for one in traces.look(plain_text.splitlines())}
        code = agents.in_one_piece(plain_text) if any(one.group == "drops" for one in seen) else ""
        acts = bool(rules.STARTS_PROGRAMS.search(text))
        return [one for one in seen if (agents.sent_there(code, _CHANNELS) and not traces.GIVEN.search(one.text) if one.group == "drops"
                else acts and one.group != "secrets") and (one.group, one.name) in real]  # fmt: skip

    def _yara_weight(self, item: Item, score: int) -> str:
        """A text that can be read is not condemned by a rule alone: security projects are full of samples."""
        if item.name not in self.texts or item.name in self.ran:
            return super()._yara_weight(item, score)
        if score >= 70:
            self._read_later(item.name, "YARA")
        return SERIOUS if score >= 75 and not _ASIDE.search(item.name) else NOTE

    def _github_is_silent(self) -> str:
        """Why GitHub does not answer, or nothing when it does."""
        problem = self.github._json(f"/repos/{self.repository}")[1]
        if problem == "limited":
            return self.case.say("the limit of questions of GitHub is reached: set GITHUB_TOKEN, or try again in an hour",
                                 "la limite de questions de GitHub est atteinte : définissez GITHUB_TOKEN, ou réessayez dans une heure")  # fmt: skip
        return (
            ""
            if problem in ("", "http_404")
            else self.case.say("GitHub does not answer", "GitHub ne répond pas")
        )

    def _readme(self, step: Step) -> None:
        report = chain(self.web).follow(reader.parse(self.repository))
        self.case.keep("whatwillrun.json", to_json(report))
        report.gaps = [
            gap for gap in report.gaps if gap.reason != "nothing_to_follow"
        ]  # a README without a command
        weigh(self.case, step, report, self.repository)
        if silent := self._github_is_silent():
            self.case.fail(step, silent)
            return
        commands = [one for one in report.steps if one.kind in ("command", "script") and not one.elsewhere]
        programs = [one for one in report.steps if one.kind in ("program", "archive") and not one.elsewhere]
        good = sum(one.verified for one in programs)
        known = self.case.say(f", {good} of them recognised", f", dont {good} reconnu(s)") if programs else ""
        step.result = self.case.say(f"{len(commands)} command(s) or script(s) to run, {len(programs)} program(s) to download",
                                    f"{len(commands)} commande(s) ou script(s) à lancer, {len(programs)} programme(s) à télécharger") + known  # fmt: skip

    def _history(self, step: Step) -> None:
        say = self.case.say
        ask, problem = history.reader(Path(self.items[0].path), self.case.folder / "files" / "history.git")
        if not ask:
            self.case.unable(step, say("I could not read it", "je n'ai pas pu le lire"))
            self.case.gap(say(f"Its history was not read ({problem})", f"Son historique n'a pas été lu ({problem})"), step)  # fmt: skip
            return
        dates = ask(["--format=%as"], 30).text.split()
        removed = ask(["--diff-filter=D", "--name-only", "--format=@%h %as"], 40).text
        commit, programs = "", []
        for line in removed.splitlines():
            if line.startswith("@"):
                commit = line[1:]
            elif re.search(r"(?i)\.(exe|dll|msi|scr|sys|jar|ps1|bat|vbs)$", line):
                programs.append(f"{commit} {line}")
        shape = r"discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|Add-MpPreference|Set-MpPreference|FromBase64String|stratum\+tcp"
        told = ask(["-i", "-E", f"-G{shape}", "--format=@%h %as %s", "--name-only"], 60)
        now = "\n".join(self.texts.values())
        rows = told.text.splitlines()
        self.case.keep("history.txt", "\n".join([*programs, "", *rows]))
        gone = bool(rows) and not re.search(shape, now, re.IGNORECASE)
        parts = (
            [
                say(
                    f"{len(dates)} change(s) since {dates[-1]}",
                    f"{len(dates)} changement(s) depuis le {_day(dates[-1])}",
                )
            ]
            if dates
            else []
        )
        if not programs and not gone and dates:
            parts = [say(f"no program and no sensitive line, in {len(dates)} change(s) since {dates[-1]}",
                         f"aucun programme ni ligne sensible, en {len(dates)} changement(s) depuis le {_day(dates[-1])}")]  # fmt: skip
        if programs:
            parts.append(
                say(
                    f"{len(programs)} program(s) or script(s) removed",
                    f"{len(programs)} programme(s) ou script(s) retiré(s)",
                )
            )
        if gone:
            self.case.find(
                NOTE,
                "origin",
                say(
                    "Its history holds traces that are no longer in the code",
                    "Son historique contient des traces qui ne sont plus dans le code",
                ),
                step,
            )
            parts.append(say("sensitive lines removed", "lignes sensibles retirées"))
        if told.late:
            self.case.gap(
                say(
                    "The history is too long to be read entirely",
                    "L'historique est trop long pour être lu en entier",
                ),
                step,
            )
        step.result = ", ".join(parts)

    def _released(self, step: Step) -> None:
        say = self.case.say
        files = self.github.published(self.repository)
        if not files and (silent := self._github_is_silent()):
            self.case.fail(step, silent)
            return
        if not files:
            step.result = say("no program in the last release", "aucun programme dans la dernière version")
            return
        with ThreadPoolExecutor(4) as pool:
            origins: list[Origin] = list(pool.map(lambda one: self.github.origin(one.url), files[:6]))
        proven = sum(one.attested for one in origins)
        hands = ", ".join(dict.fromkeys(one.uploader for one in origins if one.uploader))
        step.result = say(
            f"{len(files)} file(s), put by {hands or '?'}",
            f"{len(files)} fichier(s), déposé(s) par {hands or '?'}",
        )
        step.result += (
            say(", proven by GitHub", ", prouvé par GitHub")
            if proven == len(origins)
            else say(", no proof", ", sans preuve")
        )
        if proven == len(origins):
            self.case.good(step)
        step.link = f"https://github.com/{self.repository}/releases"
        if proven < len(origins) and "[bot]" not in hands:
            self.case.find(NOTE, "origin", say("Nobody can check that the published files were made from this code",
                           "Personne ne peut vérifier que les fichiers publiés viennent de ce code"), step)  # fmt: skip

    def _rights(self, step: Step) -> None:
        say, manifest = self.case.say, self._extension()
        everywhere, asked = startup.rights(manifest)
        said = [startup.RIGHTS[one][self.case.lang == "fr"] for one in asked]
        if everywhere:
            said.insert(0, say("read and change every page", "lire et modifier toutes les pages"))
        step.result = ", ".join(said) or say("nothing sensitive", "rien de sensible")
        if not said:
            self.case.good(step)
        if everywhere and {"cookies", "webRequest", "debugger"} & set(asked):
            self.case.find(
                NOTE,
                "rights",
                say(
                    "It can read your sessions on every site",
                    "Elle peut lire vos sessions sur tous les sites",
                ),
                step,
            )
        update = str(manifest.get("update_url") or "")
        if update and not re.match(r"https://(clients2\.google\.com|edge\.microsoft\.com)/", update):
            self.case.find(
                SERIOUS,
                "origin",
                say(
                    f"It updates itself from outside the store: {update}",
                    f"Elle se met à jour hors de la boutique : {update}",
                ),
                step,
            )


def _where(value: str) -> tuple[str, str, str]:
    """owner/name, owner/name@tag, and the addresses of a branch or of a folder on GitHub."""
    found = re.match(
        r"(?:https?://(?:www\.)?github\.com/)?([\w.-]+/[\w.-]+?)(?:\.git)?(?:@([\w./-]+)|/(?:tree|blob)/([^/\s]+)(?:/([^\s?#]+))?)?/?(?:[?#].*)?$",
        value,
    )
    if not found:
        return value, "", ""
    part = (found[4] or "").strip("/")
    if part and "." in part.rpartition("/")[2]:
        part = part.rpartition("/")[0]
    return found[1], found[2] or found[3] or "", part if ".." not in part.split("/") else ""


def _day(text: str) -> str:
    year, month, day = text[:10].split("-") if re.match(r"\d{4}-\d\d-\d\d", text) else (text, "", "")
    return f"{day}/{month}/{year}" if day else year


def _age(text: str) -> int | None:
    try:
        return (datetime.now(UTC).date() - date.fromisoformat(text[:10])).days
    except ValueError:
        return None
