"""Follow a command step by step: each script is read, what it would run is fetched, and so on."""

from __future__ import annotations

import hashlib
import re
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from . import languages
from .catalog import Listing, Winget
from .fetch import Fetched, decode
from .github import Asset, GitHub, Project
from .model import SHARE_DETECTED, SOURCES, Gap, Report, Signal, Step
from .normalize import clean
from .pages import copied_commands, lure
from .reputation import MalwareBazaar, Reputation, VirusTotal, Web, registry_share
from .rules import check_address, scan_text
from .shell import only_text
from .sniff import ARCHIVES, MAX_MEMBER, file_kind, find_member, list_archive, read_member, script_language
from .target import Target, guess_language
from .unwrap import open_blob
from .values import HOLE, show
from .verdict import decide
from .world import LINUX, WINDOWS, Event, World

MAX_DEPTH = 6
MAX_READS = 40
MAX_SECONDS = 90
MAX_LOOKUPS = 6
MAX_LISTINGS = 4  # programs looked up in the catalogue of winget
MAX_ELSEWHERE = 4  # steps followed in the code that this computer would not reach
BIG = 4_000_000  # above this size, the fingerprint given by GitHub is used instead of a download
_DOWNLOADERS = (
    r"curl(?:\.exe)?|wget|iwr|irm|invoke-webrequest|invoke-restmethod|start-bitstransfer|bitsadmin|certutil"
    r"|(?:new-object |\[)?(?:system\.)?net\.webclient|downloadstring|downloadfile"
)
_DOWNLOADER = re.compile(rf"(?i)(?<![\w./-])(?:{_DOWNLOADERS})\b[^\n]*?(https?://|\$|%)")
_WRITTEN_ADDRESS = re.compile(
    rf"(?im)(?:^|[|;&({{]|\b(?:then|do|else)\b)[ \t]*(?:sudo\s+|command\s+)*(?:{_DOWNLOADERS})\s[^\n|;]*?"
    r"(https?://[^\s'\"`$%|;&<>(){}]+)"
)
_LINK = re.compile(r"(?=\S*[./])(?:\.\.?/)*[\w.-]+(?:/[\w.-]+)*")
_HIDING = ("encoded_command", "encoded_code", "hidden_code", "disguised_command")
_ONLY_TEXT = re.compile(r"(?i)^\s*(#|::|rem\b|echo\b|printf\b|write-(host|output|warning|error)\b)")
_PROGRAM_NAME = re.compile(
    r"(?i)\.(exe|msi|msix|scr|dll|zip|7z|rar|tar|tgz|tar\.\w+|gz|xz|zst|dmg|pkg|deb|rpm|appimage|apk|jar|vsix)$"
)


class Chain:
    def __init__(self, web: Web, virustotal: VirusTotal, github: GitHub, bazaar: MalwareBazaar | None = None,
                 winget: Winget | None = None):  # fmt: skip
        self.web, self.virustotal, self.github = web, virustotal, github
        self.bazaar, self.winget = bazaar, winget
        self.report = Report("")
        self.done: dict[tuple[str, str], Step] = {}
        self.passwords: dict[str, str] = {}
        self.projects: dict[str, Project] = {}
        self.reads = self.lookups = self.listings = self.elsewhere = 0
        self.deadline = 0.0

    def follow(self, target: Target) -> Report:
        self.report = Report(target.value)
        self.deadline = time.monotonic() + MAX_SECONDS
        self.pasted = target.pasted
        {
            "command": self._command,
            "url": self._url,
            "repository": self._repository,
            "file": self._file,
            "hash": self._hash,
        }[target.kind](target)
        for note in target.notes:
            self._signal(note.rule, self.report.steps[0], note.line, note.evidence)
        self._combine()
        decide(self.report)
        return self.report

    # What can be asked

    def _command(self, target: Target) -> None:
        step = self._step("command", language=target.language)
        self._script(target.value, target.language, step)

    def _url(self, target: Target) -> None:
        self._run(Event("execute", 0, url=target.value), None)

    def _hash(self, target: Target) -> None:
        step = self._step("program", name=target.value, sha256=target.value)
        self._reputation(step)

    def _repository(self, target: Target) -> None:
        step = self._step("repository", name=target.value, url=f"https://github.com/{target.value}")
        self._project(step, target.value)
        for command in self.github.commands(target.value)[:4]:
            inner = self._step("command", parent=step, line=command.line, language=command.language)
            inner.name = command.text
            self._script(command.text, command.language, inner)
        order = r"(?i)\.(exe|msi|msix)$", r"(?i)(win|x64|x86_64|amd64).*\.zip$", r"(?i)\.zip$"
        assets = self.github.published(target.value)
        assets.sort(key=lambda a: next((i for i, p in enumerate(order) if re.search(p, a.name)), 9))
        for asset in assets[:3]:
            if (asset.url, "") not in self.done:
                self._run(Event("execute", 0, url=asset.url, flags=frozenset({"installed"})), step)
        if step.project and step.project.established:
            return
        for link in self.github.downloads(target.value)[:3]:
            if (link, "") not in self.done:
                self._run(Event("execute", 0, url=link, flags=frozenset({"installed"})), step)
        if len(self.report.steps) == 1:
            self.report.gaps.append(Gap("nothing_to_follow", step.number))

    def _file(self, target: Target) -> None:
        path = Path(target.value).expanduser()
        data = path.read_bytes()
        step = self._step("program", name=path.name, size=len(data))
        step.sha256 = hashlib.sha256(data).hexdigest()
        origin = _downloaded_from(path)
        if origin:
            step.contacts.append(origin)
            for rule, evidence in check_address(origin):
                self._signal(rule, step, 0, evidence)
        self._content(step, data, path.name, "")

    # Steps

    def _step(self, kind: str, parent: Step | None = None, **known) -> Step:
        step = Step(len(self.report.steps) + 1, kind, parent.number if parent else 0,
                    depth=parent.depth + 1 if parent else 0, **known)  # fmt: skip
        self.report.steps.append(step)
        return step

    def _signal(
        self, rule: str, step: Step, line: int = 0, evidence: str = "", elsewhere: bool = False
    ) -> None:
        proof = show(evidence).strip()[:300]
        signal = Signal(rule, step.number, line, "" if proof == "<?>" else proof, elsewhere or step.elsewhere)
        if not any((s.rule, s.step) == (rule, step.number) for s in self.report.signals):
            self.report.signals.append(signal)

    def _gap(self, reason: str, step: Step, line: int = 0, evidence: str = "") -> None:
        gap = Gap(reason, step.number, line, show(evidence).strip()[:160])
        if gap not in self.report.gaps:
            self.report.gaps.append(gap)

    @contextmanager
    def _careful(self, step: Step) -> Iterator[None]:
        """A script made to break this tool must not avoid the answer: the failure becomes a gap."""
        try:
            yield
        except Exception as error:
            self._gap("reader_failed", step, 0, type(error).__name__)

    # Scripts

    def _script(self, text: str, language: str, step: Step, given: Event | None = None) -> None:
        cleaned = clean(text)
        for note in cleaned.notes:
            self._signal(note.rule, step, note.line, note.evidence)
        for rule, line, evidence in scan_text(cleaned.text):
            self._signal(rule, step, line, evidence)
        if step.depth > MAX_DEPTH or time.monotonic() > self.deadline:
            step.reason = "too_long"
            return
        if language not in languages.READERS:
            step.reason = "language_not_followed"
            return
        world = World(LINUX if language == "shell" else WINDOWS, reader=lambda url: None)
        world.reader = lambda url: self._content_for(url, *world.asked.get(url, ("", "")), language)
        copied = re.match(r"https://raw\.githubusercontent\.com/([^/]+/[^/]+)/[^/]+/(.+)", step.url)
        if copied and "clone" in step.flags:
            world.inside(copied[1], copied[2])
        world.redirect = lambda url: self._leads_to(url, *world.asked.get(url, ("", "")))
        with self._careful(step):
            world.given = dict(given.env) if given else {}
            languages.read(language, cleaned.text, world, given.args if given else ())
        with self._careful(step):
            self._missed(cleaned.text, world, step)
            if step.kind == "command":
                self._unreadable(cleaned.text, world, step)
        opened = False
        with self._careful(step):
            opened = self._hidden(world, step)
        with self._careful(step):
            self._events(world, step, opened, language)

    def _unreadable(self, typed: str, world: World, step: Step) -> None:
        """What will run is not written in the command: it was made of pieces, numbers or codes."""
        seen = typed.lower() + " ".join(world.profile.variables.values()).lower()
        for event in world.events:
            host = urlsplit(event.url).hostname or "" if HOLE not in event.url else ""
            if event.kind == "download" and host and not _in_clear(host, seen):
                self._signal("hides_itself", step, event.line, event.url)
            elif event.kind == "execute" and event.text and not event.url:
                words = set(re.findall(r"[a-z]{4,}", event.text.lower()))
                missing = [word for word in words if word not in seen]
                if len(missing) >= 2 and len(missing) * 2 >= len(words):
                    self._signal("hides_itself", step, event.line, event.text)

    def _missed(self, text: str, world: World, step: Step) -> None:
        """A download that is written in the script, but that the reader did not see."""
        seen = [address for event in world.events for address in (event.url, *event.others) if address]
        shown = only_text(text) if step.language == "shell" else set()
        rows = [(place, row) for place, row in enumerate(text.splitlines(), 1)
                if place not in shown and not _ONLY_TEXT.match(row)]  # fmt: skip
        if not seen and not any(event.kind in ("gap", "package") for event in world.events):
            found = next((row for row in rows if _DOWNLOADER.search(row[1])), None)
            if found:
                self._gap("download_not_followed", step, found[0], found[1])
            return
        for place, row in rows:
            for match in _WRITTEN_ADDRESS.finditer(row):
                before = row[: match.start(1)].replace('\\"', "")
                if before.count('"') % 2 == 0 and not any(match[1] in url for url in seen):
                    self._gap("download_not_followed", step, place, match[1])

    def _content_for(self, url: str, agent: str, accept: str, language: str) -> str | None:
        """The script asks for a page while it is being read."""
        page = self._get(url, agent or language, accept)
        return page.text if page else None

    def _leads_to(self, url: str, agent: str, accept: str) -> str | None:
        page = self._get(url, agent, accept)
        return page.final_url if page and not page.error else None

    def _get(self, url: str, agent: str, accept: str = "") -> Fetched | None:
        if self.reads >= MAX_READS or time.monotonic() > self.deadline:
            return None
        self.reads += 1
        return self.web.get(url, _agent(agent), {"Accept": accept} if accept else None)

    def _hidden(self, world: World, step: Step) -> bool:
        """Open the long texts that hold more code."""
        opened = False
        for blob, line in dict.fromkeys(world.blobs):
            layer = open_blob(blob)
            if layer is None:
                continue
            language = script_language(layer.text)
            if not language and not layer.encrypted:
                continue
            opened = True
            rule = "encrypted_code" if layer.encrypted else "hidden_code"
            first = next((row.strip() for row in layer.text.splitlines() if row.strip()), "")
            self._signal(rule, step, line, first)
            inner = self._step("hidden_script", step, line=line, language=language or "powershell")
            inner.elsewhere = step.elsewhere
            inner.size = len(layer.text)
            self._script(layer.text, inner.language, inner)
        return opened

    @staticmethod
    def _uncertain(events: list[Event], failed: bool) -> list[Event]:
        """When all that matters seems out of reach, when nothing happens, or when the script would
        always fail, I may have misread a condition: count everything."""

        def matters(event: Event) -> bool:
            return bool(event.url) and (event.kind == "execute" or _installs(event))

        near = [event for event in events if "elsewhere" not in event.flags]
        wanted = matters if any(map(matters, events)) else lambda event: bool(event.url)
        if not failed and any(wanted(event) or event.kind == "package" for event in near):
            return events
        return [replace(event, flags=event.flags - {"elsewhere"}) for event in events]

    def _events(self, world: World, step: Step, opened: bool, language: str) -> None:
        world.events = self._uncertain(world.events, world.failed)
        excluded: list[str] = []
        for event in world.events:
            away = "elsewhere" in event.flags
            if event.kind == "act":
                self._signal(event.name, step, event.line, event.detail, away)
                if event.name == "antivirus_exclusion":
                    excluded.append(world.key(event.detail.split(" ")[0]))
            elif event.kind == "upload":
                self._signal("sends_data", step, event.line, event.url, away)
            elif event.kind == "extract" and event.detail:
                self.passwords[event.url] = event.detail
                self._signal("password_archive", step, event.line, f"{event.url} ({event.detail})", away)
            elif event.kind == "gap" and not away and not (opened and event.name.startswith("un")):
                self._gap(event.name, step, event.line, event.detail)
            if event.url and event.kind in ("download", "upload") and event.url not in step.contacts:
                step.contacts.append(event.url)
        self._excluded(world, step, excluded)
        brings = any(event.url for event in world.events)
        installs = [e for e in world.events if _installs(e)]
        ran = {e.url for e in world.events if e.kind == "execute" and e.url and "elsewhere" not in e.flags}
        for event in world.events:
            with self._careful(step):
                if event.kind == "execute":
                    self._execute(event, step, language, opened, brings)
                elif event.kind == "package" and "elsewhere" not in event.flags:
                    self._package(event, step)
        for event in world.events:
            if (
                event.name == "repository"
                and "elsewhere" not in event.flags
                and (event.url, "") not in self.done
            ):
                found = re.search(r"github\.com[/:]([\w.-]+/[\w.-]+?)(?:\.git)?/?$", event.url)
                self.done[event.url, ""] = copied = self._step(
                    "repository",
                    step,
                    line=event.line,
                    name=found[1] if found else show(event.url),
                    url=event.url,
                )
                if found:
                    self._project(copied, found[1])
        for event in installs:
            if event.url not in ran and "elsewhere" not in event.flags:
                ran.add(event.url)
                with self._careful(step):
                    self._run(replace(event, flags=event.flags | {"installed"}), step)

    def _package(self, event: Event, step: Step) -> None:
        """One step for each package, and one for all those that a script chooses between."""
        name = show(f"{event.name} {event.detail}").strip()
        for other in self.report.steps:
            if (other.kind, other.parent) != ("package", step.number):
                continue
            if "store" in other.flags & event.flags:  # what the system installs: one line is enough
                if not other.name.endswith("…") and name != other.name:
                    other.name += ", …"
                other.flags &= event.flags | {"admin"}
                return
            if other.flags != event.flags:
                continue
            if name in other.name.split(", ") or name == other.name:
                return
            if "maybe" in event.flags and other.name.startswith(f"{event.name} "):
                if other.name.count(", ") < 3:
                    other.name += f", {event.detail}"
                elif not other.name.endswith("…"):
                    other.name += ", …"
                return
        self._step("package", step, line=event.line, name=name, flags=event.flags,
                   reason="" if "store" in event.flags else "package_not_opened")  # fmt: skip

    def _excluded(self, world: World, step: Step, folders: list[str]) -> None:
        """A program started from a folder that the antivirus was told to ignore."""
        for event in world.events:
            if event.kind != "execute" or not event.path:
                continue
            path = world.key(event.path)
            if any(folder and path.startswith(folder.rstrip("/*")) for folder in folders):
                self._signal("runs_from_excluded_folder", step, event.line, event.path)

    def _execute(self, event: Event, step: Step, language: str, opened: bool, brings: bool) -> None:
        away = "elsewhere" in event.flags
        started = event.url or event.path or event.text or event.detail
        if "hidden" in event.flags:
            self._signal("hidden_window", step, event.line, started, away)
            # Many honest scripts start a program of the computer in a hidden window. A line to paste has no reason to.
            if step.kind == "command" and "silent" not in event.flags and (self.pasted or brings):
                self._signal("hides_itself", step, event.line, started, away)
        if "admin" in event.flags:
            self._signal("asks_admin", step, event.line, started, away)
        if event.url:
            if away:
                self.elsewhere += 1
                if self.elsewhere > MAX_ELSEWHERE or HOLE in event.url:
                    return
            self._run(event, step)
        elif event.text is None:
            if not away and not opened:
                reason = "unknown_origin" if event.path else "unknown_code"
                self._gap(reason, step, event.line, event.detail or event.path)
        elif event.lang not in languages.READERS:
            if _harmless(event.text):
                return
            for rule, _, evidence in scan_text(event.text):
                self._signal(rule, step, event.line, evidence, away)
            if not away and event.lang:
                self._gap("language_not_followed", step, event.line, f"{event.lang}: {event.text}")

    def _run(self, event: Event, parent: Step | None) -> None:
        """Something fetched from the web is about to run, or to be installed."""
        key = (event.url, event.member.lower())
        flags = event.flags - {"elsewhere"}
        away = "elsewhere" in event.flags or bool(parent and parent.elsewhere)
        if key in self.done:
            known = self.done[key]
            known.elsewhere &= away
            certain = "maybe" not in flags and "elsewhere" not in event.flags
            known.flags = (known.flags | flags) - ({"maybe"} if certain else set())
            return
        step = self._step("unknown", parent, line=event.line, url=event.url, member=event.member, flags=flags,
                          elsewhere=away, name=_name(event.member or event.url))  # fmt: skip
        self.done[key] = step
        if HOLE in event.url:
            step.url, step.name = show(event.url), show(step.name)
            step.reason = "unknown_address"
            return
        for rule, evidence in check_address(event.url):
            self._signal(rule, step, 0, evidence)
        self._github(step, event.url)
        asset = self.github.asset(event.url)
        if asset and asset.sha256 and self._by_fingerprint(asset, event):
            step.kind = (
                "archive" if event.member or not re.search(r"(?i)\.(exe|msi|dll)$", asset.name) else "program"
            )
            step.sha256, step.size = asset.sha256, asset.size
            self._reputation(step)
            return
        agent = event.agent or event.lang or (parent.language if parent else "browser")
        page = self._get(event.url, agent, event.accept)
        for other in event.others[:3]:
            if page is not None and page.error == "http_404":
                step.url, page = other, self._get(other, agent)
        link = _LINK.fullmatch((page.text or "")[:1_000]) if page is not None and "clone" in flags else None
        if link and urljoin(step.url, link[0]).split("/")[:6] == step.url.split("/")[:6]:
            step.url = urljoin(step.url, link[0])  # a file of the repository that only points to another
            page = self._get(step.url, agent)
        if page is None:
            step.reason = "too_long"
            return
        if page.error:
            step.reason = page.error
            return
        step.sha256, step.size = page.sha256, page.size
        if page.final_url and page.final_url != event.url and "github.com" not in page.final_url:
            step.contacts.append(page.final_url)
        if event.text is not None and event.text != page.text:
            step.kind, step.language = "script", event.lang or script_language(event.text, event.url)
            self._script(event.text, step.language, step, event)
            return
        self._content(step, page.data, event.url, event.lang, event)
        if step.kind == "script" and step.depth <= 2:
            self._compare(step, page, agent, event.accept)

    @staticmethod
    def _by_fingerprint(asset: Asset, event: Event) -> bool:
        program = bool(_PROGRAM_NAME.search(asset.name)) and not event.member
        return program or asset.size > BIG

    def _content(self, step: Step, data: bytes, name: str, language: str, given: Event | None = None) -> None:
        """Read a file according to what it really is."""
        kind = step.file_type = file_kind(data)
        if kind in ARCHIVES and step.member:
            inner = read_member(data, step.member, self.passwords.get(step.url, ""))
            if inner is None:
                cut = len(data) < step.size  # only the start of a big file is kept
                found = None if cut else find_member(data, step.member)
                big = cut or (found is not None and found.size > MAX_MEMBER)
                step.kind, step.reason = "archive", "archive_too_big" if big else "archive_closed"
                self._reputation(step)
                return
            data, name, step.size = inner, step.member, len(inner)
            step.sha256 = hashlib.sha256(inner).hexdigest()
            kind = step.file_type = file_kind(inner)
        text = decode(data) if kind in ("text", "html") else None
        if text is not None:
            if kind == "html" and not language and step.depth == 0 and self._page(step, text):
                return
            if kind == "html" and not language:
                step.kind, step.reason = "page", "" if step.depth == 0 else "page_not_script"
                return
            step.kind = "script"
            step.language = language or script_language(text, name)
            if not step.language:
                step.kind = "page" if step.depth == 0 else "unknown"
                step.reason = "" if step.depth == 0 else "unknown_language"
                return
            self._script(text, step.language, step, given)
            return
        if kind == "image" and given is not None and given.path == "":
            step.kind, step.reason = "unknown", "unknown_language"
            self._signal("picture_as_code", step, 0, step.url)
            return
        step.kind = "archive" if kind in ARCHIVES else "program"
        self._reputation(step)
        if kind in ("zip", "tar") and step.depth == 0:
            self._inside(step, data)

    def _page(self, step: Step, text: str) -> bool:
        """A page that asks to paste a command."""
        commands = copied_commands(text)
        step.kind = "page"
        words = lure(text) if commands else ""
        if words:
            self._signal("fake_check", step, 0, words)
        for command in commands[:3]:
            language = guess_language(command)
            inner = self._step("command", step, language=language, name=command[:200])
            self._script(command, language, inner)
        return bool(commands)

    def _inside(self, step: Step, data: bytes) -> None:
        """The programs of an archive that somebody gave me."""
        members = [
            m for m in list_archive(data) if _PROGRAM_NAME.search(m.name) or script_language("", m.name)
        ]
        for member in members[:5]:
            inner = self._step("program", step, name=member.name, member=member.name, size=member.size,
                               listing=step.listing or Listing())  # fmt: skip
            body = read_member(data, member.name)
            if body is None:
                inner.reason = "archive_too_big" if member.size > MAX_MEMBER else "archive_closed"
                self._gap(inner.reason, inner, 0, member.name)
                continue
            inner.sha256 = hashlib.sha256(body).hexdigest()
            inner.member = ""
            self._content(inner, body, member.name, "")

    def _compare(self, step: Step, page: Fetched, agent: str, accept: str = "") -> None:
        """Does a browser get the same script? A trap often shows something harmless to the curious."""
        if _agent(agent) == "browser":
            return
        other = self._get(step.url, "browser", accept)
        if (
            other is None
            or other.sha256 == page.sha256
            or other.error in ("offline", "no_answer", "http_429")
        ):
            return
        if other.error:
            self._signal("different_answer", step, 0, f"a browser gets {other.error.replace('_', ' ')}")
        elif file_kind(other.data) == "html":
            self._signal("page_for_browsers", step, 0, other.final_url)
        elif _likeness(page.text or "", other.text or "") < 0.7:
            first = next((row.strip() for row in (other.text or "").splitlines() if row.strip()), "")
            self._signal("different_answer", step, 0, f"a browser gets: {first}")

    # What others know

    def _github(self, step: Step, url: str) -> None:
        found = re.match(r"https://(?:github\.com|raw\.githubusercontent\.com)/([\w.-]+/[\w.-]+)/", url)
        if found:
            self._project(step, found[1])

    def _project(self, step: Step, repository: str) -> None:
        name = repository.lower().removesuffix(".git")
        if name not in self.projects:
            self.projects[name] = self.github.project(repository.removesuffix(".git"))
        step.project = self.projects[name]
        if step.project.without_history:
            evidence = f"{repository}: 0 followers, {step.project.repositories} repository"
            self._signal("owner_without_history", step, 0, evidence)

    def _reputation(self, step: Step) -> None:
        if not step.sha256:
            return
        if self.lookups >= MAX_LOOKUPS:
            step.reputation = Reputation("limited")
        else:
            self.lookups += 1
            step.reputation = self.virustotal.look_up(step.sha256)
        found = step.reputation
        if self.bazaar and found.state != "malware":
            step.sample = self.bazaar.look_up(step.sha256)
        if not step.confirmed and found.state not in ("malware", "detected", "doubt", "clean"):
            step.registry = registry_share(self.web, step.sha256) or 0
            if step.registry >= SHARE_DETECTED:  # a share without any name can worry, and never prove
                self._signal("detected", step, 0, f"{step.registry} % (Team Cymru)")
        self._catalog(step)
        if step.confirmed and step.sample:
            # The collection also has official programs, sent there by mistake or because an attacker used them.
            official = step.listing is not None and step.listing.state == "file"
            name = f"{step.sample.family} (MalwareBazaar)" if step.sample.family else "MalwareBazaar"
            self._signal("disputed_sample" if official else "known_malware", step, 0, name)
        detections = f"{found.malicious}/{found.engines} {found.family}".strip()
        if found.state == "malware":
            self._signal("known_malware", step, 0, detections)
        elif found.state == "detected":
            self._signal("detected", step, 0, detections)
        elif found.state == "doubt":
            self._signal("doubt", step, 0, detections)
        elif found.state == "unknown":
            self._signal("never_seen", step, 0, step.sha256)
        if found.state in ("clean", "doubt") and not step.vouched:
            if found.sources < SOURCES:
                self._signal("rarely_seen", step, 0, f"{found.sources}")
            if found.closed:
                self._signal("closed_archive", step, 0, step.sha256)
        if found.revoked:
            self._signal("revoked_certificate", step, 0, step.sha256)

    def _catalog(self, step: Step) -> None:
        """Ask winget about a program that no engine reports and that nobody vouches for."""
        found = step.reputation or Reputation("")
        reported = step.registry >= SHARE_DETECTED or found.state in ("malware", "detected")
        if self.winget is None or step.listing or step.member or reported or step.verified:
            return
        if self.listings >= MAX_LISTINGS:
            return
        self.listings += 1
        names = (*found.names, step.sample.name if step.sample else "", *step.contacts[:1])
        step.listing = self.winget.look_up(step.url, step.name, step.sha256, names)
        if step.listing.state == "changed":
            self._signal("other_fingerprint", step, 0, step.listing.package)

    def _combine(self) -> None:
        """Signs that mean more together, or in a certain place."""
        for step in self.report.steps:
            rules = {s.rule: s for s in self.report.signals if s.step == step.number}
            hiding = [rules[rule] for rule in _HIDING if rule in rules]
            if step.kind == "command" and hiding:  # what a person is told to paste should be readable
                self._signal("hides_itself", step, hiding[0].line, hiding[0].evidence)
            if "reads_secrets" in rules and rules.keys() & {"sends_data", "chat_webhook"}:
                self._signal(
                    "steals_and_sends", step, rules["reads_secrets"].line, rules["reads_secrets"].evidence
                )


# Enough to ask for a version or to read a value. Any other word needs a real look.
_PLAIN_WORDS = set(
    [
        "import",
        "from",
        "as",
        "sys",
        "json",
        "platform",
        "sysconfig",
        "print",
        "puts",
        "say",
        "require",
        "erb",
        "rbconfig",
        "abort",
        "if",
        "unless",
        "else",
        "elif",
        "end",
        "and",
        "or",
        "not",
        "in",
        "is",
        "for",
        "new",
        "gem",
        "version",
        "ruby_version",
        "version_info",
        "major",
        "minor",
        "micro",
        "machine",
        "load",
        "loads",
        "stdin",
        "read",
        "strip",
        "split",
        "join",
        "get",
        "get_platform",
        "name",
        "tag_name",
        "latest",
        "str",
        "int",
        "len",
        "exit",
        "true",
        "false",
        "none",
        "nil",
        "e",
        "g",
        "v",
        "x",
        "i",
        "data",
    ]
)


def _in_clear(host: str, seen: str) -> bool:
    """Whether the name of a site can be read, whole or cut at a dot: "https://api.$SITE" with SITE=a.example is not
    hidden. What a stranger has to own, the two last words at least, must be written in one piece."""
    parts = host.split(".")
    return host in seen or any(
        ".".join(parts[at:]) in seen and ".".join(parts[:at]) in seen for at in range(1, len(parts) - 1)
    )


def _harmless(code: str) -> bool:
    """One short line of Python, Ruby or Perl that only asks something."""
    words = re.findall(r"[^\W\d]\w*", code)
    return (
        len(code) < 300
        and HOLE not in code
        and "`" not in code
        and all(w.lower() in _PLAIN_WORDS for w in words)
    )


def _agent(name: str) -> str:
    return {"shell": "curl", "batch": "curl", "python": "", "javascript": ""}.get(name, name)


def _installs(event: Event) -> bool:
    if event.kind in ("extract", "install"):
        return True
    return event.kind == "download" and event.name != "only_asked" and bool(
        _PROGRAM_NAME.search(event.url.split("?")[0]) or _PROGRAM_NAME.search(event.path))  # fmt: skip


def _name(address: str) -> str:
    path = re.split(r"[?#]", address)[0].rstrip("/")
    return path.rsplit("/", 1)[-1] or address


def _likeness(a: str, b: str) -> float:
    first, second = set(a.splitlines()), set(b.splitlines())
    return len(first & second) / max(1, len(first | second))


def _downloaded_from(path: Path) -> str:
    """Windows keeps the address that a downloaded file came from."""
    try:
        text = Path(f"{path}:Zone.Identifier").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    found = re.search(r"(?m)^HostUrl=(https?://\S+)", text)
    return found[1] if found else ""
