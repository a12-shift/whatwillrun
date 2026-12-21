"""What a script does, recorded while it is being read: nothing here touches the computer."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from .values import HOLE, Val, known

Reader = Callable[[str], str | None]


@dataclass(frozen=True)
class Profile:
    """A made-up computer. Scripts are read as if they ran there, never with real names."""

    system: str
    variables: dict[str, str]


_HOME = r"C:\Users\user"
WINDOWS = Profile(
    "windows",
    {
        "temp": _HOME + r"\AppData\Local\Temp",
        "tmp": _HOME + r"\AppData\Local\Temp",
        "userprofile": _HOME,
        "home": _HOME,
        "homepath": r"\Users\user",
        "homedrive": "C:",
        "localappdata": _HOME + r"\AppData\Local",
        "appdata": _HOME + r"\AppData\Roaming",
        "programdata": r"C:\ProgramData",
        "allusersprofile": r"C:\ProgramData",
        "public": r"C:\Users\Public",
        "programfiles": r"C:\Program Files",
        "programfiles(x86)": r"C:\Program Files (x86)",
        "systemroot": r"C:\Windows",
        "windir": r"C:\Windows",
        "systemdrive": "C:",
        "comspec": r"C:\Windows\System32\cmd.exe",
        "username": "user",
        "computername": "PC",
        "userdomain": "PC",
        "os": "Windows_NT",
        "processor_architecture": "AMD64",
        "cd": _HOME,
    },
)
LINUX = Profile(
    "linux",
    {
        "HOME": "/home/user",
        "USER": "user",
        "LOGNAME": "user",
        "SHELL": "/bin/bash",
        "TMPDIR": "/tmp",
        "PWD": "/home/user",
        "OSTYPE": "linux-gnu",
        "HOSTTYPE": "x86_64",
        "MACHTYPE": "x86_64-pc-linux-gnu",
        "IFS": " ",
    },
)


@dataclass(frozen=True)
class Event:
    """One thing the script does.

    kind: download, execute, extract, package, act, upload or gap.
    """

    kind: str
    line: int
    url: str = ""
    path: str = ""
    member: str = ""
    text: str | None = None
    lang: str = ""
    name: str = ""
    detail: str = ""
    flags: frozenset[str] = frozenset()
    others: tuple[str, ...] = ()  # the same address on other computers


_RARE = re.compile(r"(?i)arm|aarch64|i[36]86|(?<!\d)386|x86(?![_-]64)|win32(?!-x64)|musl|baseline"
                   r"|riscv|s390|ppc|freebsd|darwin|macos|apple")  # fmt: skip


def _usual(url: Val) -> Val:
    """Put first the address that most computers would get."""
    if len(url.options) == 1:
        return url
    options = sorted(url.options, key=lambda o: (HOLE in o, len(_RARE.findall(o))))
    return Val(tuple(options), url.origin)


@dataclass
class _File:
    url: str = ""
    text: str | None = None
    folder: bool = False
    repository: str = ""
    member: str = ""


@dataclass
class World:
    profile: Profile
    reader: Reader
    events: list[Event] = field(default_factory=list)
    files: dict[str, _File] = field(default_factory=dict)
    blobs: list[tuple[str, int]] = field(default_factory=list)
    cwd: str = ""
    marks: frozenset[str] = frozenset()

    def emit(self, kind: str, line: int, flags: frozenset[str] = frozenset(), **data) -> None:
        event = Event(kind, line, flags=flags | self.marks, **data)
        if event not in self.events:
            self.events.append(event)

    # Reading and saving

    def read(self, url: Val, line: int) -> Val:
        """The script asks for the content of an address."""
        url = _usual(url)
        self.emit("download", line, url=url.text, others=url.options[1:])
        content = self.reader(url.text) if url.is_known else None
        return Val((content,), url.text) if content is not None else Val.unknown(url.text)

    def save(self, url: Val, path: Val, line: int) -> None:
        url = _usual(url)
        self.emit("download", line, url=url.text, path=path.text, others=url.options[1:])
        self.files[self.key(path.text)] = _File(url=url.text)

    def write(self, path: Val, content: Val, line: int) -> None:
        text = content.text if content.is_known else None
        self.files[self.key(path.text)] = _File(url=content.origin, text=text)

    def content(self, path: Val) -> Val:
        found = self.origin_of(path.text)
        if found is None:
            return Val.unknown()
        if found.text is not None:
            return Val((found.text,), found.url)
        text = self.reader(found.url) if found.url and HOLE not in found.url else None
        return Val((text,), found.url) if text is not None else Val.unknown(found.url)

    def extract(self, source: Val, target: Val, line: int, password: str = "") -> None:
        found = self.origin_of(source.text)
        url = found.url if found else ""
        self.emit("extract", line, url=url, path=source.text, detail=password)
        self.files[self.key(target.text or ".")] = _File(url=url, folder=True)

    def clone(self, url: Val, target: Val, line: int) -> None:
        match = re.search(r"github\.com[/:]([\w.-]+/[\w.-]+?)(?:\.git)?/?$", url.text)
        self.emit("download", line, url=url.text, path=target.text, name="repository")
        repository = match[1] if match else ""
        folder = _File(url=url.text, folder=True, repository=repository)
        self.files[self.key(target.text)] = folder

    def move(self, source: Val, target: Val) -> None:
        found = self.origin_of(source.text)
        if not found:
            return
        key = self.key(target.text)
        self.files[key] = found
        name = self.key(source.text).rsplit("/", 1)[-1]
        self.files.setdefault(f"{key}/{name}", found)

    # Running

    def execute_path(self, path: Val, line: int, flags: frozenset[str] = frozenset(), lang: str = "") -> bool:
        """Returns False when the file does not come from this script."""
        found = self.origin_of(path.text)
        if found is None:
            return False
        self.emit(
            "execute",
            line,
            flags,
            url=found.url,
            path=path.text,
            member=found.member,
            text=found.text,
            lang=lang,
        )
        return True

    def execute_text(self, code: Val, lang: str, line: int, flags: frozenset[str] = frozenset()) -> None:
        text = code.text if code.is_known else None
        if text is not None and not text.strip():
            return
        detail = "" if text is not None else code.text
        self.emit("execute", line, flags, url=code.origin, text=text, lang=lang, detail=detail)

    def act(self, rule: str, line: int, detail: str = "") -> None:
        self.emit("act", line, name=rule, detail=detail)

    def gap(self, reason: str, line: int, detail: str = "") -> None:
        self.emit("gap", line, name=reason, detail=detail)

    # Files

    def key(self, path: str) -> str:
        path = path.strip().strip("\"'").replace("\\", "/").lower()
        absolute = path.startswith(("/", HOLE, "~")) or re.match(r"[a-z]:", path)
        if self.cwd and not absolute:
            path = f"{self.cwd}/{path}".replace("\\", "/").lower()
        path = re.sub(r"/(\./)+", "/", path)
        return re.sub(r"(?<!:)/{2,}", "/", path).removeprefix("./").rstrip("/")

    def origin_of(self, path: str) -> _File | None:
        key = self.key(path)
        if key in self.files:
            return self.files[key]
        if not re.search(r"[/.]", key):  # an ordinary command, not a file
            return None
        for folder in sorted(self.files, key=len, reverse=True):
            entry = self.files[folder]
            if entry.folder and (key.startswith(folder + "/") or folder in ("", ".")):
                return self._inside(entry, key.removeprefix(folder).lstrip("/"))
        name = key.rsplit("/", 1)[-1]
        if not name or HOLE in name:
            return None
        same_name = [f for k, f in self.files.items() if k.rsplit("/", 1)[-1] == name]
        if same_name:
            return same_name[-1]
        if HOLE in key:
            for entry in reversed(self.files.values()):
                if entry.folder:
                    return self._inside(entry, name)
        return None

    @staticmethod
    def _inside(folder: _File, rest: str) -> _File:
        if folder.repository and rest:
            return _File(url=f"https://raw.githubusercontent.com/{folder.repository}/HEAD/{rest}")
        return _File(url=folder.url, member=rest)


__all__ = ["LINUX", "WINDOWS", "Event", "Profile", "World", "known"]
