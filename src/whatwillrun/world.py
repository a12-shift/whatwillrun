"""What a script does, recorded while it is being read: nothing here touches the computer."""

from __future__ import annotations

import contextlib
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from .values import HOLE, Val, known

Reader = Callable[[str], str | None]


MAX_DEPTH = 5


@dataclass(frozen=True)
class Profile:
    """A made-up computer. Scripts are read as if they ran there, never with real names."""

    system: str
    variables: dict[str, str]
    files: dict[str, str] = field(default_factory=dict)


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
        "EUID": "1000",
        "UID": "1000",
        "HOSTNAME": "pc",
        "LANG": "en_US.UTF-8",
        "PATH": "/usr/local/bin:/usr/bin:/bin",
    },
    {
        "/proc/self/exe": "\x7fELF\x02\x01\x01",
        "/etc/os-release": 'PRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\n'
        'VERSION="24.04.1 LTS (Noble Numbat)"\nVERSION_CODENAME=noble\nID=ubuntu\nID_LIKE=debian\n'
        "UBUNTU_CODENAME=noble\n",
        "/etc/lsb-release": "DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=24.04\nDISTRIB_CODENAME=noble\n",
        "/etc/debian_version": "trixie/sid\n",
    },
)


@dataclass(frozen=True)
class Event:
    """One thing the script does.

    kind: download, execute, extract, install, package, act, upload or gap.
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
    agent: str = ""  # the name that the script gives itself when it asks for a page
    accept: str = ""  # the kind of answer that it asks for
    args: tuple[Val, ...] = ()  # what is given to the script that runs
    env: tuple[tuple[str, str], ...] = ()  # the variables that it receives


_PROGRAM_FOLDER = re.compile(r"(^|/)s?bin(/[^/]+)?$")
_PASSING_PLACE = re.compile(r"(?i)^\./|(^|/)(tmp|temp|downloads|public)/|^/dev/shm/")
# A folder of another computer, which can be anywhere on the internet: \\\\server\\share\\setup.exe
_FAR_PLACE = re.compile(r"(?i)^//(?![.?]/|wsl(\.localhost|\$)/|localhost/|127\.)[\w.-]+(@\w+)*/")
_SOURCES = re.compile(r"/etc/(apt/sources\.list|yum\.repos\.d/|zypp/repos\.d/|apk/repositories|pacman\.conf)")
_OF_WINDOWS = re.compile(r"(?i)(powershell|pwsh|cmd|curl|tar|git|python|reg|certutil|msiexec|where)\.exe$")
_HIDDEN_FILE = re.compile(r"^(/tmp|/var/tmp|/dev/shm)/(.*/)?\.\w[^/]*$")
_SYSTEM_PLACE = re.compile(
    r"(/usr|/s?bin|/etc|/opt|/lib|/system|/library|/applications|c:/windows|c:/program files)/"
)
_RARE = re.compile(r"(?i)arm|aarch64|i[36]86|(?<!\d)386|x86(?![_-]64)|win32(?!-x64)|musl|baseline"
                   r"|riscv|s390|ppc|freebsd|darwin|macos|apple")  # fmt: skip


def _usual(url: Val) -> Val:
    """Put first the address that most computers would get, with the http:// that programs add."""
    options = [
        re.sub(r"[\s<>\"].*", HOLE, o.strip(), flags=re.DOTALL) for o in url.options
    ]  # a page instead of a version
    options = [f"http://{o}" if re.match(r"(?i)(?!localhost)[\w-]+(\.[\w-]+)*\.[a-z]{2,}(/|:\d|\?|$)", o) else o
               for o in options if o] or [""]  # fmt: skip
    options = sorted(options, key=lambda o: (HOLE in o, len(_RARE.findall(o))))
    return Val(tuple(options), url.origin)


@dataclass
class _File:
    url: str = ""
    text: str | None = None
    folder: bool = False
    repository: str = ""
    member: str = ""


def _language(path: str, text: str) -> str:
    ending = path.rsplit(".", 1)[-1].lower().strip("\"'")
    known_endings = {"ps1": "powershell", "psm1": "powershell", "bat": "batch", "cmd": "batch", "sh": "shell",
                     "py": "python", "js": "javascript", "vbs": "vbscript"}  # fmt: skip
    return known_endings.get(ending, "shell" if re.match(r"#!.*\b(ba|z|da)?sh\b", text) else "")


@dataclass
class World:
    profile: Profile
    reader: Reader
    redirect: Reader = lambda url: None
    events: list[Event] = field(default_factory=list)
    files: dict[str, _File] = field(default_factory=dict)
    blobs: list[tuple[str, int]] = field(default_factory=list)
    cwd: str = ""
    marks: frozenset[str] = frozenset()
    depth: int = 0
    encoded_here: set[str] = field(default_factory=set)  # base64 made by the script itself, in plain sight
    decoded: set[str] = field(
        default_factory=set
    )  # found in an answer, or made of numbers: code only if it runs
    failed: bool = False  # as I read it, the script always ends with an error
    agent: str = ""  # the name given by the next request
    accept: str = ""  # the kind of answer asked by the next request
    asked: dict[str, tuple[str, str]] = field(default_factory=dict)  # address -> agent, accept
    outer_line: int = 0  # when a command is read inside another one, the line of the outer one

    given: dict[str, str] = field(default_factory=dict)  # variables that the programs it starts receive
    script: str = ""  # where the script being read is, when it comes from a copied repository
    copied: set[str] = field(default_factory=set)  # what was copied elsewhere before (damage.py)

    def inside(self, repository: str, path: str) -> None:
        """The script being read is a file of a copied repository, next to all the others."""
        root = "/repo" if self.profile.system == "linux" else "c:/repo"
        self.files[root] = _File(url=f"https://github.com/{repository}", folder=True, repository=repository)
        self.script, self.cwd = f"{root}/{path}", root

    def __post_init__(self) -> None:
        for path, text in self.profile.files.items():
            self.files.setdefault(path, _File(text=text))

    def emit(self, kind: str, line: int, flags: frozenset[str] = frozenset(), **data) -> None:
        data["agent"], data["accept"] = self.asked.get(data.get("url", ""), ("", ""))
        if kind == "execute":
            if data.get("text") and self.was_decoded(data["text"]):
                self.act("encoded_code", line, data["text"][:200])
            data["env"] = tuple((name, text) for name, text in self.given.items() if len(text) < 500)
        event = Event(kind, self.outer_line or line, flags=flags | self.marks, **data)
        if event not in self.events:
            self.events.append(event)

    def was_decoded(self, text: str) -> bool:
        """Whether what runs holds something that the script had to decode first."""
        return text.strip() in self.decoded or any(len(one) >= 8 and one in text for one in self.decoded)

    @contextlib.contextmanager
    def maybe(self) -> Iterator[None]:
        """What happens inside depends on something unknown."""
        marks = self.marks
        self.marks = marks | {"maybe"}
        try:
            yield
        finally:
            self.marks = marks

    # Reading and saving

    def read(self, url: Val, line: int) -> Val:
        """The script asks for the content of an address."""
        url = _usual(url)
        self.asked[url.text] = self.agent, self.accept
        self.emit("download", line, url=url.text, others=url.options[1:])
        content = self.reader(url.text) if url.is_known else None
        return Val((content,), url.text) if content is not None else Val.unknown(url.text)

    def follow(self, url: Val, line: int) -> Val:
        """The script only asks where an address leads, often to learn a version."""
        url = _usual(url)
        self.asked[url.text] = self.agent, self.accept
        self.emit("download", line, url=url.text, name="only_asked")
        found = self.redirect(url.text) if url.is_known else None
        return known(found) if found else Val.unknown()

    def save(self, url: Val, path: Val, line: int) -> None:
        url = _usual(url)
        self.asked[url.text] = self.agent, self.accept
        self.emit("download", line, url=url.text, path=path.text, others=url.options[1:])
        self.files[self.key(path.text)] = _File(url=url.text)
        self._source_of_programs(path.text, url.text, line)
        if _PROGRAM_FOLDER.search(self.key(path.text)):
            self.install(path, line)

    def install(self, path: Val, line: int) -> None:
        """This file is made ready to be started, or put where programs are."""
        found = self.origin_of(path.text)
        if found is not None and found.url and not (found.folder and found.repository):
            copy = frozenset({"clone"}) if found.repository else frozenset()
            self.emit("install", line, copy, url=found.url, path=path.text, member=found.member)

    def _source_of_programs(self, path: str, evidence: str, line: int) -> None:
        if _SOURCES.search(self.key(path)):
            found = re.search(r"https?://[^\s\"']+", evidence)
            self.act("adds_source", line, found[0] if found else path)

    def write(self, path: Val, content: Val, line: int) -> None:
        self._source_of_programs(path.text, content.text, line)
        text = content.text if content.is_known else None
        self.files[self.key(path.text)] = _File(url=content.origin, text=text)

    def append(self, path: Val, content: Val, line: int) -> None:
        old = self.files.get(self.key(path.text))
        if old is not None and old.text is not None and content.is_known:
            self.files[self.key(path.text)] = _File(url=old.url, text=old.text + content.text)
        elif old is None:
            self.write(path, content, line)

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
        if found is None or not found.url:
            if found is None or found.text is None:
                self.gap("unknown_origin", line, source.text)
            return
        self.emit("extract", line, url=found.url, path=source.text, detail=password)
        self.files[self.key(target.text or ".")] = _File(url=found.url, folder=True)

    def clone(self, url: Val, target: Val, line: int) -> None:
        match = re.search(r"github\.com[/:]([\w.-]+/[\w.-]+?)(?:\.git)?/?$", url.text)
        self.emit("download", line, url=url.text, path=target.text, name="repository")
        repository = match[1] if match else ""
        folder = _File(url=url.text, folder=True, repository=repository)
        self.files[self.key(target.text)] = folder

    def move(self, source: Val, target: Val, line: int = 0) -> None:
        found = self.origin_of(source.text)
        if not found:
            return
        key = self.key(target.text)
        self.files[key] = found
        name = self.key(source.text).rsplit("/", 1)[-1]
        self.files.setdefault(f"{key}/{name}", found)
        if _PROGRAM_FOLDER.search(key):
            self.install(target, line)

    # Running

    def execute_path(self, path: Val, line: int, flags: frozenset[str] = frozenset(), lang: str = "",
                     args: tuple[Val, ...] = ()) -> bool:  # fmt: skip
        """Returns False when the file does not come from this script."""
        found = self.origin_of(path.text)
        bare = not lang and not re.search(r"[/\\]", path.text)
        bare &= self.profile.system == "linux" or bool(_OF_WINDOWS.match(path.text))
        if bare and found is not None and found.repository and self.key(path.text) not in self.files:
            found = None  # a name without a folder is looked for among the programs of the computer
        if found is None:
            if self.lost(path.text) or (lang and not _SYSTEM_PLACE.match(self.key(path.text))):
                self.gap("unknown_origin", line, path.text)
            return False
        own = found.text is not None and not found.url
        lang = lang or (_language(path.text, found.text or "") if own else "")
        if _HIDDEN_FILE.search(path.text.replace("\\", "/")):
            self.act("hidden_file", line, path.text)
        own_copy = flags | {"clone"} if found.repository else flags
        self.emit("execute", line, own_copy, url=found.url, path=path.text, member=found.member,
                  text=found.text, lang=lang, args=args)  # fmt: skip
        if own:
            self._read_inside(found.text or "", lang, line, flags, args)
        return True

    def lost(self, path: str) -> bool:
        """A file that somebody must have put there, although I did not see it."""
        plain = path.replace("\\", "/")
        return bool(_PASSING_PLACE.search(plain) or _FAR_PLACE.match(plain))

    def execute_text(self, code: Val, lang: str, line: int, flags: frozenset[str] = frozenset(),
                     args: tuple[Val, ...] = ()) -> None:  # fmt: skip
        text = code.text if code.is_known else None
        if text is not None and not text.strip():
            return
        detail = "" if text is not None else code.text
        self.emit("execute", line, flags, url=code.origin, text=text, lang=lang, detail=detail, args=args)
        if text is not None and not code.origin:
            self._read_inside(text, lang, line, flags, args)

    def _read_inside(self, text: str, lang: str, line: int, flags: frozenset[str],
                     args: tuple[Val, ...] = ()) -> None:  # fmt: skip
        """A command given to another program, or a script that the script wrote itself."""
        from . import languages

        if self.depth >= MAX_DEPTH or lang not in languages.READERS:
            return
        saved = self.marks, self.cwd, self.outer_line
        given = dict(self.given)
        self.marks |= flags & {"hidden", "admin"}
        self.outer_line = self.outer_line or line
        self.depth += 1
        try:
            languages.read(lang, text, self, args)
        finally:
            self.marks, self.cwd, self.outer_line = saved
            self.given = given
            self.depth -= 1

    def act(self, rule: str, line: int, detail: str = "") -> None:
        self.emit("act", line, name=rule, detail=detail)

    def gap(self, reason: str, line: int, detail: str = "") -> None:
        self.emit("gap", line, name=reason, detail=detail)

    # Files

    def key(self, path: str) -> str:
        return self._full(path).lower()

    def enter(self, folder: str) -> None:
        self.cwd = self._full(folder)

    def _full(self, path: str) -> str:
        path = path.strip().strip("\"'").replace("\\", "/")
        absolute = path.startswith(("/", HOLE, "~")) or re.match(r"[A-Za-z]:", path)
        if self.cwd and not absolute:
            path = f"{self.cwd}/{path}".replace("\\", "/")
        path = re.sub(r"/(\./)+", "/", path)
        while (shorter := re.sub(r"(^|/)(?!\.\.?/)[^/]+/\.\./", r"\1", path)) != path:
            path = shorter
        return re.sub(r"(?<!:)/{2,}", "/", path).removeprefix("./").rstrip("/")

    def origin_of(self, path: str) -> _File | None:
        full = self._full(path)
        key = full.lower()
        if key in self.files:
            return self.files[key]
        if not re.search(r"[/\\.]", path):  # an ordinary command, not a file
            return None
        for folder in sorted(self.files, key=len, reverse=True):
            entry = self.files[folder]
            relative = folder in ("", ".") and not re.match(r"/|[a-z]:", key)
            if entry.folder and (key.startswith(folder + "/") or relative):
                rest = full[len(folder) :] if key.startswith(folder) else full
                return self._inside(entry, rest.lstrip("/"))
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
        if folder.repository and not rest:
            return folder
        if folder.repository:
            url = f"https://raw.githubusercontent.com/{folder.repository}/HEAD/{rest}"
            return _File(url=url, repository=folder.repository)
        return _File(url=folder.url, member=rest)


__all__ = ["LINUX", "WINDOWS", "Event", "Profile", "World", "known"]
