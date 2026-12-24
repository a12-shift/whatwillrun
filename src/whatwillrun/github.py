"""What GitHub says about a project and the files it publishes."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, unquote

from .reputation import Web
from .rules import is_file_drop
from .target import PROMPTS, guess_language, parse

API = "https://api.github.com"
_ASSET = re.compile(
    r"https://github\.com/([\w.-]+/[\w.-]+)/releases/(?:download/([^/]+)|(latest)/download)/([^/?#]+)"
)
_RUNS = re.compile(
    r"(?im)\|\s*(sudo\s+)?(\w*sh|iex|python3?|invoke-expression)\b|^\s*(PS[^>\n]*>\s*)?(iex|irm|iwr|curl|wget|"
    r"mshta|powershell|bash|sh|\./|\.\\)|\b(git clone|npx|npm (i|install)|pip install|uvx)\b"
)
_STARTS = re.compile(
    r"(?i)^\s*(sudo|doas|cd|chmod|export|eval|exec|source|open|osascript|node|deno|bun|python[\d.]*|py|perl|ruby|php|"
    r"npm|pnpm|yarn|bunx|uv|pip[\d.]*|pipx|brew|apt|apt-get|dnf|docker|git|go|cargo|make|cmd|start|start-process|"
    r"saps|invoke-\w+|set-\w+|add-\w+|rundll32|regsvr32|msiexec|wscript|cscript|certutil|bitsadmin|reg|schtasks|"
    r"[&.$]\s*\S+|[a-z]:\\\S+|\S+\.(exe|msi|bat|cmd|ps1|sh|vbs|js|hta))(\.exe)?(?=\s|$)"
)
_GOES_ON = re.compile(r"(\\|`|\^|\||&&)\s*$")
_SHOWS = {"text", "txt", "plaintext", "plain", "output", "log"}  # what a program answers, not what is typed
_SESSIONS = {"console", "shell-session", "shellsession", "sh-session", "terminal", *_SHOWS}
_EXAMPLE = re.compile(  # curl … | sh: there is no address
    r"(?i)(curl|wget|irm|iwr|invoke-\w+)(\s+-[\w-]+)*\s+(…|\.\.\.)\s*\|\s*(sudo\s+)?(\w*sh|iex|invoke-expression)"
)
_PROGRAMS = (
    r"(?i)\.(exe|msi|msix|zip|7z|rar|dmg|pkg|deb|rpm|appimage|apk|jar|bat|cmd|ps1|sh|vsix|tar\.\w+|tgz)$"
)
_OTHER_LANGUAGES = {
    "python", "py", "js", "javascript", "ts", "typescript", "json", "yaml", "yml", "toml", "html", "css",
    "c", "cpp", "csharp", "cs", "go", "rust", "java", "ruby", "php", "sql", "xml", "diff", "ini", "lua",
}  # fmt: skip


@dataclass(frozen=True)
class Asset:
    name: str
    size: int
    sha256: str
    url: str


@dataclass(frozen=True)
class Project:
    name: str
    stars: int = 0
    created: str = ""
    owner: str = ""
    followers: int = 0
    repositories: int = 0
    fork_of: str = ""
    error: str = ""

    @property
    def _days(self) -> int:
        try:
            return (datetime.now(UTC) - datetime.fromisoformat(self.created)).days
        except ValueError:
            return 0

    @property
    def established(self) -> bool:
        return self.stars >= 500 and self._days >= 365 and self.followers >= 10

    @property
    def without_history(self) -> bool:
        """What the accounts made to spread a single infected project have in common."""
        return not self.error and bool(self.owner) and self.followers == 0 and self.repositories <= 1


@dataclass(frozen=True)
class Origin:
    """Who published a file, compared with the files published before."""

    uploader: str = ""
    same_hand: bool | None = None  # None when there is nothing to compare with
    attested: bool = False  # GitHub signed that its own computers built it from the code


@dataclass(frozen=True)
class Command:
    text: str
    language: str
    line: int


class GitHub:
    def __init__(self, web: Web, token: str = ""):
        self.web = web
        self._token = token
        self.limited = False

    def _ask(self, path: str, accept: str = "application/vnd.github+json") -> tuple[str | None, str]:
        headers = {"Accept": accept, "X-GitHub-Api-Version": "2022-11-28"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        page = self.web.get(API + path, headers=headers)
        if page.error in ("http_403", "http_429"):
            self.limited = True
            return None, "limited"
        return page.text, page.error

    def _json(self, path: str) -> tuple[dict[str, Any], str]:
        text, error = self._ask(path)
        try:
            data = json.loads(text) if text else {}
        except ValueError:
            return {}, "no_answer"
        return (data, error) if isinstance(data, dict) else ({}, "no_answer")

    def asset(self, url: str) -> Asset | None:
        """The file behind a download address, with the fingerprint that GitHub computed."""
        found = _ASSET.match(url)
        if not found:
            return None
        repository, tag, _, name = found.groups()
        name = unquote(name)
        return next(
            (a for a in self._assets(repository, f"tags/{tag}" if tag else "latest") if a.name == name), None
        )

    def _assets(self, repository: str, release: str) -> list[Asset]:
        data, _ = self._json(f"/repos/{repository}/releases/{release}")
        return [
            Asset(
                str(item.get("name", "")),
                int(item.get("size") or 0),
                str(item.get("digest") or "").removeprefix("sha256:"),
                str(item.get("browser_download_url", "")),
            )
            for item in data.get("assets") or ()
        ]

    def origin(self, url: str) -> Origin:
        """Compare who put a file in a release with who did it for the older ones."""
        found = _ASSET.match(url)
        if not found:
            return Origin()
        repository, tag, name = found[1], unquote(found[2] or ""), unquote(found[4])
        text, _ = self._ask(f"/repos/{repository}/releases?per_page=30")
        try:
            releases = [release for release in json.loads(text or "[]") if isinstance(release, dict)]
        except (ValueError, TypeError):
            return Origin()
        releases.sort(key=lambda release: str(release.get("published_at", "")), reverse=True)
        places = [
            place for place, release in enumerate(releases)
            if (release.get("tag_name") == tag if tag else not release.get("prerelease"))
        ]  # fmt: skip
        files = [item for place in places[:1] for item in releases[place].get("assets") or ()
                 if item.get("name") == name]  # fmt: skip
        if not files:
            return Origin()
        uploader = _login(files[0])
        before = {_login(item) for old in releases[places[0] + 1 :] for item in old.get("assets") or ()} - {
            ""
        }
        proof, _ = self._json(f"/repos/{repository}/attestations/{files[0].get('digest')}")
        same = uploader in before if uploader and before else None
        return Origin(uploader, same, bool(proof.get("attestations")))

    def better_known(self, repository: str, stars: int) -> str:
        """Another project, much more followed, whose name this one takes: "owner/name (stars)"."""
        words = [word for word in re.split(r"[-_.]", repository.rpartition("/")[2].lower()) if len(word) >= 4]
        for word in words[:2]:
            data, _ = self._json(f"/search/repositories?q={word}+in:name&sort=stars&per_page=5")
            for item in data.get("items") or ():
                name, count = str(item.get("full_name", "")), int(item.get("stargazers_count") or 0)
                same = name.rpartition("/")[2].lower() == word and name.lower() != repository.lower()
                if same and count >= max(100, 10 * stars):
                    return f"{name} ({count})"
        return ""

    def had(self, repository: str, folder: str, date: datetime) -> bool:
        """True when this folder already existed on that day."""
        text, _ = self._ask(
            f"/repos/{repository}/commits?path={quote(folder)}&per_page=1&until={date:%Y-%m-%d}T00:00:00Z"
        )
        try:
            commits = json.loads(text or "[]")
        except ValueError:
            return False
        return isinstance(commits, list) and bool(commits)

    def published(self, repository: str) -> list[Asset]:
        """The files of the last release that people would open."""
        return [asset for asset in self._assets(repository, "latest") if re.search(_PROGRAMS, asset.name)]

    def project(self, repository: str) -> Project:
        data, error = self._json(f"/repos/{repository}")
        if error or not data:
            return Project(repository, error=error or "no_answer")
        login = str((data.get("owner") or {}).get("login", ""))
        person, owner_error = self._json(f"/users/{login}")
        return Project(
            name=str(data.get("full_name", repository)),
            stars=int(data.get("stargazers_count") or 0),
            created=str(data.get("created_at", "")),
            owner=login if not owner_error else "",
            followers=int(person.get("followers") or 0),
            repositories=int(person.get("public_repos") or 0),
            fork_of=str((data.get("parent") or {}).get("full_name", "")),
        )

    def readme(self, repository: str) -> str:
        return self._ask(f"/repos/{repository}/readme", "application/vnd.github.raw+json")[0] or ""

    def commands(self, repository: str) -> list[Command]:
        """The commands that the README asks to run."""
        return readme_commands(self.readme(repository))

    def downloads(self, repository: str) -> list[str]:
        """The programs that the README offers with a link, outside of the releases."""
        return offered(self.readme(repository))


def offered(text: str) -> list[str]:
    """The programs to which a text leads."""
    links = [link.rstrip(".,;:!*_") for link in re.findall(r"https?://[^\s)\]}\"'<>|\\`]+", text)]
    return list(dict.fromkeys(link for link in links if _offered(link)))


def _offered(link: str) -> bool:
    if re.search(r"(?i)^https://github\.com/[^/]+/[^/]+/(archive|raw|blob)/", link):
        return False
    return is_file_drop(link) or bool(re.search(_PROGRAMS, link.split("?")[0].split("#")[0]))


def _login(item: dict[str, Any]) -> str:
    return str((item.get("uploader") or {}).get("login", ""))


def _prompt(line: str) -> tuple[int, str] | None:
    """Where the command starts after the prompt, and the language it tells. A # is more often a comment."""
    for shape, language in PROMPTS:
        found = re.match(shape, line)
        if found and "#" not in found[0]:
            return found.end(), language
    return None


def _typed(block: str, name: str) -> tuple[str, str]:
    """What somebody types in a terminal session, without what the terminal answers, and the language it tells.

    A line that could be run is kept even without a prompt: a trap must not be able to hide there.
    """
    lines = block.split("\n")
    prompts = [_prompt(line) for line in lines]
    language = next((prompt[1] for prompt in prompts if prompt), "")
    if name not in _SESSIONS or not (language or name in _SHOWS):
        return block, ""
    kept, goes_on = [], False
    for line, prompt in zip(lines, prompts, strict=True):
        follows = re.match(r"\s*>{1,2} ", line) if kept else None
        if prompt or follows:
            line = line[prompt[0] if prompt else follows.end() :]
        if prompt or follows or goes_on or _RUNS.search(line) or _STARTS.search(line):
            kept.append(line)
            goes_on = bool(_GOES_ON.search(line))
        else:
            goes_on = False
    return "\n".join(kept), language


def readme_commands(text: str) -> list[Command]:
    found: list[Command] = []
    outside = text
    for block in re.finditer(r"(?ms)^([ \t]*)(```+|~~~+)[ \t]*([\w+-]*)[^\n]*\n(.*?)^\1\2", text):
        outside = outside.replace(block[0], "\n" * block[0].count("\n"))
        if block[3].lower() in _OTHER_LANGUAGES or not _RUNS.search(block[4]):
            continue
        name = block[3].lower()
        typed, prompt = _typed(re.sub(rf"(?m)^{block[1]}", "", block[4]), name)
        if not _RUNS.search(typed):
            continue
        target = parse(typed)
        line = text.count("\n", 0, block.start(4)) + 1
        told = {"bash": "shell", "sh": "shell", "shell": "shell", "zsh": "shell", "powershell": "powershell",
                "pwsh": "powershell", "ps1": "powershell", "cmd": "batch", "bat": "batch"}  # fmt: skip
        if target.kind == "command":
            language = told.get(name) or prompt or target.language
            found.append(Command(target.value, language, line))
    for piece in re.finditer(r"(?<!`)`([^`\n]{8,})`(?!`)", outside):
        if _EXAMPLE.fullmatch(piece[1].strip()):
            continue
        if re.search(r"(?i)\|\s*(sudo\s+)?(\w*sh|iex)\b|\biex\b|^mshta\b|^powershell\b", piece[1]):
            found.append(
                Command(piece[1], guess_language(piece[1]), text.count("\n", 0, text.find(piece[0])) + 1)
            )
    return found
