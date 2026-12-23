"""VirusTotal, in the way that suits each person: its free service for agents, a personal key, or nothing.

The service for agents (https://ai.virustotal.com) gives 1000 questions a day to each person, without an account.
Its rules: one identity for each person, kept and reused. So it is only created when the person says yes.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from whatwillrun import __version__
from whatwillrun.fetch import Fetcher
from whatwillrun.github import GitHub
from whatwillrun.labels import COMMON
from whatwillrun.reputation import _VAGUE, Reputation, VirusTotal

from .keys import key
from .run import find, run

AGENTS = "https://ai.virustotal.com"
CLASSIC = "https://www.virustotal.com"


def place() -> Path:
    """Where VirusTotal asks agents to keep it, so that other programs of the person can use the same one."""
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "vtai" / "auth.header"


def token() -> str:
    try:
        found = re.search(r"vtai_[A-Za-z0-9_-]+", place().read_text("utf-8"))
    except OSError:
        return ""
    return found[0] if found else ""


def register(base: str = AGENTS) -> str:
    """Create the identity of this person. Only after a clear yes. Returns "" or what went wrong."""
    if token():
        return ""
    request = urllib.request.Request(
        f"{base}/api/v3/agents/register", method="POST", headers={"Content-Type": "application/json"},
        data=json.dumps({"agent_family": "whatwillrun", "agent_version": __version__}).encode(),
    )  # fmt: skip
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:
            given = str(json.load(answer).get("agent_token", ""))
    except (OSError, ValueError) as error:
        return str(error)
    if not re.fullmatch(r"vtai_[A-Za-z0-9_-]+", given):
        return "the answer holds no token"
    place().parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with os.fdopen(os.open(place(), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as output:
        output.write(f"Authorization: Bearer {given}\n")
    return ""


@dataclass(frozen=True)
class Opinion:
    """What the engines say of an address or a site."""

    state: str  # found, unknown, limited, no_key or no_answer
    malicious: int = 0
    engines: int = 0
    labels: tuple[str, ...] = ()
    link: str = ""


@dataclass(frozen=True)
class Linked:
    """A file that holds the address of a site."""

    name: str
    sha256: str
    told: Reputation


class Engines(VirusTotal):
    """The same questions as VirusTotal in whatwillrun, first through the service for agents."""

    def __init__(self, web: Fetcher, base: str = AGENTS):
        super().__init__(web, key("virustotal"))
        self.token, self.base = token(), base

    @property
    def ready(self) -> bool:
        return bool(self.token or self._key)

    @property
    def personal(self) -> bool:
        """Whether there is a key of VirusTotal itself, which answers more questions than the service for agents."""
        return bool(self._key)

    def _agent(self, path: str, body: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
        request = urllib.request.Request(
            self.base + path, data=json.dumps(body).encode() if body else None,
            headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"},
        )  # fmt: skip
        for wait in (0, 2, 5):
            time.sleep(wait)
            try:
                with urllib.request.urlopen(request, timeout=40) as answer:
                    return answer.status, json.load(answer).get("data") or {}
            except urllib.error.HTTPError as error:
                if error.code not in (502, 503, 504):
                    return error.code, {}
            except (OSError, ValueError):
                continue
        return 0, {}

    def _ask(self, fingerprint: str) -> Reputation:
        if not self.token:
            return super()._ask(fingerprint)
        status, told = self._agent(f"/api/v3/files/{fingerprint}")
        if status != 200:
            if status == 429 and self._key:
                return super()._ask(fingerprint)
            return Reputation(
                {404: "unknown", 429: "limited", 401: "bad_key", 403: "bad_key"}.get(status, "no_answer")
            )
        bad, count = _count(told)
        labels = [str(label) for label in told.get("detections") or ()]
        family = common_name(labels)
        state = (
            "malware"
            if bad >= 5 and (family or bad >= 20)
            else "detected"
            if bad >= 3
            else "doubt"
            if bad
            else "clean"
        )
        return Reputation(state, bad, count, family)

    def look_up(self, fingerprint: str) -> Reputation:
        if not self.ready:
            return Reputation("no_key")
        if fingerprint not in self.seen:
            self.seen[fingerprint] = self._ask(fingerprint)
        return self.seen[fingerprint]

    def site(self, host: str) -> Opinion:
        return self._opinion(f"/api/v3/domains/{host}", None, f"{CLASSIC}/gui/domain/{host}")

    def address(self, url: str) -> Opinion:
        """The whole address is told to VirusTotal: never one that holds a private code."""
        import base64

        id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        if self.token:
            return self._opinion("/api/v3/urls/lookup", {"url": url}, f"{CLASSIC}/gui/url/{id}")
        return self._opinion(f"/api/v3/urls/{id}", None, f"{CLASSIC}/gui/url/{id}")

    def linked(self, host: str) -> list[Linked] | None:
        """The files that hold the address of this site. None: no answer.

        Only a personal key can ask it: the service for agents has no such question.
        """
        page = self.web.get(f"{CLASSIC}/api/v3/domains/{host}/referrer_files?limit=10", headers={"x-apikey": self._key})  # fmt: skip
        if page.error:
            return None
        found = []
        try:
            for one in json.loads(page.text or "")["data"]:
                told = one["attributes"]
                name = (
                    told.get("meaningful_name") or next(iter(told.get("names") or ()), "") or one["id"][:12]
                )
                found.append(Linked(str(name), str(one["id"]), self.read(told)))
        except (ValueError, KeyError, TypeError, AttributeError):
            return None
        return sorted(found, key=lambda one: -one.told.malicious)

    def _opinion(self, path: str, body: dict[str, str] | None, link: str) -> Opinion:
        if not self.ready:
            return Opinion("no_key", link=link)
        if self.token:
            status, told = self._agent(path, body)
        else:
            page = self.web.get(CLASSIC + path, headers={"x-apikey": self._key})
            status = int(page.error[5:]) if page.error.startswith("http_") else 0 if page.error else 200
            try:
                told = json.loads(page.text or "{}")["data"]["attributes"]
            except (ValueError, KeyError, TypeError):
                told = {}
        if status != 200 or not told:
            return Opinion({404: "unknown", 429: "limited"}.get(status, "no_answer"), link=link)
        bad, count = _count(told)
        labels = tuple(str(one) for one in told.get("detections") or ())[:5]
        return Opinion("found", bad, count, labels, str(told.get("report_url") or link))


def common_name(labels: list[str]) -> str:
    """The name of a malware that at least two different labels give."""
    words: dict[str, int] = {}
    for label in {label.lower() for label in labels}:
        for word in set(re.findall(r"[a-z][a-z0-9]{3,}", label)):
            if word not in COMMON and not _VAGUE.match(word):
                words[word] = words.get(word, 0) + 1
    best = max(words, key=lambda word: words[word], default="")
    return best if words.get(best, 0) >= 2 else ""


def _count(told: dict[str, Any]) -> tuple[int, int]:
    stats = told.get("last_analysis_stats") or {}
    bad = int(stats.get("malicious", 0))
    return bad, bad + sum(int(stats.get(name, 0)) for name in ("undetected", "harmless", "suspicious"))


def engines(web: Fetcher) -> Engines:
    return Engines(web)


def second_opinion(web: Fetcher, fingerprint: str) -> tuple[int, int, str] | None:
    """The engines of Filescan.io (OPSWAT), without a key: how many report the file, out of how many, and when.

    Only this count is used. The verdict of the site itself calls ordinary installers malicious.
    """
    page = web.get(f"https://www.filescan.io/api/reputation/hash?sha256={fingerprint}")
    if page.error:
        return None
    try:
        told = json.loads(page.text or "").get("mdcloud") or {}
        return (
            int(told.get("detected_av_engines") or 0),
            int(told.get("total_av_engines") or 0),
            str(told.get("scan_time") or "")[:10],
        )
    except (ValueError, AttributeError):
        return None


DRIVERS = "https://raw.githubusercontent.com/magicsword-io/LOLDrivers/main/detections/hashes/samples_"


def known_drivers(web: Fetcher) -> dict[str, str]:
    """Drivers with a hole that attackers use to enter Windows, and malicious ones (LOLDrivers, Apache-2.0)."""
    found: dict[str, str] = {}
    for group in ("vulnerable", "malicious"):
        page = web.get(f"{DRIVERS}{group}.sha256")
        found |= dict.fromkeys(re.findall(r"\b[0-9a-f]{64}\b", (page.text or "").lower()), group)
    return found


class _WithGh(GitHub):
    """GitHub answers 60 questions an hour to somebody it does not know. After that, its own program asks for me,
    when the person has it and is already signed in: the token stays in that program, I never see it."""

    def _ask(self, path: str, accept: str = "application/vnd.github+json") -> tuple[str | None, str]:
        text, error = (None, "limited") if self.limited and not self._token else super()._ask(path, accept)
        program = find("gh") if error == "limited" else None
        if not program:
            return text, error
        ran = run([program, "api", "--method", "GET", "-H", f"Accept: {accept}", path.lstrip("/")], 30)
        if ran.code == 0:
            return ran.text, ""
        found = re.search(rb"HTTP (\d{3})", ran.err)
        return None, f"http_{found[1].decode()}" if found else "limited"


def github_of(web: Fetcher) -> GitHub:
    return _WithGh(web, key("github"))
