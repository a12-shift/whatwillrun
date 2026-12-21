"""Ask VirusTotal about a fingerprint. The file itself is never sent."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Protocol

from .fetch import Fetched


class Web(Protocol):
    def get(self, url: str, agent: str = "", headers: dict[str, str] | None = None) -> Fetched: ...


@dataclass(frozen=True)
class Reputation:
    state: str  # malware, detected, doubt, clean, unknown, no_key, limited, bad_key, offline or no_answer
    malicious: int = 0
    engines: int = 0
    family: str = ""
    names: tuple[str, ...] = ()


# Labels that engines give when they only find something unusual.
_VAGUE = re.compile(
    r"(?i)^(|generic\w*|agent\w*|msil|heur\w*|malware|trojan|gen|variant|win32|win64|artemis|wacatac|unsafe|"
    r"suspicious|packed|obfus\w*|injector|hacktool|riskware|tool|dropper|downloader|python|nodejs|golang|rust|"
    r"autoit|script|powershell|kryptik|tedy|zusy|lazy|barys|marte|fragtor|ulise|convagent|sabsik|bulz|jaik)$"
)


class VirusTotal:
    def __init__(self, web: Web, key: str = ""):
        self.web = web
        self._key = key
        self.seen: dict[str, Reputation] = {}

    def look_up(self, fingerprint: str) -> Reputation:
        if not self._key:
            return Reputation("no_key")
        if fingerprint not in self.seen:
            self.seen[fingerprint] = self._ask(fingerprint)
        return self.seen[fingerprint]

    def _ask(self, fingerprint: str) -> Reputation:
        page = self.web.get(
            f"https://www.virustotal.com/api/v3/files/{fingerprint}", headers={"x-apikey": self._key}
        )
        if page.error:
            states = {"http_404": "unknown", "http_429": "limited", "http_401": "bad_key",
                      "http_403": "bad_key", "offline": "offline"}  # fmt: skip
            return Reputation(states.get(page.error, "no_answer"))
        try:
            found = json.loads(page.text or "")["data"]["attributes"]
        except (ValueError, KeyError, TypeError):
            return Reputation("no_answer")
        stats = found.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0))
        engines = malicious + sum(int(stats.get(k, 0)) for k in ("undetected", "harmless", "suspicious"))
        family = self._family(found)
        if malicious >= 5:
            state = "malware" if family else "detected"
        else:
            state = "detected" if malicious >= 3 else "doubt" if malicious else "clean"
        return Reputation(state, malicious, engines, family, tuple(found.get("names") or ())[:3])

    @staticmethod
    def _family(found: dict) -> str:
        classes = found.get("popular_threat_classification") or {}
        names = [str(entry.get("value", "")) for entry in classes.get("popular_threat_name") or ()]
        label = str(classes.get("suggested_threat_label", ""))
        names += re.split(r"[./]", label)[1:]
        return next((name for name in names if name and not _VAGUE.match(name) and len(name) > 2), "")
