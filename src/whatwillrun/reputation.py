"""Ask VirusTotal, MalwareBazaar and Team Cymru about a fingerprint. The file itself is never sent."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Protocol

from .fetch import Fetched
from .labels import COMMON


class Web(Protocol):
    def get(self, url: str, agent: str = "", headers: dict[str, str] | None = None,
            form: dict[str, str] | None = None) -> Fetched: ...  # fmt: skip


@dataclass(frozen=True)
class Reputation:
    state: str  # malware, detected, doubt, clean, unknown, no_key, limited, bad_key, offline or no_answer
    malicious: int = 0
    engines: int = 0
    family: str = ""
    names: tuple[str, ...] = ()
    sources: int = 0  # how many different people sent this file
    major: int = 0  # how many of the big engines report it
    sandboxes: int = 0  # how many sandboxes call it malicious after running it
    closed: bool = False  # an archive, and VirusTotal saw nothing inside
    revoked: bool = False  # the certificate that signs it was taken back by its issuer


# Labels that engines give when they only find something unusual.
_VAGUE = re.compile(
    r"(?i)^(|generic\w*|agent\w*|msil|heur\w*|malware|trojan|gen\d*|variant|win32|win64|artemis|wacatac|unsafe|"
    r"suspicious|packed|obfus\w*|injector|hacktool|riskware|tool|dropper|downloader|python|nodejs|golang|rust|"
    r"autoit|script|powershell|kryptik|tedy|zusy|lazy|barys|marte|fragtor|ulise|convagent|sabsik|bulz|jaik|"
    r"usbl\w{4})$"
)
# Chosen before looking at any result. The others often repeat what these say.
_MAJOR = {
    "Avast", "BitDefender", "CrowdStrike", "ESET-NOD32", "Fortinet", "Kaspersky", "Malwarebytes", "Microsoft",
    "Sophos", "Symantec", "TrendMicro",
}  # fmt: skip
# Engines of one company, or that use the same engine: together, they are one opinion.
_SAME = {
    engine: group[0]
    for group in (
        ("Alibaba", "alibabacloud"),
        ("Avast", "AVG"),
        ("Avira", "F-Secure", "WithSecure"),
        ("BitDefender", "ALYac", "Ad-Aware", "Arcabit", "CTX", "Emsisoft", "FireEye", "GData",
         "MicroWorld-eScan", "Trellix", "VIPRE"),
        ("K7AntiVirus", "K7GW"),
        ("McAfee", "McAfeeD", "Skyhigh", "TrellixENS"),
        ("Sophos", "ZoneAlarm"),
        ("TrendMicro", "TrendMicro-HouseCall"),
    )
    for engine in group
}  # fmt: skip


def registry_address(fingerprint: str) -> str:
    """Team Cymru keeps a free register of known malware, asked through the DNS. No key, no account."""
    name = f"{fingerprint[:32]}.{fingerprint[32:]}.hash.cymru.com"
    return f"https://cloudflare-dns.com/dns-query?name={name}&type=TXT"


def registry_share(web: Web, fingerprint: str) -> int | None:
    """The share of engines, out of 100, that report this file. 0: the register does not know it. None: no answer."""
    page = web.get(registry_address(fingerprint), headers={"Accept": "application/dns-json"})
    if page.error:
        return None
    try:
        answers = json.loads(page.text or "").get("Answer") or ()
        texts = [str(answer["data"]) for answer in answers if answer["type"] == 16]
    except (ValueError, KeyError, TypeError, AttributeError):
        return None
    found = re.fullmatch(r'"?\d+ (\d{1,3})"?', texts[0]) if texts else None
    return min(100, int(found[1])) if found else 0


BAZAAR = "https://mb-api.abuse.ch/api/v1/"


@dataclass(frozen=True)
class Sample:
    """What MalwareBazaar answers. It keeps samples of malware, and a few official programs by mistake."""

    state: str  # malware, unknown, no_key, bad_key, offline or no_answer
    family: str = ""
    name: str = ""  # the name that the file had


class MalwareBazaar:
    def __init__(self, web: Web, key: str = ""):
        self.web = web
        self._key = key

    def look_up(self, fingerprint: str) -> Sample:
        if not self._key:
            return Sample("no_key")
        page = self.web.get(
            BAZAAR, headers={"Auth-Key": self._key}, form={"query": "get_info", "hash": fingerprint}
        )
        if page.error:
            states = {"http_401": "bad_key", "http_403": "bad_key", "offline": "offline"}
            return Sample(states.get(page.error, "no_answer"))
        try:
            answer = json.loads(page.text or "")
            if answer["query_status"] == "hash_not_found":
                return Sample("unknown")
            found = answer["data"][0]
            if found["sha256_hash"] == fingerprint:
                return Sample("malware", str(found.get("signature") or ""), str(found.get("file_name") or ""))
        except (ValueError, KeyError, IndexError, TypeError):
            pass
        return Sample("no_answer")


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
        return self.read(found)

    @classmethod
    def read(cls, found: dict) -> Reputation:
        """What VirusTotal says of one file, already received."""
        stats = found.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0))
        engines = malicious + sum(int(stats.get(k, 0)) for k in ("undetected", "harmless", "suspicious"))
        said = {
            engine: str(result.get("result") or "").lower()
            for engine, result in (found.get("last_analysis_results") or {}).items()
            if result.get("category") == "malicious"
        }
        family = cls._family(found, said)
        major = len(_MAJOR & said.keys())
        if malicious >= 5 and (major >= 5 or (major >= 3 and family)):
            state = "malware"
        else:
            state = "detected" if malicious >= 3 else "doubt" if malicious else "clean"
        return Reputation(
            state, malicious, engines, family, tuple(found.get("names") or ())[:3],
            sources=int(found.get("unique_sources") or 0),
            major=major,
            sandboxes=sum(
                verdict.get("category") == "malicious" for verdict in (found.get("sandbox_verdicts") or {}).values()
            ),
            closed="compressed" in (found.get("type_tags") or ())
            and not any(str(tag).startswith("contains-") for tag in found.get("tags") or ()),
            revoked="revoked" in str((found.get("signature_info") or {}).get("verified", "")),
        )  # fmt: skip

    @staticmethod
    def _family(found: dict, said: dict[str, str]) -> str:
        """The name on which the most companies agree, two at least."""
        classes = found.get("popular_threat_classification") or {}
        names = [str(entry.get("value", "")).lower() for entry in classes.get("popular_threat_name") or ()]
        labels: dict[str, str] = {}  # engines that write exactly the same thing copy each other
        for engine, result in said.items():
            labels.setdefault(result.removesuffix(" (b)").removeprefix("malware."), _SAME.get(engine, engine))
        agree = {
            name: len({company for label, company in labels.items() if name in label})
            for name in names
            if len(name) > 2 and name not in COMMON and not _VAGUE.match(name)
        }
        best = max(agree, key=agree.__getitem__, default="")
        return best if agree.get(best, 0) >= 2 else ""
