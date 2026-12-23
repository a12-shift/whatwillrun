"""Ask VirusTotal, MalwareBazaar and Team Cymru about a fingerprint. The file itself is never sent."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Protocol

from .fetch import Fetched
from .opinions import Opinions, weigh


class Web(Protocol):
    def get(self, url: str, agent: str = "", headers: dict[str, str] | None = None,
            form: dict[str, str] | None = None) -> Fetched: ...  # fmt: skip


@dataclass(frozen=True)
class Reputation:
    # malware: they say what it does. detected: they only distrust it. Or doubt, clean, unknown, no_key, limited,
    # bad_key, offline, no_answer.
    state: str
    malicious: int = 0
    engines: int = 0
    family: str = ""
    names: tuple[str, ...] = ()
    sources: int = 0  # how many different people sent this file
    major: int = 0  # how many of the big engines report it
    opinions: Opinions = field(default_factory=Opinions)  # what the names that they give are worth
    sandboxes: int = 0  # how many sandboxes call it malicious after running it
    closed: bool = False  # an archive, and VirusTotal saw nothing inside
    revoked: bool = False  # the certificate that signs it was taken back by its issuer


# Chosen before looking at any result. The others often repeat what these say.
_MAJOR = {
    "Avast", "BitDefender", "CrowdStrike", "ESET-NOD32", "Fortinet", "Kaspersky", "Malwarebytes", "Microsoft",
    "Sophos", "Symantec", "TrendMicro",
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
    servers: tuple[tuple[str, str], ...] = ()  # where it sends, and to which malware this server belongs


def _servers(found: dict) -> tuple[tuple[str, str], ...]:
    """The settings that the sandbox of tria.ge read in the malware, when it could."""
    triage = (found.get("vendor_intel") or {}).get("Triage")
    rows = triage.get("malware_config") if isinstance(triage, dict) else None
    told = [one for one in rows or () if isinstance(one, dict)]
    return tuple(
        dict.fromkeys((str(one["c2"]), str(one.get("family") or "")) for one in told if one.get("c2"))
    )[:5]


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
                return Sample(
                    "malware",
                    str(found.get("signature") or ""),
                    str(found.get("file_name") or ""),
                    _servers(found),
                )
        except (ValueError, KeyError, IndexError, TypeError):
            pass
        return Sample("no_answer")


def state_of(malicious: int, opinions: Opinions) -> str:
    """How many engines report a file proves nothing: an official tool that opens tunnels was reported by 36 of them."""
    if opinions.sure:
        return "malware"
    # Brands that sell one engine are one opinion: that takes away a proof, and never an alarm.
    return "detected" if malicious >= 3 else "doubt" if malicious else "clean"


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
            engine: str(result.get("result") or "")
            for engine, result in (found.get("last_analysis_results") or {}).items()
            if result.get("category") == "malicious"
        }
        classes = found.get("popular_threat_classification") or {}
        opinions = weigh(
            said, [str(one.get("value", "")) for one in classes.get("popular_threat_name") or ()]
        )
        return Reputation(
            state_of(malicious, opinions), malicious, engines, opinions.family, tuple(found.get("names") or ())[:3],
            sources=int(found.get("unique_sources") or 0),
            major=len(_MAJOR & said.keys()),
            opinions=opinions,
            sandboxes=sum(
                verdict.get("category") == "malicious" for verdict in (found.get("sandbox_verdicts") or {}).values()
            ),
            closed="compressed" in (found.get("type_tags") or ())
            and not any(str(tag).startswith("contains-") for tag in found.get("tags") or ()),
            revoked="revoked" in str((found.get("signature_info") or {}).get("verified", "")),
        )  # fmt: skip
