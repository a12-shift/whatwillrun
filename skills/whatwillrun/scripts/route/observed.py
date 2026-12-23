"""What the thing did when somebody else ran it, in a sandbox: a computer made for that, and erased afterwards.

VirusTotal keeps the reports of several of them, found again by a fingerprint. Nothing is run here, nothing is sent.
A report never clears anything: malware can notice the sandbox and stay quiet. It tells what was seen, on which day.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from whatwillrun.fetch import Fetcher

from . import sites

ASK = "https://www.virustotal.com/api/v3/files/{}/behaviours?limit=10"
_STATIC = ("CAPA",)  # it reads the code and runs nothing: what it says is an ability, not an act
_LOUD = (
    "Microsoft Sysinternals",
)  # it writes down the whole computer, with everything that Windows does meanwhile
# What the sandbox itself or Windows starts, whatever is being tested.
_BACKGROUND = re.compile(
    r"(?i)\\(svchost|services|wmiprvse|dllhost|conhost|explorer|unarchiver|7za|loaddll(32|64)|taskhostw?|sppsvc|wuauclt|lsass|csrss|smss|winlogon|"
    r"runtimebroker|searchindexer|searchprotocolhost|searchfilterhost|backgroundtaskhost|wermgr|werfault|audiodg|slui|usoclient|mousocoreworker|"
    r"securityhealth(service|systray|host)|sgrmbroker|spoolsv|smartscreen|applicationframehost|textinputhost|microsoftedgeupdate|msedge|msedgewebview2|identity_helper|sihost|ctfmon|compattelrunner|upfc|mscorsvw|tiworker|trustedinstaller)\.exe\b"
    r"|\.tmp\"? /SL5=|-pinfected\b|^xterm -hold|/tmp/run\.sh|^\(fork\)"
)
# What Windows and its browser do by themselves. Compared with the name that somebody bought: microsoft.top is not Microsoft.
_USUAL = frozenset(
    [
        "microsoft.com",
        "msn.com",
        "windows.com",
        "windowsupdate.com",
        "office.com",
        "office.net",
        "office365.com",
        "live.com",
        "bing.com",
        "msftncsi.com",
        "msftconnecttest.com",
        "msedge.net",
        "s-msedge.net",
        "skype.com",
        "digicert.com",
        "akadns.net",
        "akahost.net",
        "akamai.net",
        "akamaiedge.net",
        "akamaized.net",
        "edgekey.net",
        "edgesuite.net",
        "verisign.com",
        "symcb.com",
        "symcd.com",
        "globalsign.com",
        "globalsign.net",
        "sectigo.com",
        "usertrust.com",
        "comodoca.com",
        "lencr.org",
        "letsencrypt.org",
        "gvt1.com",
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "pki.goog",
        "snapcraft.io",
        "ubuntu.com",
        "debian.org",
        "in-addr.arpa",
    ]
)
_ANYBODY = re.compile(
    r"(?i)^(docs|drive|sites|script|forms|storage|firebasestorage|onedrive|sway)\."
)  # where anybody keeps a file


def _usual(host: str) -> bool:
    """Not worth a word: Windows talks to its maker, to the makers of certificates, and to the names of its own network."""
    if re.fullmatch(r"[\d.]+|[0-9a-f:]+", host):
        return False
    if re.search(
        r"(?i)^[^.]*$|\.(local|lan|home|internal|corp|localdomain|arpa|php|exe|dll|js|html?|aspx?)$", host
    ):
        return True  # a computer of the sandbox, or the name of a file
    return sites.registered(host) in _USUAL and not _ANYBODY.match(host)


_PRIVATE = re.compile(
    r"^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|22[4-9]\.|23\d\.|255\.)"
)
_PROGRAM = re.compile(r"(?i)\.(exe|dll|sys|scr|bat|cmd|ps1|vbs|js|msi|jar)$")
_ACCUSES = {"MALWARE", "RANSOM", "BANKER", "TROJAN", "RAT", "SPREADER", "PHISHING", "EXPLOIT", "EVADER"}


@dataclass
class Report:
    boxes: list[str] = field(default_factory=list)  # the sandboxes that ran it
    when: str = ""  # the day of the last run
    starts: list[str] = field(default_factory=list)  # what it started
    programs: list[str] = field(default_factory=list)  # programs and scripts that it wrote on the disk
    services: list[str] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)  # who it talked to
    accused: list[str] = field(default_factory=list)  # the sandboxes that call it malicious
    names: list[str] = field(default_factory=list)  # the names of malware that they give
    lines: list[str] = field(default_factory=list)  # every act as a text, compared with my list of traces
    told: list[str] = field(default_factory=list)  # what the sandboxes themselves find odd, in their words


def ask(web: Fetcher, key: str, fingerprint: str) -> tuple[Report | None, str]:
    """The report, and why there is none: unknown, limited, refused or no_answer."""
    page = web.get(ASK.format(fingerprint), headers={"x-apikey": key})
    if page.error:
        states = {"http_404": "unknown", "http_429": "limited", "http_401": "refused", "http_403": "refused"}
        return None, states.get(page.error, "no_answer")
    try:
        rows = [one["attributes"] for one in json.loads(page.text or "")["data"]]
    except (ValueError, KeyError, TypeError):
        return None, "no_answer"
    report = read(rows)
    return (report, "") if report.boxes else (None, "unknown")


def read(rows: Iterable[dict[str, Any]]) -> Report:
    found, last = Report(), 0
    for row in rows:
        box = str(row.get("sandbox_name") or "?")
        if box in _STATIC:
            continue
        found.boxes.append(box)
        last = max(last, int(row.get("analysis_date") or 0))
        if _ACCUSES & set(_texts(row, "verdicts")):
            found.accused.append(box)
        found.names += _texts(row, "verdict_labels")
        if box in _LOUD:
            continue
        commands = [one for one in (*_texts(row, "command_executions"), *_texts(row, "processes_created")) if not _BACKGROUND.search(one)]  # fmt: skip
        found.starts += [one for one in map(_shown, commands) if one]
        written = [*_texts(row, "files_dropped", "path"), *_texts(row, "files_written")]
        found.programs += [_name(one) for one in written if _PROGRAM.search(one)]
        found.services += _texts(row, "services_created")
        found.hosts += [one for one in _hosts(row) if not _usual(one)]
        keys = [f"{one.get('key', '')} = {one.get('value', '')}" for one in row.get("registry_keys_set") or () if isinstance(one, dict)]  # fmt: skip
        found.lines += [
            *commands,
            *written,
            *keys,
            *_texts(row, "files_opened"),
            *_texts(row, "registry_keys_deleted"),
        ]
        found.told += [str(one.get("description", "")) for one in row.get("signature_matches") or ()
                       if isinstance(one, dict) and str(one.get("severity", "")).endswith(("HIGH", "MEDIUM"))]  # fmt: skip
    if last:
        found.when = f"{datetime.fromtimestamp(last, UTC):%Y-%m-%d}"
    for name in ("boxes", "starts", "programs", "services", "hosts", "accused", "names", "told"):
        setattr(found, name, list(dict.fromkeys(getattr(found, name))))
    found.lines = list(dict.fromkeys(_plain(one) for one in found.lines))
    return found


def _texts(row: dict[str, Any], name: str, inside: str = "") -> list[str]:
    told = row.get(name)
    rows = told if isinstance(told, list) else []
    return [str(one.get(inside, "") if isinstance(one, dict) else one) for one in rows if one]


def _hosts(row: dict[str, Any]) -> Iterator[str]:
    yield from (one for one in _texts(row, "dns_lookups", "hostname") if not re.fullmatch(r"[\d.]+", one))
    for one in _texts(row, "http_conversations", "url"):
        host = re.match(r"(?i)https?://\[?([\w.:-]+)", one)
        if host and not _PRIVATE.match(host[1]):
            yield host[1].split(":")[0] if host[1].count(":") == 1 else host[1]


def _name(path: str) -> str:
    return re.split(r"[\\/]", path.strip("\"' "))[-1][:80]


def _plain(line: str) -> str:
    """The folders of the sandboxes, written in the usual way, so that the same patterns recognise them."""
    line = re.sub(r"(?i)%(local)?appdata%", lambda one: r"C:\Users\user\AppData\Local" if one[1] else r"C:\Users\user\AppData\Roaming", line)  # fmt: skip
    return re.sub(
        r"(?i)<HKLM>|HKEY_LOCAL_MACHINE", "HKLM", re.sub(r"(?i)<HKCU>|HKEY_CURRENT_USER", "HKCU", line)
    )[:400]


def _shown(line: str) -> str:
    """A command as a person can read it. Empty for the start of the tested file itself."""
    line = re.sub(r"\s+", " ", line).strip()
    line = re.sub(r"(?i)^\S*?\\(\w+\.exe) (?=\"?\S*?\1)", "", line)  # some write the program twice
    alone = re.fullmatch(r"\"?<PATH_SAMPLE[^\"]*\"?|\"?[A-Za-z]:\\Users\\[^\\]+\\(Desktop|AppData\\Local\\Temp)\\[^\\\"]+\"?", line)  # fmt: skip
    return "" if alone else re.sub(r"(?i)\"?[a-z]:\\(windows|program files( \(x86\))?|users\\[^\\\"]+)\\([^\"\\]+\\)*([^\"\\ ]+)\"?", r"\4", line)[:140]  # fmt: skip
