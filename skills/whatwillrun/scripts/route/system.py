"""What the computer itself knows about a file: where it came from, who signed it, what its antivirus says."""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from .case import ODD, Case, Step
from .run import Ran, find, run
from .run import system as own


def came_from(path: Path) -> dict[str, str]:
    """The note that browsers leave next to a download. Discord and Steam do not always leave one."""
    if sys.platform == "win32":
        try:
            text = Path(f"{path}:Zone.Identifier").read_text("utf-8", "replace")
        except OSError:
            return {}
        told = dict(re.findall(r"(?m)^(\w+)=(.*?)\r?$", text))
        return {
            key: value.strip() for key, value in told.items() if key in ("ZoneId", "HostUrl", "ReferrerUrl")
        }
    if sys.platform == "darwin":
        asked = run(["/usr/bin/mdls", "-raw", "-name", "kMDItemWhereFroms", str(path)], 10)
        found = re.findall(r'"(https?://[^"]+)"', asked.text)
        return dict(zip(("HostUrl", "ReferrerUrl"), found, strict=False))
    return {}


_SIGNED = """
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$all = foreach ($path in [IO.File]::ReadAllLines($env:WWR_LIST)) {
  $s = Get-AuthenticodeSignature -LiteralPath $path
  $c = $s.SignerCertificate
  @{ path = $path; status = "$($s.Status)"; kind = "$($s.SignatureType)"; subject = "$($c.Subject)"; issuer = "$($c.Issuer)";
     chain = "$(if ($c -and $s.Status -ne 'Valid') { $x = [Security.Cryptography.X509Certificates.X509Chain]::new(); $x.ChainPolicy.RevocationMode = 'Offline'; [void]$x.Build($c); $x.ChainStatus.Status -join ' ' })";
     since = "$(if ($c) { $c.NotBefore.ToString('yyyy-MM-dd') })"; stamped = [bool]$s.TimeStamperCertificate; message = "$($s.StatusMessage)" }
}
ConvertTo-Json -Compress -InputObject @($all)
"""


def signatures(paths: list[Path], folder: Path) -> dict[str, dict[str, str]]:
    """What Windows says of the signatures. The paths travel in a file, so their characters cannot be code."""
    if sys.platform != "win32" or not paths:
        return {}
    told = folder / "signatures.txt"
    told.write_text("\n".join(map(str, paths)), "utf-8")
    command = [
        own("WindowsPowerShell/v1.0/powershell.exe"),
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        _SIGNED,
    ]
    asked = run(command, 60, more={"WWR_LIST": str(told)})
    try:
        return {str(row["path"]): row for row in json.loads(asked.text)}
    except (ValueError, KeyError, TypeError):
        return {}


def defender() -> Path | None:
    if sys.platform != "win32":
        return None
    versions = Path("C:/ProgramData/Microsoft/Windows Defender/Platform")
    try:
        found = sorted(versions.glob("[0-9]*/MpCmdRun.exe"), key=lambda place: _number(place.parent.name))
    except OSError:
        found = []
    usual = Path("C:/Program Files/Windows Defender/MpCmdRun.exe")
    return found[-1] if found else usual if usual.is_file() else None


STALE = 7  # days: Microsoft publishes new lists several times a day

_GUARD = """
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$d = Get-MpComputerStatus
$others = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct |
  Where-Object { ($_.productState -band 0x1000) -and $_.displayName -notmatch 'Defender' } | ForEach-Object { "$($_.displayName)" })
ConvertTo-Json -Compress -InputObject @{ known = [bool]$d; live = [bool]$d.RealTimeProtectionEnabled; age = [int]$d.AntivirusSignatureAge; others = $others }
"""


@dataclass(frozen=True)
class Guard:
    """The protection that looks at a file at the moment when it is opened."""

    on: bool
    by: str
    age: int  # of the lists of Microsoft Defender, in days


def watches() -> bool:
    return sys.platform == "win32"


def read_guard() -> Guard | None:
    """Many people switch it off, and forget. None: Windows did not say it."""
    if not watches():
        return None
    asked = run([own("WindowsPowerShell/v1.0/powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", _GUARD], 30)  # fmt: skip
    try:
        told = json.loads(asked.text)
        others = [str(name) for name in told["others"] or ()]
        live = bool(told["known"] and told["live"])
        return Guard(live or bool(others), others[0] if others else "Microsoft Defender" if live else "", int(told["age"]))  # fmt: skip
    except (ValueError, KeyError, TypeError):
        return None


@cache
def guard() -> Guard | None:
    return read_guard()


def plan_guard(case: Case) -> Step | None:
    if not watches():
        return None
    return case.plan("guard", "judge", case.say("Would Windows stop it when it is opened?", "Windows l'arrêterait-il à l'ouverture ?"), "Windows")  # fmt: skip


def tell_guard(case: Case, step: Step) -> None:
    """It says nothing of the file, and changes no answer: it tells the person what a mistake would cost."""
    told = guard()
    if told is None:
        step.result = case.say("it did not say it", "il ne l'a pas dit")
    elif told.on:
        step.result = case.say(f"{told.by} is on, but it only stops what it knows", f"{told.by} est actif, mais il n'arrête que ce qu'il connaît")  # fmt: skip
    else:
        step.tone = ODD
        step.result = case.say("no: the real-time protection is switched off, nothing would stop it", "non : la protection en temps réel est coupée, rien ne l'arrêterait")  # fmt: skip


def _number(name: str) -> tuple[int, ...]:
    return tuple(map(int, re.findall(r"\d+", name)))


def scan(path: Path) -> tuple[str, list[str], Ran]:
    """Ask Microsoft Defender about one file or folder. It is told to touch nothing."""
    program = defender()
    if program:
        done = run([str(program), "-Scan", "-ScanType", "3", "-File", str(path), "-DisableRemediation"], 240)
        text = done.out.decode("oem" if sys.platform == "win32" else "utf-8", "replace")
        names = list(dict.fromkeys(re.findall(r"(?m)^[ \t]*Threat\s*:\s*(\S.*?)\s*$", text)))
        # Its code 2 means a threat, and also a scan that failed.
        if names or (done.code == 2 and not re.search(r"(?i)failed with hr", text)):
            return "found", names, done
        if re.search(
            r"(?i)0x(800106ba|800704ec|80070422|80070426)", text
        ):  # another antivirus switched it off
            return "none", [], done
        return ("clean" if done.code == 0 else "failed"), [], done
    clam = find("clamscan")
    if clam:
        done = run([clam, "--no-summary", "--infected", "-r", str(path)], 240)
        names = list(dict.fromkeys(re.findall(r": (\S+) FOUND", done.text)))
        return ("found" if done.code == 1 else "clean" if done.code == 0 else "failed"), names, done
    return "none", [], Ran(0)
