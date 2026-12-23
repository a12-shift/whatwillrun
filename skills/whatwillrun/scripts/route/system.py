"""What the computer itself knows about a file: where it came from, who signed it, what its antivirus says."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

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
     since = "$(if ($c) { $c.NotBefore.ToString('yyyy-MM-dd') })"; stamped = [bool]$s.TimeStamperCertificate }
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
