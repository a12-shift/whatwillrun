"""Installers made with Inno Setup: the files that they carry, and the list of what they will do. Nothing is run.

7-Zip does not open them, so nobody looked at the program inside. innounp does, and gives back the plan of the
installation, in the words of its author: what it copies, what it starts, what it writes in the settings of Windows.
"""

from __future__ import annotations

import re
import shutil
from dataclasses import dataclass
from pathlib import Path

from .run import run

_MARK = re.compile(rb"Inno Setup Setup Data \(|Inno Setup Messages \(|JR\.Inno\.Setup")
SCRIPT = "install_script.iss"


@dataclass
class Out:
    script: str = ""
    coded: bool = False  # it also carries a small program of its own, that the plan does not describe
    whole: bool = False
    too_much: bool = False
    wrong_password: bool = False


def made_with_it(data: bytes) -> bool:
    return bool(_MARK.search(data))


def extract(
    tool: str, path: str, folder: Path, password: str, room: int
) -> tuple[Out, list[tuple[Path, str]]]:
    """The files with their place in the installation, and the plan. `room`: how many bytes may be written."""
    folder.mkdir(parents=True, exist_ok=True)
    free, out = shutil.disk_usage(folder).free, Out()

    def too_much() -> bool:
        used = free - shutil.disk_usage(folder).free
        out.too_much = (
            used > room and sum(one.stat().st_size for one in folder.rglob("*") if one.is_file()) > room
        )
        return out.too_much

    done = run([tool, "-x", "-m", "-a", "-b", "-y", "-u", "-q", "-o", "-h", f"-p{password or 'x'}", f"-d{folder}", path], 180, too_much=too_much)  # fmt: skip
    out.wrong_password = bool(re.search(r"(?i)password|encrypted", done.text))
    out.whole = done.code == 0 and not re.search(r"(?i)\b(error|corrupt|not supported|failed)\b", done.text)
    taken = []
    for one in sorted(folder.rglob("*")):
        name = str(one.relative_to(folder)).replace("\\", "/")
        if one.is_symlink() or not one.is_file():
            continue
        if name == SCRIPT:
            out.script = one.read_bytes().decode("utf-8-sig", "replace")
        out.coded |= name.startswith("embedded/CompiledCode")
        if not re.match(r"embedded/(Wizard|.*\.isl$)", name):  # the pictures and the sentences of its windows
            taken.append((one, name.removeprefix("{app}/")))
    return out, taken


def _rows(script: str, section: str) -> list[dict[str, str]]:
    """The lines of a section: Filename: "{app}\\x.exe"; Parameters: "/quiet"; Flags: nowait"""
    body = re.search(rf"(?ms)^\[{section}\]\r?\n(.*?)(?=^\[\w+\]|\Z)", script)
    rows = []
    for line in body[1].splitlines() if body else ():
        told = {name.lower(): (long or short).replace('""', '"').strip()
                for name, long, short in re.findall(r'(\w+): (?:"((?:[^"]|"")*)"|([^;"]*))(?:;|$)', line)}  # fmt: skip
        if told:
            rows.append(told)
    return rows


def _file(path: str) -> str:
    return re.split(r"[\\/]", path)[-1]


# The folders, as people see them. Inno Setup has its own names for them.
_FOLDERS = (
    (r"\{(auto|common)?pf(64)?\}|\{commonpf64\}", "Program Files"), (r"\{(common)?pf32\}", "Program Files (x86)"), (r"\{(user|auto)?appdata\}", r"AppData\\Roaming"),
    (r"\{localappdata\}", r"AppData\\Local"), (r"\{sd\}", "C:"), (r"\{userpf\}", r"AppData\\Local\\Programs"), (r"\{win\}", r"C:\\Windows"), (r"\{sys\}", r"C:\\Windows\\System32"),
)  # fmt: skip


def _folder(place: str) -> str:
    for shape, plain in _FOLDERS:
        place = re.sub(shape, plain, place)
    return place


def plans(out: Out, lang: str) -> list[tuple[str, str]]:
    """What the installation will do, one sentence for each thing, and the line of the plan that says it."""
    script = out.script
    if not script:
        return []
    french, told = lang == "fr", []

    def say(english: str, french_words: str, how: str) -> None:
        where = "écrit dans son plan d'installation" if french else "written in its plan of installation"
        told.append((french_words if french else english, f"{where} : {how[:160]}" if french else f"{where}: {how[:160]}"))  # fmt: skip

    setup = dict(re.findall(r"(?m)^(\w+)=(.*?)\r?$", script.partition("[Files]")[0]))
    files = _rows(script, "Files")
    programs = [
        one for one in files if re.search(r"(?i)\.(exe|dll|sys|bat|cmd|ps1|vbs|js)$", one.get("source", ""))
    ]
    place = _folder(setup.get("DefaultDirName", ""))
    if files:
        say(f"It copies {len(files)} file(s) in {place or 'its folder'}, {len(programs)} of them programs or libraries",
            f"Il copie {len(files)} fichier(s) dans {place or 'son dossier'}, dont {len(programs)} programme(s) ou bibliothèque(s)", f"DefaultDirName={place}")  # fmt: skip
    if setup.get("PrivilegesRequired", "admin") in ("admin", "poweruser") and "PrivilegesRequired=lowest" not in script:  # fmt: skip
        say("Windows will ask for the rights of an administrator", "Windows demandera les droits d'administrateur", f"PrivilegesRequired={setup.get('PrivilegesRequired', 'admin')}")  # fmt: skip
    drivers = [_file(one["source"]) for one in files if one.get("source", "").lower().endswith(".sys")]
    if drivers:
        say(f"It brings a driver: {', '.join(drivers[:3])}", f"Il apporte un pilote : {', '.join(drivers[:3])}", drivers[0])  # fmt: skip
    asked, alone = [], []
    for one in _rows(script, "Run"):
        name = _file(one.get("filename", ""))
        (asked if "postinstall" in one.get("flags", "") else alone).append((name, one.get("parameters", "")))
    for name, given in alone[:6]:
        command = f"{name} {given}".strip()
        say(
            f"It starts by itself: {command[:120]}",
            f"Il lance de lui-même : {command[:120]}",
            f"[Run] {command}",
        )
    for name, _ in asked[:2]:
        say(f"At the end, it offers to start {name}", f"À la fin, il propose de lancer {name}", f"[Run] {name}, postinstall")  # fmt: skip
    for one in _rows(script, "Registry"):
        key = one.get("subkey", "")
        if re.search(r"(?i)\\currentversion\\run(once)?$", key):
            data = one.get("valuedata", "")
            say(f"It starts again each time the PC starts: {_file(data)[:80]}", f"Il se relance à chaque démarrage du PC : {_file(data)[:80]}", f"{key} = {data}")  # fmt: skip
        elif re.search(r"(?i)windows defender|\\policies\\|\\winlogon|image file execution options", key):
            say(f"It changes a protection or a deep setting of Windows: {key[:120]}", f"Il change une protection ou un réglage profond de Windows : {key[:120]}", key)  # fmt: skip
    for one in _rows(script, "Icons"):
        if re.search(r"(?i)\{(user|common|auto)startup\}", one.get("name", "")):
            say(f"It starts again each time the PC starts: {_file(one.get('filename', ''))}", f"Il se relance à chaque démarrage du PC : {_file(one.get('filename', ''))}", one["name"])  # fmt: skip
    if out.coded:
        say("It also runs a program of its own during the installation, which this plan does not describe",
            "Il lance aussi son propre code pendant l'installation, que ce plan ne décrit pas", "[Code]")  # fmt: skip
    return told
