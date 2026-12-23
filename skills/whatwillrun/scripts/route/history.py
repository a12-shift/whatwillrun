"""The history of a project, read with git but without obeying the settings that came with the project.

A folder can bring its own .git/config, and git starts the programs that it names: a filter for the differences, a
program that checks the signatures. So git works in an empty repository of mine, which only borrows the objects.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

from .registries import QUIET
from .run import Ran, find, run

_STARTS = re.compile(
    r"(?im)^[ \t]*((textconv|command|fsmonitor|sshcommand|hookspath|program|clean|smudge|process|helper|editor|pager|askpass|external|"
    r"packobjectshook|uploadpack|receivepack|proxycommand|gitproxy|driver)\s*=\s*\S.*|path\s*=.*|\w+\s*=\s*\"?!.*)$"
)


def settings(folder: Path) -> str:
    try:
        return (folder / ".git" / "config").read_text("utf-8", "replace")[:1_000_000]
    except OSError:
        return ""


def programs(folder: Path, told: str) -> list[str]:
    """What git would start by itself in this folder: the programs of its settings, and its hooks."""
    found = [re.sub(r"\s+", " ", one[1]).strip()[:100] for one in _STARTS.finditer(told)]
    hooks = folder / ".git" / "hooks"
    if hooks.is_dir():
        found += [
            f"hooks/{one.name}"
            for one in sorted(hooks.iterdir())
            if one.is_file() and one.suffix != ".sample"
        ]
    return list(dict.fromkeys(found))[:5]


def _head(place: Path) -> str:
    """The last commit, read as a text."""
    told = (place / "HEAD").read_text("utf-8", "replace").strip()
    if told.startswith("ref: "):
        name = told[5:].strip()
        if not re.fullmatch(r"refs/[\w./+@-]+", name) or ".." in name:
            return ""
        loose = place / name
        if loose.is_file():
            told = loose.read_text("utf-8", "replace").strip()
        else:
            packed = (
                (place / "packed-refs").read_text("utf-8", "replace")
                if (place / "packed-refs").is_file()
                else ""
            )
            row = re.search(rf"(?m)^([0-9a-f]{{40,64}}) {re.escape(name)}$", packed)
            told = row[1] if row else ""
    return told if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", told) else ""


def reader(folder: Path, mine: Path) -> tuple[Callable[[list[str], float], Ran] | None, str]:
    """A function that asks `git log`, or None and the reason."""
    git, place = find("git"), folder / ".git"
    if not git:
        return None, "git"
    if (place / "objects" / "info" / "alternates").exists():  # it could point at another computer
        return None, "alternates"
    try:
        last = _head(place)
        cut = (
            (place / "shallow").read_text("utf-8", "replace").split() if (place / "shallow").is_file() else []
        )
    except OSError as error:
        return None, type(error).__name__
    if not last:
        return None, "HEAD"
    form = ["--object-format=sha256"] if len(last) == 64 else []
    made = run([git, "init", "--quiet", "--bare", "--template=", *form, str(mine)], 20, more=QUIET)
    if made.code != 0:
        return None, "git init"
    if cut:
        (mine / "shallow").write_text(
            "".join(f"{one}\n" for one in cut if re.fullmatch(r"[0-9a-f]{40,64}", one))
        )
    more = QUIET | {"GIT_ALTERNATE_OBJECT_DIRECTORIES": str(place / "objects")}
    command = [
        git,
        f"--git-dir={mine}",
        "-c",
        "core.quotepath=false",
        "log",
        "--no-textconv",
        "--no-ext-diff",
    ]
    return lambda words, seconds: run([*command, *words, last], seconds, more=more), ""
