"""Run an analysis tool, never the file that is looked at. The file is only ever an argument that the tool reads."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Ran:
    code: int
    out: bytes = b""
    err: bytes = b""
    late: bool = False  # stopped because it took too long

    @property
    def text(self) -> str:
        return self.out.decode("utf-8", "replace").replace("\r\n", "\n")


def find(name: str) -> str:
    """The place of a program of the computer. Never one of the current folder, which may be what is checked."""
    found = shutil.which(name)
    if not found:
        return ""
    place = Path(found).absolute()
    return "" if place.parent.resolve() == Path.cwd().resolve() else str(place)


def system(name: str) -> str:
    """A program of Windows itself, by its whole path: Windows would look in the current folder first."""
    return str(Path(os.environ.get("SYSTEMROOT") or "C:/Windows") / "System32" / name)


def run(
    command: list[str],
    seconds: float,
    folder: Path | None = None,
    more: dict[str, str] | None = None,
    too_much: Callable[[], bool] | None = None,
) -> Ran:
    """Low priority, no window, no input, and everything it started ends with it.

    `too_much` is asked every second: the program is stopped as soon as it says yes.
    """
    if not Path(command[0]).is_absolute():
        raise ValueError(f"{command[0]}: the whole path is needed")
    options: dict[str, object] = {}
    if sys.platform == "win32":
        options["creationflags"] = subprocess.BELOW_NORMAL_PRIORITY_CLASS | subprocess.CREATE_NO_WINDOW
    else:
        options["start_new_session"] = True
    process = subprocess.Popen(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=folder,
        env=_environment() | (more or {}), **options,
    )  # fmt: skip
    end = time.monotonic() + seconds
    while True:
        left = end - time.monotonic()
        try:
            out, err = process.communicate(timeout=min(left, 1) if too_much else left)
            return Ran(process.returncode, out, err)
        except subprocess.TimeoutExpired:
            if time.monotonic() >= end or (too_much and too_much()):
                _end(process)
                return Ran(-1, late=True)


def _environment() -> dict[str, str]:
    """The tools have no use for the keys of the person. And PowerShell 7 leaves there the way to its own modules, which
    the PowerShell of Windows cannot load: it then checks no signature at all."""
    private = ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL", "PSMODULEPATH")
    return {
        name: value for name, value in os.environ.items() if not any(word in name.upper() for word in private)
    }


def _end(process: subprocess.Popen[bytes]) -> None:
    if sys.platform == "win32":  # capa and FLOSS start a second process, which would go on alone
        subprocess.run(
            [system("taskkill.exe"), "/F", "/T", "/PID", str(process.pid)], capture_output=True, check=False
        )
    else:
        os.killpg(process.pid, signal.SIGKILL)
    process.communicate()
