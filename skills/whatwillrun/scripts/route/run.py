"""Run an analysis tool, never the file that is looked at. The file is only ever an argument that the tool reads."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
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
        return self.out.decode("utf-8", "replace")


def run(
    command: list[str], seconds: float, folder: Path | None = None, more: dict[str, str] | None = None
) -> Ran:
    """Low priority, no window, no input, and everything it started ends with it."""
    options: dict[str, object] = {}
    if sys.platform == "win32":
        options["creationflags"] = subprocess.BELOW_NORMAL_PRIORITY_CLASS | subprocess.CREATE_NO_WINDOW
    else:
        options["start_new_session"] = True
    process = subprocess.Popen(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=folder,
        env=_environment() | (more or {}), **options,
    )  # fmt: skip
    try:
        out, err = process.communicate(timeout=seconds)
        return Ran(process.returncode, out, err)
    except subprocess.TimeoutExpired:
        _end(process)
        return Ran(-1, late=True)


def _environment() -> dict[str, str]:
    """The tools have no use for the keys of the person."""
    private = ("KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL")
    return {
        name: value for name, value in os.environ.items() if not any(word in name.upper() for word in private)
    }


def _end(process: subprocess.Popen[bytes]) -> None:
    if sys.platform == "win32":  # capa and FLOSS start a second process, which would go on alone
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)], capture_output=True, check=False)
    else:
        os.killpg(process.pid, signal.SIGKILL)
    process.communicate()
