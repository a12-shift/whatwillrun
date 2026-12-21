"""Choose the reader for a script."""

from __future__ import annotations

from collections.abc import Sequence

from .values import Val
from .world import World

READERS = ("powershell", "shell", "batch")


def read(language: str, text: str, world: World, args: Sequence[Val] = ()) -> None:
    """Record in `world` what the script would do. The script is never run."""
    if language == "shell":
        from .shell import Reader as ShellReader

        ShellReader(text, world, args).read()
        return
    if language == "powershell":
        from .powershell import Reader
    elif language == "batch":
        from .batch import Reader
    else:
        world.gap("language_not_followed", 1, language)
        return
    Reader(text, world).read()
