"""Choose the reader for a script."""

from __future__ import annotations

from .world import World

READERS = ("powershell", "shell", "batch")


def read(language: str, text: str, world: World) -> None:
    """Record in `world` what the script would do. The script is never run."""
    if language == "powershell":
        from .powershell import Reader
    elif language == "shell":
        from .shell import Reader
    elif language == "batch":
        from .batch import Reader
    else:
        world.gap("language_not_followed", 1, language)
        return
    Reader(text, world).read()
