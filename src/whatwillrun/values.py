"""Values worked out while reading a script, with holes where something is unknown."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from itertools import product

HOLE = "\ue000"
MAX_OPTIONS = 8
MAX_LENGTH = 20_000_000


@dataclass(frozen=True)
class Val:
    """A string that may have several possible values.

    `origin` is the address the content came from, when it is the whole content of a page.
    `raw` means that each character stands for one byte.
    """

    options: tuple[str, ...]
    origin: str = ""
    raw: bool = False

    @classmethod
    def unknown(cls, origin: str = "") -> Val:
        return cls((HOLE,), origin)

    @property
    def text(self) -> str:
        return self.options[0]

    @property
    def is_known(self) -> bool:
        return HOLE not in self.options[0]


def known(text: object) -> Val:
    return Val((str(text),))


def _tidy(options: Iterable[str]) -> tuple[str, ...]:
    unique = list(dict.fromkeys(option[:MAX_LENGTH] for option in options))
    unique.sort(key=lambda option: (not option, HOLE in option))  # the most useful value first
    return tuple(unique[:MAX_OPTIONS]) or (HOLE,)


def join(*values: Val) -> Val:
    if len(values) == 1:
        return values[0]
    options = [""]
    for value in values:
        options = [a + b for a, b in product(options, value.options)][: MAX_OPTIONS * 4]
        options = list(_tidy(options))
    filled = [value for value in values if value.text.strip()]
    origin = filled[0].origin if len(filled) == 1 else ""
    return Val(_tidy(options), origin, bool(values) and all(value.raw for value in values))


def union(*values: Val) -> Val:
    options = [option for value in values for option in value.options]
    origins = {value.origin for value in values}
    return Val(_tidy(options), origins.pop() if len(origins) == 1 else "")


def show(text: str) -> str:
    """Readable form of a text that may contain holes."""
    while HOLE * 2 in text:
        text = text.replace(HOLE * 2, HOLE)
    return text.replace(HOLE, "<?>")
