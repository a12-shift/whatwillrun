"""Build what the documentation shows from the tool itself, so that it cannot say something else.

    python docs/build.py

Writes the pictures, the whole answer and signals.md. A test compares them with what the tool says today. The first
picture tells a check that was recorded: see trap.py.
"""

from __future__ import annotations

import sys
from pathlib import Path

DOCS = Path(__file__).parent
sys.path[:0] = [str(DOCS.parent / "src"), str(DOCS.parent / "tests")]

import panel  # noqa: E402
from picture import NARROW, WIDE, Format, film  # noqa: E402
from test_chain import SITE, Engines, check, infection  # noqa: E402
from whatwillrun.messages import RULES as TEXTS  # noqa: E402
from whatwillrun.model import Report  # noqa: E402
from whatwillrun.render import to_text  # noqa: E402
from whatwillrun.rules import NOTE, PROOF, RULES, SERIOUS  # noqa: E402

COMMAND = f"irm {SITE}/ps | iex"
TITLES = {
    "en": "whatwillrun follows a pasted command through seven steps, down to a program, and answers STOP",
    "fr": "whatwillrun suit une commande collée sur sept étapes, jusqu'à un programme, et répond STOP",
}


def report() -> Report:
    """What the tool finds in a harmless copy of a real chain."""
    return check(COMMAND, infection(), Engines("unknown"))


def answer(language: str, color: bool = False) -> str:
    return to_text(report(), language, color)


def picture(language: str, size: Format) -> str:
    return film(report(), language, COMMAND, size, TITLES[language])


def whole_answer(language: str) -> str:
    title, about = {
        "en": ("The whole answer", "What `whatwillrun` says about the command in the animation. It is a harmless copy of a "
               "real campaign: the site does not exist and the programs are a few zeros."),
        "fr": ("La réponse entière", "Ce que `whatwillrun` dit de la commande de l'animation. C'est une copie inoffensive "
               "d'une vraie campagne : le site n'existe pas et les programmes sont quelques zéros."),
    }[language]  # fmt: skip
    return f'# {title}\n\n{about}\n\n```console\n$ whatwillrun "{COMMAND}"\n{answer(language).strip()}\n```\n'


def signals() -> str:
    parts = ["# What whatwillrun looks for\n"]
    about = {
        PROOF: ("One is enough for STOP", "An ordinary installer has no reason to do any of this."),
        SERIOUS: ("Two from different families give STOP, one gives CHECK FIRST",
                  "Some honest installers do one of these. Few do two of different kinds."),
        NOTE: ("Said, without changing the answer", "Common in honest installers, but good to know before you start."),
    }  # fmt: skip
    for level, (title, reason) in about.items():
        parts.append(
            f"## {title}\n\n{reason}\n\n| Signal | The script or the site… | Family |\n|---|---|---|"
        )
        rows = [(rule, data.family) for rule, data in RULES.items() if data.level == level]
        parts += [f"| `{rule}` | {TEXTS[rule][0]} | {family} |" for rule, family in rows]
        parts.append("")
    return "\n".join(parts)


def pages() -> dict[str, str]:
    return {
        "check.svg": panel.scene("en", panel.WIDE),
        "check.fr.svg": panel.scene("fr", panel.WIDE),
        "check-phone.svg": panel.scene("en", panel.NARROW),
        "check-phone.fr.svg": panel.scene("fr", panel.NARROW),
        "demo.svg": picture("en", WIDE),
        "demo.fr.svg": picture("fr", WIDE),
        "demo-phone.svg": picture("en", NARROW),
        "demo-phone.fr.svg": picture("fr", NARROW),
        "answer.md": whole_answer("en"),
        "answer.fr.md": whole_answer("fr"),
        "signals.md": signals(),
    }


if __name__ == "__main__":
    for name, text in pages().items():
        (DOCS / name).write_text(text, encoding="utf-8", newline="\n")
        print(name, len(text))
