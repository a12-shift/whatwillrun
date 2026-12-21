"""Build what the documentation shows from the tool itself, so that it cannot say something else.

    python docs/build.py

Writes demo.svg, demo.fr.svg and signals.md. A test compares them with what the tool says today.
"""

from __future__ import annotations

import re
import sys
from html import escape
from pathlib import Path

DOCS = Path(__file__).parent
sys.path[:0] = [str(DOCS.parent / "src"), str(DOCS.parent / "tests")]

from test_chain import SITE, Engines, check, infection  # noqa: E402
from whatwillrun.messages import RULES as TEXTS  # noqa: E402
from whatwillrun.render import to_text  # noqa: E402
from whatwillrun.rules import NOTE, PROOF, RULES, SERIOUS  # noqa: E402

COMMAND = f"irm {SITE}/ps | iex"
LAST = {"en": "Good to know", "fr": "Bon à savoir"}  # the picture stops before this section

HIDDEN = "hidden inside|caché à l'intérieur"
ODD = (
    "unknown to VirusTotal|as administrator|in a hidden window(?=,)"
    "|inconnu de VirusTotal|en administrateur|dans une fenêtre cachée(?=,)"
)

COLUMNS, CHAR, ROW, LEFT, TOP = 104, 7.83, 21, 28, 44
STYLE = """
text{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;fill:#d7dae0}
.b{font-weight:600;fill:#fff}.d{fill:#8b93a1}.u{fill:#7fb0e0}.w{fill:#f0b95a}.s{font-weight:700;fill:#fff}
path{fill:none;stroke:#6b7382}
.r{animation:r .35s both}@keyframes r{from{opacity:0}}
.t{animation:t 1.1s steps(40) .2s both}
@keyframes t{from{clip-path:inset(0 100% 0 0)}to{clip-path:inset(0 0 0 0)}}
@media(prefers-reduced-motion:reduce){.r,.t{animation:none}}
""".replace("\n", "")
TITLES = {
    "en": "whatwillrun follows a pasted command through seven steps, down to a program, and answers STOP",
    "fr": "whatwillrun suit une commande collée sur sept étapes, jusqu'à un programme, et répond STOP",
}


def answer(language: str, color: bool = False) -> str:
    """What the tool says about a harmless copy of a real chain."""
    return to_text(check(COMMAND, infection(), Engines("unknown")), language, color)


def _marked(text: str) -> str:
    return re.sub(ODD, r'<tspan class="w">\g<0></tspan>', escape(text, quote=False))


def _text(parts: list[tuple[int, str, str]], y: int) -> str:
    """Pieces of a row, each one at its column whatever the font of the reader is."""
    return "".join(
        f'<text x="{LEFT + column * CHAR:.1f}" y="{y}" class="{kind}">{_marked(text)}</text>'
        for column, text, kind in parts if text.strip()
    )  # fmt: skip


def _step(row: str) -> list[tuple[int, str, str]]:
    """Number, name, facts: the hidden scripts and the unknown programs stand out."""
    number, name, facts = re.fullmatch(r"( *\d+\. +)(.+?)(  +.*)?", row).groups()
    start, after = len(number), len(number) + len(name)
    parts = [(len(number) - len(number.lstrip()), number.strip(), "d"),
             (start, name, "w" if re.search(HIDDEN, name) else "n")]  # fmt: skip
    if facts:
        parts.append((after + len(facts) - len(facts.lstrip()), facts.strip(), "d"))
    return parts


def picture(language: str) -> str:
    rows = answer(language).split(f"\n{LAST[language]}\n")[0].rstrip().splitlines()
    typed = [(0, ">", "d"), (2, f'whatwillrun "{COMMAND}"', "n")]
    out = [f'<g class="t">{_text(typed, TOP)}</g>']
    y, delay = TOP + 2 * ROW, 1.6
    head, rest = rows[0].split(".", 1)
    wide = len(head) + 2
    out.append(f'<g class="r" style="animation-delay:{delay}s"><rect x="{LEFT}" y="{y - 14}" '
               f'width="{wide * CHAR:.1f}" height="{ROW}" fill="#c8323c"/>'
               f'{_text([(1, head, "s"), (wide + 1, rest.strip(), "n")], y)}</g>')  # fmt: skip
    above: dict[int, int] = {}  # column of a step -> where the line to its children starts
    reasons = False
    for row in rows[1:]:
        reasons |= row in ("Why", "Pourquoi")
        if reasons and row.startswith("      "):
            continue  # the evidence is in the whole answer, under the picture
        y += ROW
        if not row:
            continue
        delay += 0.12
        parts, line = [(len(row) - len(row.lstrip()), row.strip(), "n")], ""
        if not row.startswith(" "):
            parts = [(0, row, "b")]
        elif re.match(r" *\d+\. ", row):
            delay += 0.35
            parts = _step(row)
            column = parts[1][0]
            if column - 2 in above:
                x = LEFT + (column - 1.5) * CHAR
                line = f'<path d="M{x:.1f} {above[column - 2]}V{y - 4}h{CHAR:.1f}"/>'
            above = {place: start for place, start in above.items() if place < column} | {column: y + 6}
        elif row.strip().startswith("https://"):
            parts = [(parts[0][0], row.strip(), "u")]
            above[max(above)] = y + 6
        out.append(f'<g class="r" style="animation-delay:{delay:.2f}s">{line}{_text(parts, y)}</g>')
    width, height = round(2 * LEFT + COLUMNS * CHAR), y + 28
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="img" xml:lang="{language}">'
        f"<title>{escape(TITLES[language])}</title><style>{STYLE}</style>"
        f'<rect width="{width}" height="{height}" rx="8" fill="#14171e"/>\n' + "\n".join(out) + "\n</svg>\n"
    )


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
    return {"demo.svg": picture("en"), "demo.fr.svg": picture("fr"), "signals.md": signals()}


if __name__ == "__main__":
    for name, text in pages().items():
        (DOCS / name).write_text(text, encoding="utf-8", newline="\n")
        print(name, len(text))
