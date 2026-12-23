"""The first picture of the README: a file is given to Claude, and the panel fills up beside the conversation.

Every line of the panel comes from check.json, a real check of the harmless game of trap.py. The picture is quicker
than the check, and shows the steps that tell the story. At rest, it is the end of the film.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from html import escape
from pathlib import Path

from picture import ADVANCE, FONT, OUT, _n, _wrap, stop_sign
from trap import LOOKED_AT, SENT_TO

CHECKS = json.loads((Path(__file__).parent / "check.json").read_text(encoding="utf-8"))
SHOWN = ("type", "open", "antivirus", "virustotal", "traces", "project", "reading")
LOOP, FADE = 20.0, 19.2

GROUND, CARD, EDGE, DANGER = "#11141c", "#191e2b", "#2c3447", "#33121c"
STYLE = f"""
text{{font:14px M,ui-monospace,Menlo,Consolas,monospace;fill:#e9ecf2;white-space:pre}}
.d{{fill:#98a1b3}}.w{{fill:#ffbe55}}.r{{fill:#ff7b80}}.b{{fill:#9fd8ff}}.g{{fill:#6fdc8c}}
.i{{fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}}
.m{{animation-duration:{LOOP:g}s;animation-iteration-count:infinite;animation-timing-function:linear}}
@media(prefers-reduced-motion:reduce){{.m{{animation:none}}}}
"""
SIGNS = {  # the drawing in front of a step: the same signs as in the panel
    "good": ("#6fdc8c", "M-5 .5L-1.5 4L5-4.5"),
    "plain": ("#8fa0b8", "M0 0V.2"),
    "odd": ("#ffbe55", "M0-5.5V1M0 5V5.2"),
    "bad": ("#ff5a62", "M-4.5-4.5L4.5 4.5M4.5-4.5L-4.5 4.5"),
}
WORDS = {
    "en": {
        "title": "whatwillrun checks a game received on Discord: no antivirus knows it, it steals passwords, STOP",
        "ask": "A friend sent me this game. Is it safe?",
        "start": "I look at what is inside, without running it.",
        "check": "Check",
        "passwords": "your saved passwords",
        "sent": "where they are sent",
        "stop": "Do not open it.",
        "answer": "STOP: do not run it",
        "source": "Source: ",
        "claude": "Checked by Claude",
        "stages": {"identify": "Identify", "open": "Open", "known": "Already known?", "read": "Read inside",
                   "origin": "Where it comes from", "judge": "Judge"},
    },
    "fr": {
        "title": "whatwillrun vérifie un jeu reçu sur Discord : inconnu des antivirus, il vole les mots de passe, STOP",
        "ask": "Un ami m'a envoyé ce jeu. C'est sûr ?",
        "start": "Je regarde ce qu'il y a dedans, sans le lancer.",
        "check": "Vérification",
        "passwords": "vos mots de passe enregistrés",
        "sent": "là où ils sont envoyés",
        "stop": "Ne l'ouvrez pas.",
        "answer": "STOP : ne le lancez pas",
        "source": "Source : ",
        "claude": "Vérifié par Claude",
        "stages": {"identify": "Identifier", "open": "Ouvrir", "known": "Déjà connu ?", "read": "Lire dedans",
                   "origin": "D'où ça vient", "judge": "Juger"},
    },
}  # fmt: skip


@dataclass(frozen=True)
class Layout:
    """One picture for a wide page, one for a phone."""

    width: int
    talk: tuple[int, int]  # left and width of the conversation
    panel: tuple[int, int, int]  # left, top (0: under the conversation) and width of the panel
    said: float  # size of the words of the conversation
    code: float
    title: int  # sizes in the panel
    result: float


WIDE = Layout(960, (28, 490), (544, 26, 390), 15.5, 12.3, 13, 12)
NARROW = Layout(480, (18, 444), (18, 0, 444), 15, 11.2, 14, 12.5)


class Scene:
    def __init__(self, language: str, size: Layout, at: float | None = None):
        self.size, self.words, self.at = size, WORDS[language], at
        self.told = CHECKS[language]
        self.styles: list[str] = []

    def show(self, content: str, start: float, end: float = 0, move: str = "translateY(8px)") -> str:
        """Appear at an instant, and leave at another one. At rest, only what stays is there."""
        if self.at is not None:  # one still image, to look at it
            return content if start <= self.at and (not end or self.at < end) else ""
        name, share = f"k{len(self.styles)}", 100 / LOOP
        keys = [f"0%,{_n(start * share)}%{{opacity:0;transform:{move};animation-timing-function:{OUT}}}"]
        keys.append(f"{_n((start + 0.45) * share)}%{{opacity:1;transform:none}}")
        if end:
            keys.append(
                f"{_n(end * share)}%{{opacity:1;transform:none}}{_n(end * share + 0.02)}%,to{{opacity:0}}"
            )
        self.styles.append(f"@keyframes {name}{{{''.join(keys)}}}.{name}{{animation-name:{name}}}")
        rest = ' opacity="0"' if end else ""
        return f'<g class="m {name}"{rest}>{content}</g>'

    @staticmethod
    def write(x: float, y: float, text: str, kind: str = "", size: float = 14) -> str:
        style = f' style="font-size:{_n(size)}px"' if size != 14 else ""
        kind = f' class="{kind}"' if kind else ""
        return f'<text x="{_n(x)}" y="{_n(y)}"{kind}{style}>{escape(text, quote=False)}</text>'

    def rows(
        self, x: float, y: float, text: str, width: float, size: float, kind: str = ""
    ) -> tuple[str, float]:
        """Text on as many lines as needed, and the place of the next line."""
        out, text = "", re.sub(r" (?=[?:!»])|(?<=«) ", "~", text)  # these signs never start or end a line
        for row in _wrap(text, int(width / (size * ADVANCE))):
            out += self.write(x, y, row.strip().replace("~", " "), kind, size)
            y += round(size * 1.4)
        return out, y

    @staticmethod
    def box(x: float, y: float, width: float, height: float, color: str, edge: str = "") -> str:
        edge = f' stroke="{edge}"' if edge else ""
        return f'<rect x="{_n(x)}" y="{_n(y)}" width="{_n(width)}" height="{_n(height)}" rx="9" fill="{color}"{edge}/>'

    # The conversation

    def talk(self) -> str:
        (x, width), size, words = self.size.talk, self.size.said, self.words
        text, low = self.rows(x + 16, 92, words["ask"], width - 32, size)
        chip = self.box(x + 16, 40, 24 + len(self.told["name"]) * 13 * ADVANCE, 28, "#2a3245")
        name = self.write(x + 28, 59, self.told["name"], "b", 13)
        out = [self.show(self.box(x, 26, width, low - 34, CARD) + chip + name + text, 0.3)]
        y = low + 36
        text, y = self.rows(x, y, words["start"], width, size)
        out.append(self.show(text, 1.5))

        # the two lines of the game that say everything
        top, code, step = y + 8, self.size.code, 0
        inside = self.box(x, top, width, 142, DANGER) + self.write(
            x + 16, top + 24, "my-game/play.js", "d", 12
        )
        out.append(self.show(inside, 8.0))
        for line, note, time in ((LOOKED_AT, "passwords", 8.3), (SENT_TO, "sent", 9.0)):
            at = top + 53 + step
            mark = (f'<rect x="{x + 12}" y="{_n(at - 14)}" width="{_n(len(line) * code * ADVANCE + 8)}" height="20" rx="3" '
                    'fill="#ffbe55" fill-opacity=".2"/>')  # fmt: skip
            hook = f'<path d="M{x + 18} {at + 11}v6h9" class="i" stroke="#ffbe55" style="stroke-width:1.5"/>'
            note = self.write(x + 34, at + 22, words[note], "w", 13)
            out.append(
                self.show(
                    mark + self.write(x + 16, at, line, "", code) + hook + note,
                    time,
                    move="translateX(-10px)",
                )
            )
            step += 50

        y = top + 142 + 54
        out.append(self.show(f'<g transform="translate({x + 36} {_n(y)}) scale(1.06)">{stop_sign()}</g>', 11.4,
                             move=f"translate({_n(-1.4 * (x + 36))}px,{_n(-1.4 * y)}px) scale(2.4)"))  # fmt: skip
        out.append(
            self.show(self.write(x + 88, y + 8, words["stop"], "", 24), 11.8, move="translateX(-14px)")
        )
        text, y = self.rows(x, y + 66, self.told["verdict"]["reason"], width, size)
        out.append(self.show(text, 12.4))
        text, y = self.rows(x, y + 8, self.told["verdict"]["advice"], width, size, "w")
        out.append(self.show(text, 13.2))
        self.low = y
        return "".join(out)

    # The panel

    def panel(self) -> str:
        (x, top, width), size, words = self.size.panel, self.size, self.words
        top = top or self.low + 12
        left, room = x + 18, width - 36
        out = [self.write(left, top + 27, words["check"], "d", 12),
               self.write(left, top + 48, self.told["name"], "", 16)]  # fmt: skip
        steps = {step["id"]: step for step in self.told["steps"]}
        order = [step["id"] for step in self.told["steps"]]
        starts = dict(zip(SHOWN, (2.9, 3.7, 4.5, 5.4, 6.8, 9.6, 10.4), strict=True))
        lasts = {"traces": 1.0}
        y, stage, total = top + 100, "", len(order)
        bar = room - 60
        for n, id in enumerate(SHOWN):
            step, start = steps[id], starts[id]
            end = start + lasts.get(id, 0.6)
            leaves = starts[SHOWN[n + 1]] if n + 1 < len(SHOWN) else 11.2
            # the bar follows the real number of steps, and those that are not drawn go by with the others
            done = order.index(id) if n else 0
            wide = _n(max(6, bar * done / total))
            full = f'<rect x="{left}" y="{top + 66}" width="{wide}" height="6" rx="3" fill="#9fd8ff"/>'
            count = self.write(left + room - 5 * 12 * ADVANCE, top + 73, f"{done:>2}/{total}", "d", 12)
            out.append(self.show(full + count, start if n else 2.4, leaves, "none"))
            if step["stage"] != stage:
                y += 7 if stage else 0
                stage = step["stage"]
                out.append(
                    self.show(self.write(left, y, words["stages"][stage], "d", 12), start, move="none")
                )
                y += 23
            color, sign = SIGNS[step["tone"]]
            title, after = self.rows(left + 24, y, step["title"], room - 24, size.title)
            dot = f'<circle cx="{left + 7}" cy="{_n(y - 4.5)}" r="4" fill="#9fd8ff"/>'
            kind = {"good": "g", "plain": "d", "odd": "w", "bad": "r"}[step["tone"]]
            said, low = self.rows(left + 24, after, _short(step["result"]), room - 24, size.result, kind)
            who = words["claude"] if step["by"] == "Claude" else words["source"] + step["by"]
            by, low = self.rows(left + 24, low, who, room - 24, size.result - 1.5, "d")
            said += by
            if step["tone"] == "bad":
                back = f'<rect x="{x + 1}" y="{_n(y - 17)}" width="{width - 2}" height="{_n(low - y + 8)}" fill="{DANGER}"/>'
                out.append(self.show(back, end, move="none"))
            out.append(self.show(title, start))
            out.append(self.show(dot, start, end, "none"))
            mark = f'<path transform="translate({left + 7} {_n(y - 4.5)})" class="i" stroke="{color}" d="{sign}"/>'
            out.append(self.show(mark + said, end, move="none"))
            y = low + (8 if step["tone"] == "bad" else 4)
        out.append(self.show(self.write(left, top + 74, words["answer"], "r", 15), 11.4, move="none"))
        track = f'<rect x="{left}" y="{top + 66}" width="{bar}" height="6" rx="3" fill="#2c3447"/>'
        out.insert(2, self.show(track, 2.4, 11.2, "none"))
        self.low = max(self.low, y)
        frame = self.box(x, top, width, y - top + 2, CARD, EDGE)
        return self.show(frame + "".join(out[:2]), 2.2, move="translateX(30px)") + "".join(out[2:])

    def draw(self) -> str:
        size = self.size
        body = self.talk() + self.panel()
        height = round(self.low + 24)
        if self.at is None:
            share = 100 / LOOP
            kept, gone = _n(FADE * share), _n((LOOP - 0.1) * share)
            self.styles.append(f"@keyframes end{{0%,{kept}%{{opacity:1}}{gone}%,to{{opacity:0}}}}")
            self.styles.append(".end{animation-name:end}")
            body = f'<g class="m end">{body}</g>'
        style = re.sub(r"\n", "", STYLE) + "".join(self.styles)
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size.width} {height}" role="img" '
            f'xml:space="preserve"><title>{escape(self.words["title"])}</title><style>'
            f"@font-face{{font-family:M;src:url(data:font/woff2;base64,{FONT})}}{style}</style>"
            f'<rect width="{size.width}" height="{height}" rx="10" fill="{GROUND}"/>\n{body}\n</svg>\n'
        )


def _short(result: str) -> str:
    """The first sentence is enough in a picture."""
    return result.replace(" · zip (2)", "")


def scene(language: str, size: Layout, at: float | None = None) -> str:
    return Scene(language, size, at).draw()
