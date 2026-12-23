"""The moving picture of the README: the camera falls into a pasted command, down to the program it hides.

The words and the scripts come from the tool and from a harmless copy of an attack. The image at rest is
the answer, so a reader who turned animations off, or a program that does not play them, still gets it.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from html import escape
from pathlib import Path

from test_chain import FIRST, SECOND, protected_zip
from whatwillrun.messages import RULES as TEXTS
from whatwillrun.messages import Speaker
from whatwillrun.model import Report, Step
from whatwillrun.render import _Page

FONT = base64.b64encode((Path(__file__).parent / "font.woff2").read_bytes()).decode()
ADVANCE = 0.6  # width of a character of that font, for a size of 1

# Seconds. Each dive lands on a page, which is then opened, marked, and left through one of its words.
PASTE, DIVES = 1.5, ((2.9, 4.2), (9.2, 10.3), (15.5, 16.4))
OPEN = ((4.7, 6.1), (10.7, 12.2), (16.7, 17.5))
STOP, BACK, UP, REST, FADE, LOOP = 18.6, (19.6, 21.3), 21.2, 21.5, 30.4, 31.0

SHEETS = ("#11141c", "#0e3546", "#3d1838", "#5e0f17")  # the deeper, the hotter
CHIPS = ("#454e63", "#1c7391", "#1c7391", "#9a3b8c", "#9a3b8c", "#cc2b36", "#cc2b36")
RED = "#c9151e"
OUT, BOTH = "cubic-bezier(.16,1,.3,1)", "cubic-bezier(.65,0,.35,1)"

STYLE = f"""
text{{font:14px M,ui-monospace,Menlo,Consolas,monospace;fill:#e9ecf2;white-space:pre}}
.d{{fill:#98a1b3}}.u{{fill:#86c3f2}}.w{{fill:#ffbe55}}.x{{fill:#7d93a8}}
.o{{fill:none;stroke:#ffbe55;stroke-width:1.5}}.f{{fill:#ffbe55;fill-opacity:.2}}
.l{{fill:none;stroke:#59627a;stroke-width:1.2}}
.k{{fill:none;stroke:#9fd8ff;stroke-width:2}}
.m{{animation-duration:{LOOP:g}s;animation-iteration-count:infinite;animation-timing-function:linear}}
.h{{visibility:hidden}}
@media(prefers-reduced-motion:reduce){{.m{{animation:none}}}}
"""


@dataclass(frozen=True)
class Format:
    """One picture for a wide page, one for a phone."""

    width: int
    height: int
    left: int  # where a page starts, after the numbers
    margin: int
    pasted: int  # size of the command when it is pasted, then at rest
    line: int
    code: tuple[int, int]  # size of the first and of the second script
    body: int
    sign: tuple[int, int]
    steps: tuple[int, int]  # top of the list, height of a step
    indent: int
    facts: int  # column of the facts, or 0 to write them under the name


WIDE = Format(960, 610, 100, 28, 36, 17, (23, 14), 14, (64, 106), (202, 36), 18, 470)
NARROW = Format(480, 700, 62, 20, 19, 17, (15, 13), 14, (54, 104), (196, 42), 7, 0)


def _n(value: float) -> str:
    """As short as possible: a tenth is enough for what is far outside the picture."""
    return f"{round(value, 3) + 0:g}" if abs(value) < 1000 else f"{value:.1f}"


def _wrap(text: str, columns: int) -> list[str]:
    rows, row = [], ""
    for word in re.findall(r"\S+\s*", text):
        if row and len(row) + len(word.rstrip()) > columns:
            rows.append(row.rstrip())
            row = "  "
        row += word
    return [*rows, row.rstrip()]


def _noise(seed: str, length: int) -> str:
    """What an encrypted text looks like, the same on every computer."""
    data = b"".join(hashlib.sha256(f"{seed}{n}".encode()).digest() for n in range(length // 32 + 1))
    return base64.b64encode(data).decode()[:length]


class Film:
    def __init__(self, report: Report, language: str, command: str, size: Format):
        self.size, self.command = size, command
        self.language, self.speaker = language, Speaker(language)
        self.page = _Page(report, self.speaker, False)
        self.report = report
        self.styles: list[str] = []
        self.targets: list[tuple[float, float, float]] = []  # what each dive goes through: x, y, zoom

    # Movements

    def moves(self, name: str, *keys: tuple[float, str] | tuple[float, str, str]) -> str:
        """Declare a movement from its instants, and give the class that plays it."""
        rows = []
        for time, change, *curve in keys:
            pace = f";animation-timing-function:{curve[0]}" if curve else ""
            rows.append(f"{_n(100 * time / LOOP)}%{{{change}{pace}}}")
        self.styles.append(f"@keyframes {name}{{{''.join(rows)}}}.{name}{{animation-name:{name}}}")
        return f"m {name}"

    def between(self, name: str, start: float, end: float) -> str:
        return self.moves(name, (0, "opacity:0"), (start, "opacity:0"), (start + 0.002, "opacity:1"),
                          (end, "opacity:1"), (end + 0.002, "opacity:0"), (LOOP, "opacity:0"))  # fmt: skip

    @staticmethod
    def at(time: float) -> str:
        """Play a shared movement from this instant: it started that long before the picture opened."""
        return f' style="animation-delay:{_n(time - LOOP)}s"'

    def shared(self) -> None:
        """Short movements that many elements play, each one at its own time."""
        hidden = "visibility:hidden"
        self.moves("blink", (0, "visibility:visible"), (0.07, "visibility:visible"), (0.071, hidden),
                   (LOOP, hidden))  # fmt: skip
        self.moves(
            "until", (0, "visibility:visible"), (3.999, "visibility:visible"), (4, hidden), (LOOP, hidden)
        )
        self.moves(
            "from", (0, "visibility:visible"), (18, "visibility:visible"), (18.001, hidden), (LOOP, hidden)
        )
        self.moves("mark", (0, "visibility:visible;transform:scaleX(0)", OUT),
                   (0.45, "visibility:visible;transform:none"), (18, "visibility:visible;transform:none"),
                   (18.001, f"{hidden};transform:none"), (LOOP, f"{hidden};transform:none"))  # fmt: skip
        self.moves("tell", (0, "visibility:visible;opacity:0;transform:translateX(-14px)", OUT),
                   (0.5, "visibility:visible;opacity:1;transform:none"),
                   (18, "visibility:visible;opacity:1;transform:none"),
                   (18.001, f"{hidden};opacity:0;transform:none"), (LOOP, f"{hidden};opacity:0"))  # fmt: skip
        self.moves("aim", (0, "visibility:visible;stroke-dashoffset:1", BOTH),
                   (0.5, "visibility:visible;stroke-dashoffset:0"), (18, "visibility:visible;stroke-dashoffset:0"),
                   (18.001, f"{hidden};stroke-dashoffset:0"), (LOOP, f"{hidden};stroke-dashoffset:0"))  # fmt: skip

    # Drawing

    @staticmethod
    def write(x: float, y: float, text: str, kind: str = "", size: float = 0) -> str:
        style = f' style="font-size:{_n(size)}px"' if size else ""
        kind = f' class="{kind}"' if kind else ""
        return f'<text x="{_n(x)}" y="{_n(y)}"{kind}{style}>{escape(text, quote=False)}</text>'

    def aim(self, x: float, y: float, columns: int, size: float, time: float) -> str:
        """Draw a frame around a word, and remember that the camera leaves through it."""
        width, height = columns * size * ADVANCE, size * 1.32
        top = y - size * 0.98
        zoom = self.size.height / height
        # the page that comes next is as high as the word: this is the only point that does not move
        middle, half = x + width / 2, self.size.width / (2 * zoom)
        self.targets.append((*(edge * zoom / (zoom - 1) for edge in (middle - half, top)), zoom))
        return (f'<rect class="k h m aim"{self.at(time)} x="{_n(x - 4)}" y="{_n(top - 2)}" width="{_n(width + 8)}" '
                f'height="{_n(height + 4)}" rx="3" pathLength="1" stroke-dasharray="1"/>')  # fmt: skip

    def camera(self) -> list[tuple[float, float]]:
        """Instants and depth: 0 on the command, 1 on the first script, 3 on the program."""
        path = [(0.0, 0.0)]
        for depth, (start, end) in enumerate(DIVES):
            for n in range(17):
                u = n / 16
                path.append((start + (end - start) * u, depth + u * u * u * (u * (6 * u - 15) + 10)))
        for n in range(55):
            u = n / 54
            path.append((BACK[0] + (BACK[1] - BACK[0]) * u, 3 * (1 - u * u * (3 - 2 * u))))
        return [*path, (LOOP, 0.0)]

    def view(self, sheet: int, depth: float) -> tuple[float, float, float] | None:
        """Where a page is when the camera is at this depth. None when it cannot be seen."""
        if sheet - 1 < depth <= sheet and sheet:
            x, y, zoom = self.targets[sheet - 1]
            scale = zoom ** (depth - sheet)
        elif sheet <= depth < sheet + 1 and sheet < len(self.targets):
            x, y, zoom = self.targets[sheet]
            scale = zoom ** (depth - sheet)
        elif depth == sheet:
            return 0, 0, 1
        else:
            return None
        return x * (1 - scale), y * (1 - scale), scale

    def sheet(self, number: int, content: str) -> str:
        keys, seen = [], None
        for time, depth in self.camera():
            place = self.view(number, depth)
            if place is None:
                if seen is not None:
                    keys.append((time, "opacity:0;" + seen.split(";")[0]))
                seen = None
                continue
            x, y, scale = place
            opacity = min(1.0, (depth - number + 1) * 7) if depth < number else 1
            move = f"transform:translate({_n(x)}px,{_n(y)}px) scale({scale:.5g});opacity:{_n(opacity)}"
            if seen is None and time:
                keys.append((time - 0.002, "opacity:0;" + move.split(";")[0]))
            keys.append((time, move))
            seen = move
        if number:
            keys = [(0, "opacity:0"), *keys, (LOOP, "opacity:0")]
        name = self.moves(f"s{number}", *keys)
        size, away = self.size, ' opacity="0"' if number else ""
        return (f'<g class="{name}"{away}><rect width="{size.width}" height="{size.height}" '
                f'fill="{SHEETS[number]}"/>{content}</g>')  # fmt: skip

    def opening(self, top: float, step: float, size: int, hidden: list[str], shown: list[str],
                times: tuple[float, float]) -> str:  # fmt: skip
        """A beam goes down the page, and each row turns from noise into what it hides."""
        out, left = [], self.size.left
        each = (times[1] - times[0]) / len(hidden)
        for n, row in enumerate(hidden):
            y, time = top + n * step, times[0] + n * each
            plain = shown[n] if n < len(shown) else ""
            order = hashlib.sha256(row.encode()).digest() * 4
            out.append(f'<g class="h m until"{self.at(time - 4)}>{self.write(left, y, row, "x", size)}</g>')
            for part in range(5):
                mixed = "".join(
                    (plain[c] if c < len(plain) else " ")
                    if 0.55 * c / len(row) + 0.45 * order[c] / 255 < (part + 0.5) / 5
                    else _noise(f"{part}{row}", len(row))[c]
                    for c in range(len(row))
                ).rstrip()
                if mixed:
                    text = self.write(left, y, mixed, "u", size)
                    out.append(f'<g class="h m blink"{self.at(time + part * 0.07)}>{text}</g>')
            if plain:
                out.append(
                    f'<g class="h m from"{self.at(time + 0.35)}>{self.write(left, y, plain, "", size)}</g>'
                )
        out.append(self.beam(f"b{int(times[0])}", times, top - step, top + (len(hidden) - 1) * step))
        return "".join(out)

    def beam(self, name: str, times: tuple[float, float], top: float, low: float) -> str:
        (start, end), width = times, self.size.width
        name = self.moves(name, (0, "opacity:0"), (start - 0.25, f"opacity:0;transform:translateY({_n(top - 14)}px)"),
                          (start, f"opacity:1;transform:translateY({_n(top)}px)"),
                          (end, f"opacity:1;transform:translateY({_n(low)}px)"),
                          (end + 0.3, f"opacity:0;transform:translateY({_n(low + 20)}px)"), (LOOP, "opacity:0"))  # fmt: skip
        return (f'<g class="{name}" opacity="0"><rect y="-70" width="{width}" height="70" fill="url(#g)"/>'
                f'<rect width="{width}" height="2" fill="#bfe6ff"/></g>')  # fmt: skip

    def head(self, step: Step, until: float = 0, start: float = 0) -> str:
        """Name of a page and what is known about it."""
        size, facts = self.size, ", ".join(self.page._facts(step))
        big = 24 if size is WIDE else 17
        text = self.write(size.left, 62, self.page._title(step), "", big) + self.write(
            size.left, 90, facts, "d"
        )
        if until:
            return f'<g class="h m until"{self.at(until - 4)}>{text}</g>'
        return f'<g class="h m from"{self.at(start)}>{text}</g>' if start else text

    def mark(self, rows: list[str], words: str, top: float, step: float, size: int, time: float) -> str:
        """Colour these words where they stand in the script."""
        row = next(n for n, row in enumerate(rows) if words in row)
        x = self.size.left + rows[row].index(words) * size * ADVANCE - 3
        y, width = top + row * step, _n(len(words) * size * ADVANCE + 6)
        delay = self.at(time)[:-1]
        return (f'<g class="h m mark"{delay};transform-origin:{_n(x)}px 0"><rect class="f" x="{_n(x)}" '
                f'y="{_n(y - size)}" width="{width}" height="{_n(size * 1.36)}"/>'
                f'<path class="o" d="M{_n(x)} {_n(y + size * 0.36)}h{width}"/></g>')  # fmt: skip

    def findings(self, bottom: float, rows: list[tuple[str, float]]) -> str:
        """What the tool says, at the moment when it can be seen in the script."""
        size, out = self.size, []
        font = 15 if size is WIDE else 13
        columns = int((size.width - size.left - size.margin - 18) / (font * ADVANCE))
        texts = [(_wrap(text, columns), time) for text, time in rows]
        y = (
            bottom
            - (sum(len(lines) for lines, _ in texts) - 1) * font * 1.35
            - (len(texts) - 1) * font * 0.65
        )
        for lines, time in texts:
            inside = f'<rect x="{size.left}" y="{_n(y - font * 0.66)}" width="8" height="8" fill="#ffbe55"/>'
            for line in lines:
                inside += self.write(size.left + 18, y, line.strip(), "w", font)
                y += font * 1.35
            y += font * 0.65
            out.append(f'<g class="h m tell"{self.at(time)}>{inside}</g>')
        return "".join(out)

    # Pages

    def pasted(self) -> str:
        """The command, as it is given to the tool. It then goes up and becomes the title of the answer."""
        size, box = self.size, self.size.pasted * ADVANCE
        middle = size.height * 0.5
        x, end = size.left, len(self.command)
        word = re.search(r"/(\w+) \|", self.command).span(1)
        grow = size.pasted / size.line
        begin = f"translate({_n(x - size.margin * grow)}px,{_n(middle - 48 * grow)}px) scale({_n(grow)})"
        name = self.moves("cmd", (0, f"visibility:hidden;transform:{begin}"),
                          (PASTE, f"visibility:hidden;transform:{begin}"),
                          (PASTE + 0.002, f"visibility:visible;transform:{begin}"),
                          (UP, f"visibility:visible;transform:{begin}", BOTH),
                          (UP + 0.7, "visibility:visible;transform:none"),
                          (LOOP, "visibility:visible;transform:none"))  # fmt: skip
        out = [f'<g class="{name}">{self.write(size.margin, 48, self.command, "", size.line)}</g>']
        small = 16 if size is WIDE else 14
        asks = _wrap(self.page.text("paste"), int((size.width - x - size.margin) / (small * ADVANCE)))
        said = "".join(
            self.write(x, middle - 84 + 24 * n, row.strip(), "d", small) for n, row in enumerate(asks)
        )
        name = self.between("ask", 0.95, 5)
        out.append(f'<g class="{name}" opacity="0">{said}</g>')
        # typed: a cover of the colour of the page goes away one letter at a time
        typed = self.moves("typed", (0, "visibility:visible;transform:none"),
                           (0.2, "visibility:visible;transform:none", "steps(11)"),
                           (0.8, f"visibility:visible;transform:translateX({_n(11 * small * ADVANCE)}px)"),
                           (0.95, "visibility:hidden"), (LOOP, "visibility:hidden"))  # fmt: skip
        start, x0 = middle - 84 - 24 * (2 if size is NARROW else 1.4), x + 2 * small * ADVANCE
        name = self.between("name", 0.02, 5)
        out.append(f'<g class="{name}" opacity="0">{self.write(x, start, "$ whatwillrun", "", small)}<g class="{typed}">'
                   f'<rect x="{_n(x0)}" y="{_n(start - 16)}" width="130" height="22" fill="{SHEETS[0]}"/>'
                   f'<rect x="{_n(x0)}" y="{_n(start - 14)}" width="9" height="19" fill="#9fd8ff"/></g></g>')  # fmt: skip
        flash = self.moves("flash", (0, "opacity:0"), (PASTE, "opacity:0"), (PASTE + 0.002, "opacity:.55", OUT),
                           (PASTE + 0.8, "opacity:0"), (LOOP, "opacity:0"))  # fmt: skip
        out.append(f'<rect class="{flash}" opacity="0" x="{x - 6}" y="{_n(middle - size.pasted)}" fill="#9fd8ff" '
                   f'width="{_n(end * box + 12)}" height="{_n(size.pasted * 1.4)}"/>')  # fmt: skip
        out.append(self.aim(x + word[0] * box, middle, word[1] - word[0], size.pasted, 2.25))
        return "".join(out)

    def script(
        self, number: int, text: str, rows: int, marks: list[tuple[str, str, float]], word: str
    ) -> str:
        """An encrypted script, the one it hides, and the word through which the camera leaves."""
        size, font = self.size, self.size.code[number - 1]
        columns = int((size.width - size.left - size.margin) / (font * ADVANCE))
        shown = [row for line in text.strip().splitlines() for row in _wrap(line, columns)]
        noise = "$p = '" + _noise(str(number), columns * (rows - 1) - 8) + "'"
        hidden = [noise[n : n + columns] for n in range(0, len(noise), columns)]
        hidden += _wrap(". (& { param($x) [scriptblock]::Create($x) } $p)", columns)
        top, step = 142, font * (1.75 if number == 1 else 1.85 if size is WIDE else 1.6)
        outer, inner = self.report.steps[2 * number - 1], self.report.steps[2 * number]
        begin, end = OPEN[number - 1]
        out = [self.head(outer, until=(begin + end) / 2), self.head(inner, start=(begin + end) / 2)]
        told = [(self.speaker.say(TEXTS, "encrypted_code"), begin + 0.2)] if number == 1 else []
        out += [self.mark(shown, pattern, top, step, font, time) for pattern, _, time in marks]
        out.append(self.opening(top, step, font, hidden, shown, OPEN[number - 1]))
        told += [(self.speaker.say(TEXTS, rule), time) for _, rule, time in marks if rule]
        out.append(self.findings(size.height - 40, told))
        row = next(n for n, line in enumerate(shown) if word in line)
        x = size.left + shown[row].index(word) * font * ADVANCE
        out.append(self.aim(x, top + row * step, len(word), font, DIVES[number][0] - 0.65))
        return "".join(out)

    def program(self) -> str:
        """The end of the chain: a file that the tool does not open."""
        size, step = self.size, self.report.steps[-1]
        data, width = protected_zip(), 16 if size is WIDE else 8
        out = [self.head(step)]
        for n in range(11):
            row = data[n * width : (n + 1) * width]
            codes = " ".join(f"{byte:02X}" for byte in row)
            letters = "".join(chr(byte) if 32 < byte < 127 else "." for byte in row)
            out.append(
                self.write(
                    size.left, 142 + 28 * n, f"{n * width:04X}  {codes}  {letters}", "d", size.code[0] - 3
                )
            )
        begin, end = OPEN[2]
        out.append(self.beam("b16", (begin, end), 114, 430))
        out.append(self.findings(size.height - 40, [(self.speaker.reason(step.reason), end)]))
        return "".join(out)

    def sign(self) -> str:
        """A road sign that covers everything, then becomes the first word of the answer."""
        size, (x, y) = self.size, self.size.sign
        cover = 1.06 * max(size.width, size.height) / 2 / 31
        middle = f"translate({_n(size.width / 2)}px,{_n(size.height / 2)}px)"
        name = self.moves("sign", (0, f"visibility:hidden;transform:{middle} scale(.2)"),
                          (STOP, f"visibility:hidden;transform:{middle} scale(.2)"),
                          (STOP + 0.002, f"visibility:visible;transform:{middle} scale(.2)", "cubic-bezier(.5,0,.9,.6)"),
                          (STOP + 0.24, f"visibility:visible;transform:{middle} scale({_n(cover * 1.12)})", OUT),
                          (STOP + 0.6, f"visibility:visible;transform:{middle} scale({_n(cover)})"),
                          (BACK[0], f"visibility:visible;transform:{middle} scale({_n(cover)})", "cubic-bezier(.75,0,.2,1)"),
                          (BACK[1] - 0.1, f"visibility:visible;transform:translate({x}px,{y}px) scale(1)"),
                          (LOOP, f"visibility:visible;transform:translate({x}px,{y}px) scale(1)"))  # fmt: skip
        return f'<g class="{name}" transform="translate({x} {y})">{stop_sign()}</g>'

    # The answer

    def enter(self, name: str, time: float, content: str) -> str:
        shown = self.moves(name, (0, "opacity:0"), (time, "opacity:0;transform:translateX(-16px)", OUT),
                           (time + 0.6, "opacity:1;transform:none"), (LOOP, "opacity:1;transform:none"))  # fmt: skip
        return f'<g class="{shown}">{content}</g>'

    def number(self, step: Step, time: float) -> str:
        """The numbers stay on the side of the pages, where the list of the answer will unfold."""
        size = self.size
        y = size.steps[0] + (step.number - 1) * size.steps[1]
        name = self.moves(f"n{step.number}", (0, "visibility:hidden;transform:scale(0)"),
                          (time, "visibility:hidden;transform:scale(0)"),
                          (time + 0.002, "visibility:visible;transform:scale(0)", OUT),
                          (time + 0.18, "visibility:visible;transform:scale(1.45)", BOTH),
                          (time + 0.5, "visibility:visible;transform:none"),
                          (LOOP, "visibility:visible;transform:none"))  # fmt: skip
        x, color = size.margin + 11, CHIPS[step.number - 1]
        return (f'<g class="{name}" style="transform-origin:{x}px {y}px">'
                f'<rect x="{x - 11}" y="{y - 11}" width="22" height="22" rx="4" fill="{color}"/>'
                f'<text x="{x}" y="{y + 5}" text-anchor="middle">{step.number}</text></g>')  # fmt: skip

    def answer(self) -> str:
        size, out = self.size, []
        (sign_x, sign_y), (top, height) = size.sign, size.steps
        _, _, rest = self.page.text(self.report.answer).partition(". ")
        big = 26 if size is WIDE else 20
        out.append(self.enter("a0", REST, self.write(sign_x + 50, sign_y + big * 0.34, rest, "", big)))
        out.append(
            self.enter("a1", REST + 0.2, self.write(size.margin, top - 30, self.page.text("chain"), "d"))
        )
        for step in self.report.steps:
            y = top + (step.number - 1) * height + 5
            x = size.margin + 36 + step.depth * size.indent
            facts, inside = ", ".join(self.page._facts(step)), ""
            if step.depth and size is WIDE:
                parent = top + (step.parent - 1) * height + (14 if step.parent % 2 else 25)
                inside = f'<path class="l" d="M{x - size.indent + 3} {parent}V{y - 5}h{size.indent - 7}"/>'
            title = self.page._title(step)
            inside += self.write(x, y, title, "w" if step.kind == "hidden_script" else "")
            if size.facts:
                inside += self.write(size.facts, y, facts, "d")
                inside += self.write(x, y + 15, step.url, "u", 11) if step.url else ""
            else:
                inside += self.write(x, y + 16, facts, "d", 12)
            out.append(self.enter(f"r{step.number}", REST + 0.2 + step.number * 0.1, inside))
        y = top + len(self.report.steps) * height + 14
        out.append(self.enter("w0", REST + 1.1, self.write(size.margin, y, self.page.text("why"), "d")))
        columns = int((size.width - 2 * size.margin - 18) / (size.body * ADVANCE))
        y += 25
        for n, signal in enumerate(self.report.reasons, 1):
            lines = _wrap(self.speaker.say(TEXTS, signal.rule), columns)
            inside = f'<rect x="{size.margin}" y="{_n(y - 9)}" width="8" height="8" fill="#ffbe55"/>'
            for line in lines:
                inside += self.write(size.margin + 18, y, line.strip())
                y += 19
            y += 5
            out.append(self.enter(f"w{n}", REST + 1.1 + n * 0.1, inside))
        assert y < size.height + 10, y
        return "".join(out)

    def draw(self, title: str) -> str:
        size = self.size
        self.shared()
        (_, second, third), marks = DIVES, OPEN
        pages = [
            self.pasted(),
            self.script(1, FIRST, 8 if size is WIDE else 11,
                        [("-WindowStyle Hidden", "hidden_window", marks[0][1] + 0.5),
                         ("-Verb RunAs", "asks_admin", marks[0][1] + 1.2)], "update.ps1"),
            self.script(2, SECOND, 10 if size is WIDE else 19,
                        [("Add-MpPreference -ExclusionPath $work", "", marks[1][1] + 0.4),
                         ('& "$work\\7za.exe"', "runs_from_excluded_folder", marks[1][1] + 1.0),
                         ("-p1", "password_archive", marks[1][1] + 1.8)], "1.exe"),
            self.program(),
        ]  # fmt: skip
        sheets = "".join(self.sheet(n, page) for n, page in enumerate(pages))
        found = [PASTE + 0.1, DIVES[0][1] - 0.2, sum(OPEN[0]) / 2, second[1] - 0.2, sum(OPEN[1]) / 2,
                 marks[1][1] + 1.0, third[1] - 0.2]  # fmt: skip
        numbers = "".join(
            self.number(step, time) for step, time in zip(self.report.steps, found, strict=True)
        )
        shake = self.moves("shake", (0, "transform:none"), (STOP + 0.2, "transform:none"),
                           *((STOP + 0.24 + n * 0.05, f"transform:translate({x}px,{y}px)")
                             for n, (x, y) in enumerate(((0, 7), (-6, -5), (4, 3), (-2, -1)))),
                           (STOP + 0.5, "transform:none"), (LOOP, "transform:none"))  # fmt: skip
        fade = self.moves(
            "fade", (0, "opacity:1"), (FADE, "opacity:1"), (LOOP - 0.05, "opacity:0"), (LOOP, "opacity:0")
        )
        answer = self.answer()
        body = f'<g class="{fade}"><g class="{shake}">{sheets}{answer}{numbers}{self.sign()}</g></g>'
        style = re.sub(r"\n", "", STYLE) + "".join(self.styles)
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size.width} {size.height}" role="img" '
            f'xml:lang="{self.language}" xml:space="preserve"><title>{escape(title)}</title><style>'
            f"@font-face{{font-family:M;src:url(data:font/woff2;base64,{FONT})}}{style}</style>"
            '<defs><linearGradient id="g" x2="0" y2="1"><stop stop-color="#9fd8ff" stop-opacity="0"/>'
            '<stop offset="1" stop-color="#9fd8ff" stop-opacity=".28"/></linearGradient>'
            f'<clipPath id="c"><rect width="{size.width}" height="{size.height}" rx="10"/></clipPath></defs>'
            f'<g clip-path="url(#c)"><rect width="{size.width}" height="{size.height}" fill="{SHEETS[0]}"/>\n'
            f"{body}\n</g></svg>\n"
        )


def _octagon(radius: float) -> list[tuple[float, float]]:
    long, short = radius * 0.92388, radius * 0.38268
    return [(short, -long), (long, -short), (long, short), (short, long),
            (-short, long), (-long, short), (-long, -short), (-short, -long)]  # fmt: skip


def stop_sign() -> str:
    """A road sign of radius 34, around 0,0."""
    corners = " ".join(f"{_n(a)},{_n(b)}" for a, b in _octagon(34))
    ring = " ".join(f"{_n(a)},{_n(b)}" for a, b in _octagon(31))
    # S, T, O and P as on the roads, in a box of 100 by 280
    letters = (
        "M55 27C55 16 47 11 35 11C22 11 14 18 14 29C14 42 24 46 35 50"
        "C47 54 57 59 57 71C57 83 48 89 35 89C22 89 13 83 13 72"
        "M76 11H132M104 11V100"
        "M151 33C151 18 159 11 173 11C187 11 195 18 195 33V67C195 82 187 89 173 89C159 89 151 82 151 67Z"
        "M221 100V11H243C258 11 266 19 266 32C266 46 258 54 243 54H221"
    )
    return (
        f'<polygon points="{corners}" fill="{RED}"/>'
        f'<polygon points="{ring}" fill="none" stroke="#fff" stroke-width="1.2"/>'
        f'<path transform="translate(-22.5 -8.2) scale(.164)" d="{letters}" fill="none" stroke="#fff" '
        'stroke-width="20"/>'
    )


def film(report: Report, language: str, command: str, size: Format, title: str) -> str:
    return Film(report, language, command, size).draw(title)
