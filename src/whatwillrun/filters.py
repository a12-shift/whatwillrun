"""The small programs that installers use to cut a version out of a text: sed, awk, grep, cut, tr…

Only what is written most often. Anything else gives None, which means "I do not know", never a guess.
Each function reads the arguments and gives back the files to read and what to do with a text.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any

Work = Callable[[str], str | None]
Filter = Callable[[list[str]], tuple[list[str], Work]]

MAX_ROUNDS = 100_000
NO_FILE = "/dev/null"
_CLASSES = {"digit": "0-9", "alpha": "a-zA-Z", "alnum": "a-zA-Z0-9", "space": r"\s", "upper": "A-Z",
            "lower": "a-z", "blank": r" \t", "punct": r"!-/:-@\[-`{-~", "xdigit": "0-9A-Fa-f"}  # fmt: skip


class NotUnderstood(Exception):
    """This way of writing it is not known here."""


def posix(pattern: str, extended: bool) -> str:
    """A grep or sed pattern as a Python one."""
    if not extended:
        pattern = re.sub(r"\\?[(){}+?|]", lambda m: m[0][1] if len(m[0]) == 2 else "\\" + m[0], pattern)
    for name, group in _CLASSES.items():
        pattern = pattern.replace(f"[:{name}:]", group)
    pattern = re.sub(r"\[(\^?)\](?=[^\[\]]*\])", r"[\1\\]", pattern)
    return re.sub(r"\[(\^?)\[", r"[\1\\[", pattern)


def rows_of(text: str) -> list[str]:
    rows = text.split("\n")
    return rows[:-1] if rows[-1] == "" else rows


def _options(args: list[str], with_value: str = "") -> tuple[dict[str, list[str]], list[str]]:
    """The letters after "-", with the value of those that take one, and all the rest."""
    found: dict[str, list[str]] = {}
    plain: list[str] = []
    index = 0
    while index < len(args):
        arg = args[index]
        index += 1
        if arg == "--":
            return found, plain + args[index:]
        if arg.startswith("--"):
            name, _, value = arg[2:].partition("=")
            found.setdefault(name, []).append(value)
        elif not arg.startswith("-") or arg == "-":
            plain.append(arg)
        else:
            for place, letter in enumerate(arg[1:], 2):
                if letter not in with_value:
                    found.setdefault(letter, []).append("")
                    continue
                value = arg[place:]
                if not value and index < len(args):
                    value, index = args[index], index + 1
                found.setdefault(letter, []).append(value)
                break
    return found, plain


# sed


class _Sed:
    def __init__(self, script: str, extended: bool, quiet: bool):
        self.text, self.place, self.extended, self.quiet = script, 0, extended, quiet
        self.commands: list[tuple[tuple, str, Any]] = []
        self.labels: dict[str, int] = {}
        opened: list[int] = []
        while self._blank("; \t\n"):
            address = self._address()
            letter = self._take()
            if letter == "{":
                opened.append(len(self.commands))
                self.commands.append((address, "{", None))
            elif letter == "}" and opened:
                start = opened.pop()
                self.commands[start] = (self.commands[start][0], "{", len(self.commands))
            elif letter == ":":
                self.labels[self._word()] = len(self.commands)
            elif letter == "s":
                self.commands.append((address, "s", self._replacement()))
            elif letter == "y":
                mark = self._take()
                old, new = self._until(mark), self._until(mark)
                if len(old) != len(new):
                    raise NotUnderstood
                self.commands.append((address, "y", str.maketrans(old, new)))
            elif letter in "bt":
                self.commands.append((address, letter, self._word()))
            elif letter and letter in "pdqQNDhHgGx":
                self.commands.append((address, letter, None))
            else:
                raise NotUnderstood
        if opened:
            raise NotUnderstood

    def _blank(self, signs: str) -> bool:
        while self.place < len(self.text) and self.text[self.place] in signs:
            self.place += 1
        return self.place < len(self.text)

    def _take(self) -> str:
        self.place += 1
        return self.text[self.place - 1 : self.place]

    def _word(self) -> str:
        found = re.compile(r"[ \t]*([^;\n}]*)").match(self.text, self.place)
        self.place = found.end()
        return found[1].strip()

    def _until(self, mark: str) -> str:
        start = self.place
        while self.place < len(self.text):
            letter = self._take()
            if letter == "\\":
                self.place += 1
            elif letter == mark:
                part = self.text[start : self.place - 1]
                return part.replace("\\" + mark, mark) if mark not in "|.*[]()+?{}^$" else part
            elif letter == "[":
                closing = re.compile(r"\^?\]?(?:\[:\w+:\]|[^\]])*\]").match(self.text, self.place)
                if closing and mark not in closing[0]:
                    self.place = closing.end()
        raise NotUnderstood

    def _pattern(self, text: str, ignore: bool = False) -> re.Pattern[str]:
        try:
            return re.compile(posix(text, self.extended), re.IGNORECASE if ignore else 0)
        except re.error:
            raise NotUnderstood from None

    def _address(self) -> tuple:
        ends: list[Any] = []
        while True:
            number = re.compile(r"\d+|\$").match(self.text, self.place)
            if number:
                self.place = number.end()
                ends.append(-1 if number[0] == "$" else int(number[0]))
            elif self.text[self.place : self.place + 1] in ("/", "\\"):
                mark = self._take()
                mark = self._take() if mark == "\\" else mark
                text = self._until(mark)
                ignore = self.text[self.place : self.place + 1] == "I"
                self.place += ignore
                ends.append(self._pattern(text, ignore))
            if not ends or len(ends) == 2 or self.text[self.place : self.place + 1] != ",":
                break
            self.place += 1
        self._blank(" \t")
        opposite = self.text[self.place : self.place + 1] == "!"
        self.place += opposite
        self._blank(" \t")
        return tuple(ends), opposite

    def _replacement(self) -> tuple[re.Pattern[str], Callable[[re.Match[str]], str], str]:
        mark = self._take()
        old, new = self._until(mark), self._until(mark)
        flags = re.compile(r"[gpIi \t]*").match(self.text, self.place)
        self.place = flags.end()
        pieces: list[str | int] = []
        for letter, plain in re.findall(r"\\(.)|([^\\]+)", new, re.DOTALL):
            if letter and letter in "ULEul":
                raise NotUnderstood
            if plain:
                pieces += [0 if part == "&" else part for part in re.split("(&)", plain)]
            else:
                pieces.append(int(letter) if letter.isdigit() else {"n": "\n", "t": "\t"}.get(letter, letter))
        pattern = self._pattern(old, "i" in flags[0].lower())
        if max((piece for piece in pieces if isinstance(piece, int)), default=0) > pattern.groups:
            raise NotUnderstood

        def written(found: re.Match[str]) -> str:
            return "".join(piece if isinstance(piece, str) else found[piece] or "" for piece in pieces)

        return pattern, written, flags[0]

    def _chosen(
        self, address: tuple, place: int, number: int, last: int, space: str, open_: set[int]
    ) -> bool:
        ends, opposite = address

        def here(end: Any) -> bool:
            if isinstance(end, int):
                return number == (last if end == -1 else end)
            return bool(end.search(space))

        if not ends:
            chosen = True
        elif len(ends) == 1:
            chosen = here(ends[0])
        elif place in open_:
            chosen = True
            if here(ends[1]) or (isinstance(ends[1], int) and ends[1] != -1 and number >= ends[1]):
                open_.discard(place)
        else:
            chosen = here(ends[0])
            if chosen and not (isinstance(ends[1], int) and ends[1] != -1 and number >= ends[1]):
                open_.add(place)
        return chosen != opposite

    def run(self, text: str) -> str:
        rows, out, open_, held, index, rounds = rows_of(text), [], set(), "", 0, 0
        while index < len(rows):
            space, place, stop, shown, changed = rows[index], 0, False, True, False
            while place < len(self.commands):
                rounds += 1
                if rounds > MAX_ROUNDS:
                    raise NotUnderstood
                address, letter, value = self.commands[place]
                place += 1
                if not self._chosen(address, place, index + 1, len(rows), space, open_):
                    place = value if letter == "{" else place
                    continue
                if letter == "s":
                    pattern, new, flags = value
                    space, count = pattern.subn(new, space, count=0 if "g" in flags else 1)
                    changed |= bool(count)
                    if count and "p" in flags:
                        out.append(space)
                elif letter == "y":
                    space = space.translate(value)
                elif letter == "p":
                    out.append(space)
                elif letter in "dDQ":
                    shown, stop = False, letter == "Q"
                    break
                elif letter == "q":
                    stop = True
                    break
                elif letter == "N":
                    if index + 1 >= len(rows):
                        break
                    index += 1
                    space += "\n" + rows[index]
                elif letter == "b" or (letter == "t" and changed):
                    place = self.labels.get(value, len(self.commands)) if value else len(self.commands)
                    changed = False
                elif letter in "hH":
                    held = space if letter == "h" else f"{held}\n{space}"
                elif letter in "gG":
                    space = held if letter == "g" else f"{space}\n{held}"
                elif letter == "x":
                    space, held = held, space
            if shown and not self.quiet:
                out.append(space)
            if stop:
                break
            index += 1
        return "\n".join(out) + ("\n" if out else "")


def sed(args: list[str]) -> tuple[list[str], Work]:
    options, plain = _options(args, "ef")
    if "f" in options or "file" in options:
        raise NotUnderstood
    scripts = options.get("e", []) + options.get("expression", [])
    if not scripts:
        scripts, plain = plain[:1], plain[1:]
    if "i" in options or "in-place" in options:
        return [NO_FILE], str
    extended = bool({"E", "r", "regexp-extended"} & set(options))
    return plain, _Sed("\n".join(scripts), extended, bool({"n", "quiet", "silent"} & set(options))).run


# awk

_AWK_WORDS = re.compile(
    r'\s*(?:(?P<text>"(?:\\.|[^"\\])*")|(?P<number>\d+)|(?P<name>[A-Za-z_]\w*)|(?P<sign>\$|&&|\|\||==|!=|<=|>=|!~'
    r"|[-+<>~!(){},;=]))"
)


class _Awk:
    """Rules of the form: condition { print something; exit }."""

    def __init__(self, program: str, separator: str, values: dict[str, str]):
        self.words: list[tuple[str, Any]] = []
        place = 0
        while program[place:].strip():
            start = re.compile(r"\s*/((?:\\.|\[[^\]]*\]|[^/\\\n\[])+)/").match(program, place)
            found = start or _AWK_WORDS.match(program, place)
            newline = "\n" in program[place : found.start(1)] if start else found and "\n" in found[0]
            if not found:
                raise NotUnderstood
            if newline and self.words:
                self.words.append(("sign", ";"))
            if start:
                self.words.append(("pattern", re.compile(posix(start[1].replace("\\/", "/"), True))))
            elif found["text"] is not None:
                self.words.append(("text", _plain(found["text"][1:-1])))
            else:
                self.words.append((found.lastgroup, found[found.lastgroup]))
            place = found.end()
        self.place, self.separator, self.values = 0, separator, values
        self.rules = self._rules()

    def _sign(self, *signs: str) -> str:
        kind, sign = self.words[self.place] if self.place < len(self.words) else ("", "")
        if kind != "sign" or sign not in signs:
            return ""
        self.place += 1
        return sign

    def _name(self, name: str) -> bool:
        if self.place < len(self.words) and self.words[self.place] == ("name", name):
            self.place += 1
            return True
        return False

    def _rules(self) -> list[tuple[Any, list[Any]]]:
        rules = []
        while self.place < len(self.words):
            if self._sign(";"):
                continue
            condition = None
            begin = self._name("BEGIN")
            if not begin and not self._peek("{"):
                condition = self._either()
            body = [("print", [("field", ("number", 0))])]
            if self._peek("{"):
                body = self._block()
            if begin:
                if len(body) != 1 or body[0][:2] != ("set", "FS"):
                    raise NotUnderstood
                self.separator = str(self._value(body[0][2], [], 0))
                continue
            rules.append((condition, body))
        return rules

    def _peek(self, sign: str) -> bool:
        return self.place < len(self.words) and self.words[self.place] == ("sign", sign)

    def _block(self) -> list[tuple]:
        if not self._sign("{"):
            return [self._statement()]
        body = []
        while not self._sign("}"):
            if not self._sign(";"):
                body.append(self._statement())
        return body

    def _statement(self) -> tuple:
        if self._name("if"):
            self._need("(")
            condition = self._either()
            self._need(")")
            yes, place = self._block(), self.place
            while self._sign(";"):
                pass
            if self._name("else"):
                return "if", condition, yes, self._block()
            self.place = place
            return "if", condition, yes, []
        if self._name("printf"):
            text = self._joined()
            if self._peek(",") or (text[0] == "text" and "%" in text[1]):
                raise NotUnderstood
            return "printf", [text]
        if self._name("print"):
            values = []
            while not (self._peek(";") or self._peek("}")):
                values.append(self._joined())
                if not self._sign(","):
                    break
            return "print", values or [("field", ("number", 0))]
        for word in ("exit", "next"):
            if self._name(word):
                return (word,)
        for word in ("gsub", "sub"):
            if self._name(word) and self._sign("("):
                kind, pattern = self.words[self.place]
                self.place += 1
                self._need(",")
                new = self._joined()
                target = self._joined() if self._sign(",") else ("field", ("number", 0))
                self._need(")")
                if kind == "text":
                    pattern = re.compile(posix(pattern, True))
                if kind not in ("pattern", "text") or target[0] != "field":
                    raise NotUnderstood
                return word, pattern, new, target
        if self._sign("$"):
            place = self._one()
            self._need("=")
            return "write", place, self._joined()
        if self._name("FS"):
            self._need("=")
            return "set", "FS", self._joined()
        raise NotUnderstood

    def _need(self, sign: str) -> None:
        if not self._sign(sign):
            raise NotUnderstood

    def _either(self) -> tuple:
        left = self._both()
        while self._sign("||"):
            left = "or", left, self._both()
        return left

    def _both(self) -> tuple:
        left = self._compared()
        while self._sign("&&"):
            left = "and", left, self._compared()
        return left

    def _compared(self) -> tuple:
        if self._sign("!"):
            return "not", self._compared()
        if self.words[self.place : self.place + 1] and self.words[self.place][0] == "pattern":
            self.place += 1
            return "match", ("field", ("number", 0)), self.words[self.place - 1][1]
        left = self._joined()
        sign = self._sign("==", "!=", "<", ">", "<=", ">=", "~", "!~")
        if not sign:
            return "true", left
        if sign in ("~", "!~"):
            kind, pattern = self.words[self.place]
            self.place += 1
            if kind == "text":
                pattern = re.compile(posix(pattern, True))
            elif kind != "pattern":
                raise NotUnderstood
            return ("match", left, pattern) if sign == "~" else ("not", ("match", left, pattern))
        return "compare", sign, left, self._joined()

    def _joined(self) -> tuple:
        parts = [self._one()]
        while self.place < len(self.words) and (
            self.words[self.place][0] in ("text", "name", "number") or self.words[self.place][1] == "$"
        ):
            parts.append(self._one())
        return parts[0] if len(parts) == 1 else ("join", parts)

    def _one(self) -> tuple:
        if self._sign("$"):
            return "field", self._one()
        if self._sign("("):
            inner = self._joined()
            if self._sign("-"):
                inner = "minus", inner, self._joined()
            self._need(")")
            return inner
        if self.place >= len(self.words):
            raise NotUnderstood
        kind, value = self.words[self.place]
        self.place += 1
        if kind == "number":
            return "number", int(value)
        if kind == "text":
            return "text", value
        if kind == "name" and value in ("tolower", "toupper", "substr", "length"):
            self._need("(")
            inside = [self._joined()]
            while self._sign(","):
                inside.append(self._joined())
            self._need(")")
            return "call", value, inside
        if kind == "name" and (value in ("NF", "NR", "FNR", "FS") or value in self.values):
            return "name", value
        raise NotUnderstood

    def _value(self, what: tuple, fields: list[str], number: int) -> Any:
        kind = what[0]
        if kind in ("number", "text"):
            return what[1]
        if kind == "field":
            place = int(self._value(what[1], fields, number))
            return fields[place] if 0 <= place < len(fields) else ""
        if kind == "name":
            return {"NF": len(fields) - 1, "NR": number, "FNR": number}.get(
                what[1], self.values.get(what[1], "")
            )
        if kind == "minus":
            return int(self._value(what[1], fields, number)) - int(self._value(what[2], fields, number))
        if kind == "join":
            return "".join(str(self._value(part, fields, number)) for part in what[1])
        name, inside = what[1], [self._value(part, fields, number) for part in what[2]]
        if name == "substr":
            start = int(inside[1]) - 1
            return str(inside[0])[max(start, 0) :][: int(inside[2]) if len(inside) > 2 else None]
        text = str(inside[0])
        return len(text) if name == "length" else text.lower() if name == "tolower" else text.upper()

    def _true(self, what: tuple | None, fields: list[str], number: int) -> bool:
        if what is None:
            return True
        kind = what[0]
        if kind in ("and", "or"):
            sides = (self._true(side, fields, number) for side in what[1:])
            return all(sides) if kind == "and" else any(sides)
        if kind == "not":
            return not self._true(what[1], fields, number)
        if kind == "match":
            return bool(what[2].search(str(self._value(what[1], fields, number))))
        if kind == "true":
            return self._value(what[1], fields, number) not in ("", 0, "0")
        left, right = (self._value(side, fields, number) for side in what[2:])
        if str(left).isdigit() and str(right).isdigit():
            left, right = int(left), int(right)
        else:
            left, right = str(left), str(right)
        return {"==": left == right, "!=": left != right, "<": left < right, ">": left > right,
                "<=": left <= right, ">=": left >= right}[what[1]]  # fmt: skip

    def _split(self, row: str) -> list[str]:
        if self.separator in ("", " "):
            return [row, *row.split()]
        if len(self.separator) == 1:
            return [row, *row.split(self.separator)]
        return [row, *re.split(posix(self.separator, True), row)]

    def _do(self, body: list[tuple], fields: list[str], number: int, out: list[str]) -> str:
        """Returns "exit" or "next" when one of them was met."""
        for step in body:
            if step[0] in ("print", "printf"):
                text = " ".join(str(self._value(value, fields, number)) for value in step[1])
                out.append(text + ("\n" if step[0] == "print" else ""))
            elif step[0] in ("exit", "next"):
                return step[0]
            elif step[0] == "if":
                end = self._do(
                    step[2] if self._true(step[1], fields, number) else step[3], fields, number, out
                )
                if end:
                    return end
            else:
                target = step[1] if step[0] == "write" else step[3][1]
                place = int(self._value(target, fields, number))
                new = str(self._value(step[2], fields, number))
                if not 0 <= place < len(fields):
                    raise NotUnderstood
                if step[0] != "write":
                    count = 0 if step[0] == "gsub" else 1
                    new = step[1].sub(new.replace("\\", "\\\\"), fields[place], count=count)
                    if new == fields[place]:
                        continue
                fields[place] = new
                fields[:] = self._split(new) if place == 0 else [" ".join(fields[1:]), *fields[1:]]
        return ""

    def run(self, text: str) -> str:
        out: list[str] = []
        for number, row in enumerate(rows_of(text), 1):
            fields = self._split(row)
            for condition, body in self.rules:
                end = self._do(body, fields, number, out) if self._true(condition, fields, number) else ""
                if end == "exit":
                    return "".join(out)
                if end:
                    break
        return "".join(out)


def awk(args: list[str]) -> tuple[list[str], Work]:
    options, plain = _options(args, "Fvf")
    if "f" in options or not plain:
        raise NotUnderstood
    values = dict(value.split("=", 1) for value in options.get("v", []) if "=" in value)
    return plain[1:], _Awk(plain[0], _plain(options.get("F", [""])[-1]), values).run


def _plain(text: str) -> str:
    signs = {"n": "\n", "t": "\t", "r": "\r"}
    return re.sub(r"\\(.)", lambda m: signs.get(m[1], m[1]), text)


# The others


def grep(args: list[str], name: str = "grep") -> tuple[list[str], Work]:
    options, plain = _options(args, "emABC")
    patterns = options.get("e", []) + options.get("regexp", [])
    if not patterns:
        patterns, plain = plain[:1], plain[1:]
    if not patterns or "f" in options:
        raise NotUnderstood
    fixed = "F" in options or name == "fgrep" or "fixed-strings" in options
    extended = bool({"E", "P", "extended-regexp"} & set(options)) or name == "egrep"
    ways = [re.escape(one) if fixed else posix(one, extended)
            for pattern in patterns for one in pattern.split("\n")]  # fmt: skip
    way = "|".join(f"(?:{one})" for one in ways)
    way = rf"(?<!\w)(?:{way})(?!\w)" if "w" in options else rf"^(?:{way})$" if "x" in options else way
    pattern = re.compile(way.replace(r"\K", ""), re.IGNORECASE if {"i", "ignore-case"} & set(options) else 0)
    after = int((options.get("A") or ["0"])[0] or 0)
    most = int((options.get("m") or ["0"])[0] or 0) or None

    def run(text: str) -> str:
        rows = rows_of(text)
        opposite = "v" in options or "invert-match" in options
        if {"o", "only-matching"} & set(options):
            found = [match[0] for row in rows for match in pattern.finditer(row) if match[0]]
            if r"\K" in way:
                kept = re.compile(way.rpartition(r"\K")[2].rstrip(")") or "$")
                found = [(kept.search(one) or [""])[0] for one in found]
        elif after:
            places = [place for place, row in enumerate(rows) if bool(pattern.search(row)) != opposite][:most]
            wanted = sorted({near for place in places for near in range(place, place + after + 1)})
            found = [rows[place] for place in wanted if place < len(rows)]
        else:
            found = [row for row in rows if bool(pattern.search(row)) != opposite]
        found = found[:most]
        if {"q", "quiet", "silent"} & set(options):
            return "found\n" if found else ""
        if "c" in options or "count" in options:
            return f"{len(found)}\n"
        return "".join(row + "\n" for row in found)

    return plain, run


def head(args: list[str]) -> tuple[list[str], Work]:
    options, plain = _options([re.sub(r"^-(\d+)$", r"-n\1", arg) for arg in args], "nc")
    if "c" in options:
        size = int(options["c"][-1])
        return plain, lambda text: text[:size]
    size = int((options.get("n") or options.get("lines") or ["10"])[-1])
    return plain, lambda text: "".join(row + "\n" for row in rows_of(text)[:size])


def tail(args: list[str]) -> tuple[list[str], Work]:
    options, plain = _options([re.sub(r"^-(\d+)$", r"-n\1", arg) for arg in args], "nc")
    unit = "c" if "c" in options else "n"
    size = (options.get(unit) or options.get("lines") or ["10"])[-1]
    start = int(size) - 1 if size.startswith("+") else -int(size.lstrip("-")) or 10**9
    if unit == "c":
        return plain, lambda text: text[start:]
    return plain, lambda text: "".join(row + "\n" for row in rows_of(text)[start:])


def cut(args: list[str]) -> tuple[list[str], Work]:
    options, plain = _options(args, "dfcb")
    mark = (options.get("d") or ["\t"])[-1]
    wanted = (options.get("f") or options.get("c") or options.get("b") or [""])[-1]
    spans = [re.fullmatch(r"(\d*)(-?)(\d*)", part) for part in wanted.split(",")]
    if not wanted or not mark or not all(spans):
        raise NotUnderstood

    def chosen(place: int) -> bool:
        return any(
            int(span[1] or 1) <= place <= (int(span[3] or 10**9) if span[2] else int(span[1]))
            for span in spans
        )

    def run(text: str) -> str:
        out = []
        for row in rows_of(text):
            parts = row.split(mark) if "f" in options else list(row)
            if "f" in options and len(parts) == 1:
                out += [] if "s" in options else [row]
                continue
            kept = [part for place, part in enumerate(parts, 1) if chosen(place)]
            out.append((mark if "f" in options else "").join(kept))
        return "".join(row + "\n" for row in out)

    return plain, run


def tr(args: list[str]) -> tuple[list[str], Work]:
    options = "".join(arg[1:] for arg in args if re.fullmatch(r"-[cCdst]+", arg))
    sets = [arg for arg in args if not re.fullmatch(r"-[cCdst]+", arg)]

    def letters(text: str) -> str:
        spans = {"upper": "A-Z", "lower": "a-z", "digit": "0-9", "alpha": "A-Za-z", "alnum": "A-Za-z0-9",
                 "space": " \t\n\r\v\f", "blank": " \t",
                 "cntrl": "".join(map(chr, [*range(32), 127]))}  # fmt: skip
        text = re.sub(r"\[:(\w+):\]", lambda m: spans.get(m[1], ""), text)
        text = _plain(re.sub(r"\\([0-7]{1,3})", lambda m: chr(int(m[1], 8)), text))
        return re.sub(r"([^-])-([^-])",
                      lambda m: "".join(map(chr, range(ord(m[1]), ord(m[2]) + 1))), text)  # fmt: skip

    groups = [letters(text) for text in sets]
    if not groups:
        raise NotUnderstood

    def run(text: str) -> str:
        other = "c" in options.lower()
        if "d" in options:
            return "".join(letter for letter in text if (letter in groups[0]) == other)
        if len(groups) == 2 and groups[1]:
            table = {
                letter: groups[1][min(place, len(groups[1]) - 1)] for place, letter in enumerate(groups[0])
            }
            changed = [groups[1][-1] if other and letter not in groups[0] else letter if other else
                       table.get(letter, letter) for letter in text]  # fmt: skip
            text = "".join(changed)
        if "s" in options:
            text = re.sub(rf"([{re.escape(groups[-1])}])\1+", r"\1", text)
        return text

    return [], run


def _version(row: str) -> list[tuple[int, Any]]:
    return [(0, int(part)) if part.isdigit() else (1, part) for part in re.findall(r"\d+|[^\d]+", row)]


def sort(args: list[str]) -> tuple[list[str], Work]:
    options, plain = _options(args, "kt")
    if "k" in options:
        raise NotUnderstood
    way: Callable[[str], Any] = _version if {"V", "n", "version-sort"} & set(options) else str

    def run(text: str) -> str:
        rows = sorted(rows_of(text), key=way, reverse=bool({"r", "reverse"} & set(options)))
        rows = list(dict.fromkeys(rows)) if "u" in options else rows
        return "".join(row + "\n" for row in rows)

    return plain, run


def uniq(args: list[str]) -> tuple[list[str], Work]:
    options, plain = _options(args)
    if options:
        raise NotUnderstood
    return plain, lambda text: re.sub(r"(?m)^(.*\n)\1+", r"\1", text)


def rev(args: list[str]) -> tuple[list[str], Work]:
    return args, lambda text: "\n".join(row[::-1] for row in text.split("\n"))


def tac(args: list[str]) -> tuple[list[str], Work]:
    return args, lambda text: "".join(row + "\n" for row in reversed(rows_of(text)))


def wc(args: list[str]) -> tuple[list[str], Work]:
    options, plain = _options(args)
    if len(options) != 1 or not {"l", "c", "w"} & set(options):
        raise NotUnderstood
    if "l" in options:
        return plain, lambda text: f"{text.count(chr(10))}\n"
    return plain, lambda text: f"{len(text) if 'c' in options else len(text.split())}\n"


def jq(args: list[str]) -> tuple[list[str], Work]:
    _, plain = _options(args)
    if not plain:
        raise NotUnderstood
    path = re.sub(r"\s*//\s*(empty|\"\")\s*$|\s*\|\s*(?=\.)", "", plain[0]).strip()
    # Each letter can only be read in one way: with two, a long question that is not a path would take years.
    if not re.fullmatch(r"(\.?[\w-]++|\.?\[(\d*|\"[^\"]*\")\]|\.(?![\w\[-]))+", path):
        raise NotUnderstood

    def run(text: str) -> str | None:
        try:
            value = json.loads(text)
            for name, inside in re.findall(r"\.?([\w-]+)|\[([^\]]*)\]", path):
                if isinstance(value, list):
                    value = value[int(inside or 0)]
                else:
                    value = value.get(name or inside.strip('"')) if value else None
        except (ValueError, LookupError, AttributeError, RecursionError):
            return None
        if value is None:
            return ""
        return f"{value if isinstance(value, (str, int)) else json.dumps(value)}\n"

    return plain[1:], run


FILTERS: dict[str, Filter] = {
    "sed": sed, "gsed": sed, "awk": awk, "gawk": awk, "mawk": awk, "nawk": awk, "grep": grep,
    "egrep": lambda args: grep(args, "egrep"), "fgrep": lambda args: grep(args, "fgrep"), "head": head,
    "tail": tail, "cut": cut, "tr": tr, "sort": sort, "uniq": uniq, "rev": rev, "tac": tac, "wc": wc, "jq": jq,
}  # fmt: skip


def prepare(name: str, args: list[str]) -> tuple[list[str], Work] | None:
    """The files that it reads, and what it does with their text. None when I do not know."""
    try:
        files, work = FILTERS[name](args)
    except (NotUnderstood, re.error, ValueError, IndexError, RecursionError, OverflowError):
        return None

    def safe(text: str) -> str | None:
        try:
            return work(text)
        except (NotUnderstood, re.error, ValueError, IndexError, RecursionError, OverflowError):
            return None

    return files, safe
