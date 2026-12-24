"""Read a Windows batch file: follow its variables, labels and calls, and record what it would do."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import damage
from .programs import base_name, check_registry, check_startup_folder, run_program
from .values import HOLE, Val, join, known, union
from .world import World

MAX_STEPS = 20_000
MAX_JUMPS = 200
_ESCAPED = 0xE100  # an escaped character is moved here, so that nothing takes it for a sign
_UNESCAPE = {_ESCAPED + code: chr(code) for code in range(128)}
SCRIPT = "C:\\Users\\user\\Downloads\\script.bat"


def _plain(text: str) -> str:
    return text.translate(_UNESCAPE)


@dataclass
class _Node:
    kind: str  # command, pipe, chain, block, if, for, label
    line: int
    text: str = ""
    parts: list[_Node] = field(default_factory=list)
    signs: list[str] = field(default_factory=list)
    other: _Node | None = None
    options: str = ""


class _Parser:
    def __init__(self, text: str, line: int = 1):
        self.text = text.replace("\r\n", "\n").replace("\r", "\n")
        self.at = 0
        self.first_line = line
        self.breaks = [match.start() for match in re.finditer("\n", self.text)]

    def line(self) -> int:
        low, high = 0, len(self.breaks)
        while low < high:
            middle = (low + high) // 2
            low, high = (middle + 1, high) if self.breaks[middle] < self.at else (low, middle)
        return self.first_line + low

    def _spaces(self, signs: str = " \t,;=") -> None:
        while self.at < len(self.text):
            if self.text[self.at] in signs:
                self.at += 1
            elif self.text.startswith("^\n", self.at):
                self.at += 2
            else:
                break

    def statements(self, inside: bool = False) -> list[_Node]:
        out: list[_Node] = []
        while True:
            self._spaces(" \t\n,;=")
            if self.at >= len(self.text):
                return out
            if self.text[self.at] == ")":
                self.at += 1
                if inside:
                    return out
                continue
            if self.text[self.at] == ":":
                line, start = self.line(), self.at
                self._to_end()
                name = re.match(r":\s*([^\s:+,;=&|<>()]+)", self.text[start : self.at])
                if name and not self.text.startswith("::", start):
                    out.append(_Node("label", line, name[1].lower()))
                continue
            before = self.at
            out.append(self._chain(inside))
            if self.at == before:
                self.at += 1

    def _to_end(self) -> str:
        start = self.at
        end = self.text.find("\n", start)
        self.at = len(self.text) if end < 0 else end
        return self.text[start : self.at]

    def _chain(self, inside: bool) -> _Node:
        node = _Node("chain", self.line(), parts=[self._pipe(inside)])
        while True:
            self._spaces(" \t")
            sign = re.compile(r"&&|\|\||&").match(self.text, self.at)
            if not sign:
                return node.parts[0] if len(node.parts) == 1 else node
            self.at = sign.end()
            self._spaces()
            if self.at >= len(self.text) or self.text[self.at] in "\n)":
                return node.parts[0] if len(node.parts) == 1 else node
            node.signs.append(sign[0])
            node.parts.append(self._pipe(inside))

    def _pipe(self, inside: bool) -> _Node:
        node = _Node("pipe", self.line(), parts=[self._command(inside)])
        while True:
            self._spaces(" \t")
            if not self.text.startswith("|", self.at) or self.text.startswith("||", self.at):
                return node.parts[0] if len(node.parts) == 1 else node
            self.at += 1
            node.parts.append(self._command(inside))

    def _word(self) -> str:
        self._spaces()
        found = re.compile(r'(?:"[^"\n]*"?|[^\s"()&|=,;])+').match(self.text, self.at)
        if not found:
            return ""
        self.at = found.end()
        return found[0]

    def _peek(self) -> str:
        found = re.compile(r"[A-Za-z]+(?=[\s(/,;=]|$)").match(self.text, self.at)
        return found[0].lower() if found else ""

    def _command(self, inside: bool) -> _Node:
        self._spaces(" \t,;=@")
        line = self.line()
        if self.text.startswith("(", self.at):
            self.at += 1
            node = _Node("block", line, parts=self.statements(True))
            node.text = self._raw(inside)
            return node
        word = self._peek()
        if word == "rem":
            self._to_end()
            return _Node("command", line)
        if word == "if":
            self.at += 2
            return self._if(inside, line)
        if word == "for":
            place = self.at
            self.at += 3
            node = self._for(inside, line)
            if node:
                return node
            self.at = place
        return _Node("command", line, self._raw(inside))

    def _raw(self, inside: bool) -> str:
        """The text of one command, up to the next sign that is neither quoted nor escaped."""
        out: list[str] = []
        quoted = False
        text = self.text
        while self.at < len(text):
            char = text[self.at]
            if char == "\n":
                break
            if char == '"':
                quoted = not quoted
            elif not quoted and char == "^":
                following = text[self.at + 1 : self.at + 2]
                self.at += 2
                if following and following != "\n":
                    out.append(chr(_ESCAPED + ord(following)) if ord(following) < 128 else following)
                continue
            elif (not quoted and (char == "|" or (char == "&" and out[-1:] != [">"]))) or (
                not quoted and char == ")" and inside
            ):
                break
            out.append(char)
            self.at += 1
        return "".join(out)

    def _if(self, inside: bool, line: int) -> _Node:
        condition: list[str] = []
        while True:
            word = self._word()
            condition.append(word)
            if word.lower() not in ("/i", "not"):
                break
        if condition[-1].lower() in ("exist", "defined", "errorlevel", "cmdextversion"):
            condition.append(self._word())
        else:
            self._spaces(" \t")
            sign = re.compile(r"==|(?i:equ|neq|lss|leq|gtr|geq)\b").match(self.text, self.at)
            if sign:
                self.at = sign.end()
                condition += [sign[0].lower(), self._word()]
        node = _Node("if", line, "\0".join(condition), [self._command(inside)])
        while re.compile(r"[ \t]*&(?!&)").match(self.text, self.at) and not inside:
            break
        place = self.at
        self._spaces(" \t\n" if node.parts[0].kind == "block" else " \t")
        if self._peek() == "else":
            self.at += 4
            node.other = self._command(inside)
        else:
            self.at = place
        return node

    def _for(self, inside: bool, line: int) -> _Node | None:
        head = re.compile(
            r'\s*((?:/[flrd]\b\s*(?:"[^"\n]*"|(?!%)[^\s%(]+)?\s*)?)%{1,2}(\S)\s+in\s*\(', re.IGNORECASE
        ).match(self.text, self.at)
        if not head:
            return None
        self.at = head.end()
        start, depth, quote = self.at, 1, ""
        while self.at < len(self.text) and depth:
            char = self.text[self.at]
            if quote:
                quote = "" if char == quote else quote
            elif char in "\"'`":
                quote = char
            else:
                depth += {"(": 1, ")": -1}.get(char, 0)
            self.at += 1
        items = self.text[start : self.at - 1]
        self._spaces(" \t\n")
        if self._peek() != "do" and self.text[self.at : self.at + 2].lower() != "do":
            return None
        self.at += 2
        return _Node("for", line, items, [self._command(inside)], [head[2]], options=head[1].strip())


class _Jump(Exception):
    def __init__(self, label: str):
        self.label = label


class _Stop(Exception):
    pass


_WORD = re.compile(r'(?:\\"|"(?:\\"|[^"])*"?|[^\s"])+')
_INNER_CMD = re.compile(
    r"(?is)\s*@?(?:%comspec%|(?:\S*\\)?cmd(?:\.exe)?)\s+(?:/[^ckr\s]\S*\s+)*/[ckr]\s*(\S.*)$"
)
_REDIRECT = re.compile(r'(?<!\S)?([012]?)(>>|>|<)\s*(&\d|"[^"]*"|[^\s<>|&"]+)')
_VARIABLE = re.compile(
    r"%~([a-zA-Z]*)([0-9*])|%([0-9*])|%%~?([a-zA-Z]*)([a-zA-Z])|%([^%\n:]+)(?::([^%\n]+))?%", re.DOTALL
)
_QUIET = {
    "", "title", "color", "pause", "cls", "timeout", "mode", "chcp", "ver", "vol", "prompt", "verify",
    "endlocal", "shift", "del", "erase", "rd", "rmdir", "md", "mkdir", "path", "ping", "attrib", "where",
    "taskkill", "tasklist", "choice", "find", "findstr", "more", "sort", "dir", "assoc", "ftype", "tree",
}  # fmt: skip


class Reader:
    def __init__(self, text: str, world: World):
        self.world = world
        self.text = text
        self.variables: dict[str, Val] = {
            k: known(v) for k, v in (world.profile.variables | world.given).items()
        }
        self.loop: dict[str, Val] = {}
        self.arguments: list[Val] = []
        self.delayed = bool(re.search(r"(?i)enabledelayedexpansion|cmd\S*\s+/v", text))
        self.steps = self.jumps = self.depth = 0
        self.program: list[_Node] = []
        self.reached: set[int] = set()
        self.later: list[tuple[str, dict[str, Val]]] = []

    def read(self) -> None:
        self.program = _Parser(self.text).statements()
        self._from(0)
        while self.later and self.jumps < MAX_JUMPS:
            label, self.variables = self.later.pop(0)
            self._jump_to(label)
        marks = self.world.marks
        self.world.marks = marks | {"elsewhere"}
        try:
            for index, node in enumerate(self.program):
                if id(node) not in self.reached and node.kind != "label":
                    self._from(index, only_new=True)
        finally:
            self.world.marks = marks

    # Order of the lines

    def _from(self, index: int, only_new: bool = False) -> None:
        while index < len(self.program):
            node = self.program[index]
            if only_new and id(node) in self.reached:
                return
            self.reached.add(id(node))
            try:
                self.run(node)
            except _Stop:
                return
            except _Jump as jump:
                place = self._place(jump.label)
                self.jumps += 1
                if place is None or self.jumps > MAX_JUMPS or jump.label == "eof":
                    return
                if place <= index and self.jumps > 3:  # a loop: its lines have been read
                    index += 1
                    continue
                index = place
            index += 1

    def _place(self, label: str) -> int | None:
        return next((i for i, n in enumerate(self.program) if n.kind == "label" and n.text == label), None)

    def _jump_to(self, label: str) -> None:
        place = self._place(label)
        self.jumps += 1
        if place is not None and self.jumps < MAX_JUMPS:
            self._from(place)

    def run(self, node: _Node | None, pipe: Val | None = None) -> Val:
        self.steps += 1
        if node is None or self.steps > MAX_STEPS:
            return known("")
        return getattr(self, "_" + node.kind)(node, pipe)

    def _label(self, node: _Node, pipe: Val | None) -> Val:
        return known("")

    def _chain(self, node: _Node, pipe: Val | None) -> Val:
        return self._lines([self.run(part, pipe) for part in node.parts])

    @staticmethod
    def _lines(outputs: list[Val]) -> Val:
        kept = [output for output in outputs if output.text]
        return join(*kept) if kept else known("")

    def _pipe(self, node: _Node, pipe: Val | None) -> Val:
        for part in node.parts:
            pipe = self.run(part, pipe)
        return pipe or known("")

    def _block(self, node: _Node, pipe: Val | None) -> Val:
        output = self._lines([self.run(part, pipe) for part in node.parts])
        return self._redirect(self.expand(node.text), output)[1]

    def _if(self, node: _Node, pipe: Val | None) -> Val:
        truth = self._truth([self.expand(word) for word in node.text.split("\0")])
        if truth is not None:
            return (
                self.run(node.parts[0] if truth else node.other, pipe) if truth or node.other else known("")
            )
        before, ends, outputs = dict(self.variables), [], []
        for choice in (node.parts[0], node.other):
            self.variables = dict(before)
            try:
                outputs.append(self.run(choice, pipe))
                ends.append(self.variables)
            except _Jump as jump:
                if jump.label != "eof":
                    self.later.append((jump.label, dict(self.variables)))
            except _Stop:
                pass
        if not ends:
            raise _Stop
        self.variables = ends[0]
        for name, value in ends[-1].items():
            mine = self.variables.get(name)
            self.variables[name] = value if mine in (None, value) else union(mine, value)
        return self._lines(outputs)

    def _truth(self, words: list[Val]) -> bool | None:
        exact, opposite = True, False
        while words and words[0].text.lower() in ("/i", "not"):
            exact, opposite = (False, opposite) if words[0].text != "not" else (exact, not opposite)
            words = words[1:]
        texts = [word.text.strip('"') for word in words]
        result: bool | None = None
        if len(texts) >= 2 and texts[0].lower() == "defined":
            result = bool(self.variables.get(texts[1].lower(), known("")).text) or None
            if texts[1].lower() not in self.variables:
                result = None if texts[1].lower() not in self.world.profile.variables else True
        elif len(texts) == 3 and all(word.is_known and len(word.options) == 1 for word in words):
            a, sign, b = texts if exact else (texts[0].lower(), texts[1], texts[2].lower())
            result = a == b if sign in ("==", "equ") else a != b if sign == "neq" else None
        return None if result is None else result != opposite

    def _for(self, node: _Node, pipe: Val | None) -> Val:
        letter, kind = node.signs[0], node.options[:2].lower()
        items: list[Val]
        if kind == "/f":
            items = self._for_lines(node)
        elif kind == "/l":
            numbers = [int(n) for n in re.findall(r"-?\d+", node.text)]
            many = range(numbers[0], numbers[2] + 1, numbers[1] or 1) if len(numbers) == 3 else [0]
            items = [known(n) for n in list(many)[:20]]
        else:
            items = self.words(self.expand(node.text))
        outputs = []
        for item in items[:200] or [Val.unknown()]:
            before = dict(self.loop)
            self.loop[letter] = item
            for offset, extra in enumerate(self._extra(item, node.options), 1):
                self.loop[chr(ord(letter) + offset)] = extra
            try:
                outputs.append(self.run(node.parts[0], pipe))
            finally:
                self.loop = before
        return self._lines(outputs)

    def _for_lines(self, node: _Node) -> list[Val]:
        source = node.text.strip()
        back = "usebackq" in node.options.lower()
        if source[:1] == ("`" if back else "'"):
            output = known("")
            for statement in _Parser(self._unescape(source.strip("`'")), node.line).statements():
                output = self.run(statement)
        elif source[:1] == ("'" if back else '"'):
            output = self.expand(source[1:-1])
        else:
            output = self.world.content(self.expand(source.strip('"')))
        if not output.is_known:
            return [output]
        lines = [line for line in output.text.splitlines() if line.strip()]
        if len(lines) == 1 and "tokens" not in node.options.lower() and " " not in lines[0].strip():
            return [Val((lines[0].strip(),), output.origin)]
        return [self._token(line, node.options, 0) for line in lines]

    @staticmethod
    def _unescape(text: str) -> str:
        return re.sub(r"\^([|&<>()=\"^])", r"\1", text)

    @staticmethod
    def _split(line: str, options: str) -> list[str]:
        separators = re.search(r'(?i)delims=([^"]*?)(?:\s+(?:tokens|skip|eol|usebackq)|"|$)', options)
        signs = separators[1] if separators else " \t"
        return [part for part in re.split(f"[{re.escape(signs)}]+", line) if part] if signs else [line]

    def _token(self, line: str, options: str, place: int) -> Val:
        parts = self._split(line, options)
        wanted = re.search(r"(?i)tokens=([\d,*-]+)", options)
        numbers: list[str] = re.findall(r"\d+|\*", wanted[1]) if wanted else ["1"]
        if place >= len(numbers):
            return known("")
        if numbers[place] == "*":
            return known(line)
        index = int(numbers[place]) - 1
        return Val((parts[index] if index < len(parts) else "",))

    def _extra(self, item: Val, options: str) -> list[Val]:
        return []

    # Text

    def expand(self, text: str) -> Val:
        if self.loop:  # typed in a window, the variable of a loop has only one %
            text = re.sub(r"(?<!%)%(~?[A-Za-z])(?![\w%])", r"%%\1", text)
        parts: list[Val] = []
        last = 0
        for match in _VARIABLE.finditer(text):
            value = self._value(match)
            if value is None:
                continue
            parts += [known(text[last : match.start()]), value]
            last = match.end()
        parts.append(known(text[last:]))
        value = join(*[part for part in parts if part.text] or [known("")])
        if self.delayed and "!" in value.text:
            pieces = re.split(r"!([^!\s:]+)(?::([^!]+))?!", value.text)
            out = [known(pieces[0])]
            for name, change, after in zip(pieces[1::3], pieces[2::3], pieces[3::3], strict=True):
                out += [self._changed(self.variables.get(name.lower(), known("")), change), known(after)]
            value = join(*[part for part in out if part.text] or [known("")])
        return value

    def _value(self, match: re.Match[str]) -> Val | None:
        letters, digit, digit2, _, letter, name, change = match.groups()
        if digit or digit2:
            return self._argument(digit or digit2, letters or "")
        if letter:
            return self.loop.get(letter)
        key = name.strip().lower()
        found = self.variables.get(key)
        if found is None:
            single = self.loop.get(name[:1])
            if single is not None and len(name) == 1:
                return single
            if re.search(r"[\s('\"]", name):  # two loop variables on the same line, not a name
                return None
            return Val.unknown() if key in ("random", "date", "time", "errorlevel") else known("")
        return self._changed(found, change)

    def _argument(self, digit: str, letters: str) -> Val:
        if digit == "*":
            return (
                join(*[p for a in self.arguments for p in (a, known(" "))][:-1])
                if self.arguments
                else known("")
            )
        if digit == "0":
            script = self.world.script.replace("/", "\\") or SCRIPT
            folder, _, name = script.rpartition("\\")
            if "p" in letters:
                return known(folder + "\\" + (name if "n" in letters else ""))
            return known(script)
        index = int(digit) - 1
        value = self.arguments[index] if index < len(self.arguments) else known("")
        return (
            Val(tuple(option.strip('"') for option in value.options), value.origin)
            if letters or value.origin
            else value
        )

    @staticmethod
    def _changed(value: Val, change: str | None) -> Val:
        if not change or not value.is_known:
            return value
        cut = re.fullmatch(r"~\s*(-?\d+)?(?:,\s*(-?\d+))?", change)
        if cut:
            start = int(cut[1] or 0)
            out = []
            for option in value.options:
                rest = option[start:]
                size = None if cut[2] is None else int(cut[2])
                out.append(rest if size is None else rest[:size])
            return Val(tuple(out))
        old, sign, new = change.partition("=")
        if not sign:
            return value
        if old.startswith("*"):
            return Val(tuple(new + o[o.lower().find(old[1:].lower()) + len(old) - 1 :]
                             if old[1:].lower() in o.lower() else o for o in value.options))  # fmt: skip
        swap = re.compile(re.escape(old), re.IGNORECASE)
        return Val(tuple(swap.sub(lambda _: new, option) for option in value.options))

    @staticmethod
    def words(text: Val) -> list[Val]:
        """Cut a command line into arguments, quotes removed."""

        def clean(word: str) -> str:
            word = re.sub(r'\\"', "\ue0ff", word)
            word = re.sub(r'(?<=[^\s"])""(?=[^\s"])', "\ue0ff", word)
            return _plain(word.replace('"', "").replace("\ue0ff", '"'))

        cuts = [[clean(m[0]) for m in _WORD.finditer(option)] for option in text.options]
        same = [cut for cut in cuts if len(cut) == len(cuts[0])]
        origin = text.origin if len(cuts[0]) == 1 else ""
        return [Val(tuple(dict.fromkeys(cut[i] for cut in same)), origin) for i in range(len(cuts[0]))]

    def _redirect(self, text: Val, output: Val | None = None) -> tuple[Val, Val]:
        """Take > file out of a command. With `output`, write it to the file."""
        targets: list[tuple[str, str]] = []

        def take(match: re.Match[str]) -> str:
            inside = match.string[: match.start()].count('"') % 2
            if inside:
                return match[0]
            targets.append((match[1] + match[2], match[3].strip('"')))
            return " "

        rest = Val(tuple(_REDIRECT.sub(take, option) for option in text.options), text.origin)
        if output is not None:
            for sign, target in dict.fromkeys(targets):
                if (
                    sign.lstrip("1") not in (">", ">>")
                    or target.lower() in ("nul", "con")
                    or target[0] == "&"
                ):
                    continue
                path, content = known(_plain(target)), output
                if sign.endswith(">>"):
                    old = self.world.content(path)
                    content = join(old, output) if old.is_known else output
                self.world.write(path, content, 0)
                output = known("")
        self.targets = targets
        return rest, output if output is not None else known("")

    # Commands

    def _command(self, node: _Node, pipe: Val | None) -> Val:
        if not node.text.strip():
            return known("")
        inner = _INNER_CMD.match(node.text)
        if inner:
            code = inner[1].strip()
            code = code[1:-1] if code[:1] == code[-1:] == '"' and len(code) > 1 else code
            ready = self.expand(_plain(code)) if "%" in code and re.fullmatch(r"%\S+", code) else None
            self.world.execute_text(ready or Val(self.expand(_plain(code)).options), "batch", node.line)
            return Val.unknown()
        value = self.expand(node.text)
        signs = re.sub(r'"[^"]*"', "", value.text)
        raw = re.sub(r'"[^"]*"', "", node.text)
        if re.search(r"(?<!>)[&|\n]", signs) and not re.search(r"(?<!>)[&|]", raw) and self.depth < 8:
            self.depth += 1
            try:
                out = [self.run(part, pipe) for part in _Parser(value.text, node.line).statements()]
            finally:
                self.depth -= 1
            return self._lines(out)
        rest, _ = self._redirect(value)
        output = self._builtin(rest, pipe, node.line)
        return self._redirect(value, output)[1]

    def _builtin(self, text: Val, pipe: Val | None, line: int) -> Val:
        head = re.match(r"\s*(?:@\s*)?([A-Za-z]+)(?=[\s.:/\\(,;=]|$)", _plain(text.text))
        name = head[1].lower() if head else ""
        rest = Val(tuple(_plain(option).lstrip(" \t@")[len(name) :] for option in text.options), text.origin)
        handler = getattr(self, "c_" + name, None)
        if handler and not re.match(r"[\\.:](?!\s|$)\w", rest.text):
            return handler(rest, line) or known("")
        if name in _QUIET and head:
            harm = damage.harm(self.world, name, [word.text for word in self.words(rest)])
            if harm:
                self.world.act(harm[0], line, harm[1])
            return known("")
        words = self.words(text)
        if not words:
            return known("")
        return self._program(words[0], words[1:], pipe, line)

    def _program(
        self, name: Val, args: list[Val], pipe: Val | None, line: int, flags: frozenset[str] = frozenset()
    ) -> Val:
        if self.world.execute_path(name, line, flags):
            return Val.unknown()
        if not name.is_known and name.origin and name.text == HOLE:
            self.world.execute_text(name, "batch", line, flags)
            return Val.unknown()
        if not name.is_known:
            self.world.gap("unknown_program", line, name.text)
            return Val.unknown()
        if base_name(name.text) in ("copy", "xcopy", "robocopy", "move"):
            damage.harm(self.world, base_name(name.text), [arg.text for arg in args])
            return self._copy(args, line)
        result = run_program(self.world, name.text, args, pipe, line, flags)
        return Val.unknown() if result is None else result

    def c_echo(self, rest: Val, line: int) -> Val:
        texts = tuple(option[1:] if option[:1] in " .:,;=/\\(" else option for option in rest.options)
        if texts[0].strip().lower() in ("on", "off", ""):
            return known("")
        return join(Val(tuple(text.rstrip() for text in texts), rest.origin), known("\n"))

    def c_set(self, rest: Val, line: int) -> None:
        texts = [option.strip(" \t") for option in rest.options]
        ask = re.match(r'(?i)/p\s+"?([^="]+)=', texts[0])
        if ask:
            source = next((target for sign, target in self.targets if sign.endswith("<")), "")
            self.variables[ask[1].strip().lower()] = (
                self.world.content(known(source)) if source else Val.unknown()
            )
            return
        count = re.match(r'(?i)/a\s+"?([^=]+?)=\s*(-?\d+)?', texts[0])
        if count:
            plain = count[2] and re.fullmatch(r'.*=\s*-?\d+\s*"?', texts[0])
            self.variables[count[1].strip().lower()] = known(count[2]) if plain else Val.unknown()
            return
        name, values = "", []
        for option in rest.options:
            option = option.lstrip(" \t")
            if option.startswith('"'):
                option = option[1:].rsplit('"', 1)[0]
            name, sign, value = option.partition("=")
            if not sign:
                return
            values.append(value)
        if values:
            value = Val(tuple(dict.fromkeys(values)), rest.origin)
            self.variables[name.strip().lower()] = value
            self.world.given[name.strip().lower()] = value.text

    def c_setlocal(self, rest: Val, line: int) -> None:
        self.delayed |= "enabledelayedexpansion" in rest.text.lower()

    def c_cd(self, rest: Val, line: int) -> None:
        words = [word for word in self.words(rest) if word.text.lower() != "/d"]
        if words:
            self.world.enter(words[0].text)

    c_chdir = c_pushd = c_cd

    def c_goto(self, rest: Val, line: int) -> None:
        words = rest.text.split()
        raise _Jump(words[0].lstrip(":").lower() if words else "eof")

    def c_exit(self, rest: Val, line: int) -> None:
        raise _Stop

    def c_call(self, rest: Val, line: int) -> Val:
        words = self.words(rest)
        if not words:
            return known("")
        if not words[0].text.startswith(":"):
            return self._builtin(self.expand(rest.text.strip()), None, line)
        place = self._place(words[0].text[1:].lower())
        if place is None or self.depth >= 8 or self.jumps > MAX_JUMPS:
            return known("")
        saved, self.arguments = self.arguments, words[1:]
        self.depth += 1
        self.jumps += 1
        try:
            self._from(place)
        finally:
            self.arguments = saved
            self.depth -= 1
        return known("")

    def c_start(self, rest: Val, line: int) -> Val:
        flags: frozenset[str] = frozenset()
        text = rest.text.strip()
        title = re.match(r'"[^"]*"\s*', text)
        if title and text[title.end() :].strip():
            text = text[title.end() :]
        while option := re.match(r'(?i)/(d\s*(?:"[^"]*"|\S+)|\w+)\s*', text):
            if option[1].lower() in ("min", "b"):
                flags |= {"hidden"} if option[1].lower() == "min" else {"background"}
            text = text[option.end() :]
        words = self.words(known(text))
        return self._program(words[0], words[1:], None, line, flags) if words else known("")

    def _copy(self, args: list[Val], line: int) -> Val:
        plain = [arg for arg in args if not re.match(r"/\w", arg.text)]
        if len(plain) >= 2:
            self.world.move(plain[0], plain[1])
            check_startup_folder(self.world, plain[1].text, line)
        return known("")

    def c_reg(self, rest: Val, line: int) -> None:
        words = [word.text for word in self.words(rest)]
        if words[:1] and words[0].lower() in ("add", "delete") and len(words) > 1:
            check_registry(self.world, words[1], " ".join(words[2:]), line)

    def c_type(self, rest: Val, line: int) -> Val:
        words = self.words(rest)
        return self.world.content(words[0]) if words else known("")
