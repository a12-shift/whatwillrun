"""Read a shell script (sh, bash, zsh): work out its values and record what it would do."""

from __future__ import annotations

import codecs
import contextlib
import re
import time
from collections.abc import Callable, Sequence
from fnmatch import translate
from functools import cache, partial
from itertools import pairwise
from typing import Any

import tree_sitter_bash
from tree_sitter import Language, Node, Parser

from . import damage
from .filters import FILTERS, NO_FILE, posix, prepare
from .programs import WITH_VALUE, base_name, check_startup_file, run_program
from .values import HOLE, Val, join, known, union
from .world import World

MAX_STEPS = 200_000
MAX_SOURCED = 60_000
LONG = 20_000  # from there on, the calls that repeat an earlier one are not read again
MAX_TURNS = 60
MAX_CALLS = 40
_NOTHING = known("")
_UNKNOWN = Val.unknown()


@cache
def _language() -> Language:
    return Language(tree_sitter_bash.language())


def _parser() -> Parser:
    return Parser(_language())  # a parser cannot be shared between threads


class _Flow(Exception):
    """return, break, continue or exit."""

    def __init__(self, kind: str, status: bool | None = True):
        self.kind, self.status = kind, status
        self.output = _NOTHING  # what was printed before leaving


class _TooComplex(Exception):
    pass


# Programs that print nothing, and that are on every computer.
_QUIET = {
    ":",     "mkdir", "chown", "touch", "sleep", "set", "shopt", "ulimit", "umask", "wait", "clear",
    "sync", "kill", "pkill", "killall", "tput", "stty", "unset", "alias", "unalias", "bind", "disown",
    "jobs", "fg", "bg", "logger", "rmdir", "hash", "complete", "autoload", "setopt", "unsetopt", "trap",
    "launchd", "ldconfig", "update-ca-certificates", "groupadd", "useradd", "usermod", "xdg-open", "open",
}  # fmt: skip
_WORTH_HIDING = {"curl", "wget", "bash", "sh", "python", "python3", "eval", "base64"}
_USUAL = {
    "curl", "tar", "unzip", "gzip", "uname", "mktemp", "chmod", "mkdir", "rm", "rmdir", "sed", "grep",
    "awk", "tr", "cut", "head", "tail", "cat", "sha256sum", "id", "sudo", "bash", "sh", "git", "openssl",
    "install", "mv", "cp", "ln", "dirname", "basename", "printf", "xz", "systemctl", "local", "find", "tee",
    "xargs", "touch", "sort", "uniq", "wc", "date", "env", "expr", "seq", "sleep", "realpath", "readlink",
    "stat", "ps", "ldd", "getconf", "which", "apt-get", "dpkg", "python3", "perl", "gpg", "bzip2", "cmp",
}  # fmt: skip
_FOLDERS = {
    "/", "/tmp", "/etc", "/usr", "/usr/bin", "/usr/local/bin", "/bin", "/home/user", "/run/systemd/system",
    "/bin/systemctl", "/usr/bin/systemctl", "/bin/bash", "/bin/sh", "/usr/bin/env",
}  # fmt: skip
_ENDINGS = {
    "gunzip", "gzip", "zcat", "zstd", "unzstd", "xz", "unxz", "xzcat", "bzip2", "bunzip2", "lz4", "sort",
    "uniq", "pv", "tail", "head", "column", "fold", "iconv", "dos2unix", "nl",
}  # fmt: skip


def _single(value: Val) -> str | None:
    return value.text if value.is_known and len(value.options) == 1 else None


def _each(value: Val, change: Callable[[str], str]) -> Val:
    return Val(tuple(dict.fromkeys(change(option) for option in value.options)), value.origin)


def _pattern(text: str, longest: bool = True) -> str:
    """A shell pattern as a regular expression."""
    text = re.sub(r"[@?*+!]\(([^()]*)\)", lambda m: "\ue010" + m[1].replace("|", "\ue011") + "\ue012", text)
    text = re.sub(r"\\(.)", lambda m: f"[{m[1]}]" if m[1] in "*?[" else m[1], text)
    body = translate(text).removeprefix("(?s:").removesuffix(")\\Z").removesuffix(")\\z")
    body = body.replace("\ue010", "(?:").replace("\ue011", "|").replace("\ue012", ")")
    return body if longest else body.replace(".*", ".*?")


_WORD = re.compile(
    r"(?:(?<=[ \t])|(?<![^\n;]))(?P<name>[A-Za-z_]\w*=)?"
    r"(?P<value>(?=[^\s]*\$)[\w:/.%@+=,\-]*"
    r"(?:\$\{[^{}\s]*\}|\$\w+|\$[@#*]|\$\((?:[^()\n]|\([^()\n]*\))*\)|[\w:/.%@+=,\-])++)(?=[\s;)]|$)"
)


_CHOICE = re.compile(r"(?m)^[ \t]*(?:[^()\n'\"#]|'[^'\n]*'|\"[^\"\n]*\")+\)")


# What a shell accepts and the grammar refuses, with another way of writing it on the same line.
_FORMS: list[tuple[str, Any]] = [
    (r"\bfor[ \t]+(\w+)[ \t]+do\b", r"for \1; do"),
    (r"(=~[ \t]+)\"([^\"$`\\]*)\"(?=[(\[.\w*^])", lambda m: m[1] + re.sub(r"(\W)", r"\\\1", m[2])),
    (r"(\$\{\w+(?:##?|%%?)[^}\s'\"]*)\\'(\*?\})", r"\1[\\']\2"),
    (r"(\[ [^\]\n]*? )(?:\\[<>]|'[<>]'|\"[<>]\") ", r"\1-nt "),
    (r"(\[ [^\]\n]*?)\\\(( [^\]\n]*? )\\\)(?= )", r"\1(\2)"),
    (r"(?<=[\w.*\]])\$(?=[;)\n|]| [|;&])", r"\\$"),
    (r"(\d)<>", r"\1< "),
]


def _repair_forms(text: str) -> str:
    text = _CHOICE.sub(lambda match: re.sub(r"(?<=[*\]])' '", r"\\ ", match[0]), text)
    for old, new in _FORMS:
        text = re.sub(old, new, text)
    return text


def _repair(text: str, root: Node) -> str:
    """Put quotes around the unquoted words that the grammar cuts in two: u=$a/x-$b.zip."""
    data = text.encode("utf-8", "replace")
    quoted = bytearray(len(data) + 1)
    todo = [root]
    while todo:
        node = todo.pop()
        if node.type in ("string", "raw_string", "heredoc_body", "comment", "ansi_c_string", "regex",
                         "test_command", "arithmetic_expansion"):  # fmt: skip
            quoted[node.start_byte : node.end_byte] = b"\1" * (node.end_byte - node.start_byte)
        else:
            todo += node.children
    out, last, place, seen = [], 0, 0, 0
    for match in _WORD.finditer(text):
        value = match["value"]
        if not match["name"] and ("/" not in value or value.startswith(("-", "$("))):
            continue
        place += len(text[seen : match.start()].encode("utf-8", "replace"))
        seen = match.start()
        if not quoted[place]:
            out += [text[last : match.start("value")], '"', value, '"']
            last = match.end("value")
    return "".join([*out, text[last:]])


_PRINTERS = {"cat", "tee", "echo", "printf", "read", ":", "less", "more"}


def only_text(source: str) -> set[int]:
    """The lines that are shown or kept as text: help, messages, comments. Nothing in them runs."""
    rows: set[int] = set()
    todo = [_parser().parse(source.encode("utf-8", "replace")).root_node]
    while todo:
        node = todo.pop()
        parent = node.parent
        shown = node.type == "comment"
        if node.type == "command":
            name = node.child_by_field_name("name")
            inside = any(child.type == "command_substitution" for child in node.named_children)
            shown = name is not None and name.text.decode() in _PRINTERS and not inside
        elif node.type == "heredoc_redirect" and parent is not None:
            body = parent.child_by_field_name("body")
            name = body.child_by_field_name("name") if body is not None else None
            shown = name is not None and name.text.decode() in _PRINTERS
        elif node.type in ("string", "raw_string") and parent is not None:
            shown = parent.type == "variable_assignment" and b"$(" not in node.text and b"`" not in node.text
        if shown:
            rows.update(range(node.start_point[0] + 1, node.end_point[0] + 2))
        else:
            todo += node.children
    return rows


class Reader:
    def __init__(self, text: str, world: World, arguments: Sequence[Val] = ()):
        self.text = text.replace("\r\n", "\n")
        self.world = world
        self.scopes: list[dict[str, Any]] = [
            {k: known(v) for k, v in (world.profile.variables | world.given).items()}
        ]
        self.functions: dict[str, Node] = {}
        self.arguments: list[Val] = list(arguments)
        self.status: bool | None = True
        self.steps = self.first_line = self.files = 0
        self.reached: set[int] = set()
        self.skipped: dict[int, tuple[Node, list[dict[str, Any]], list[Val]]] = {}
        self.called: set[str] = set()
        self.active: list[str] = []
        self.raw = ""  # the command as it is written
        self.calls: dict[tuple[Any, ...], tuple[int, Val]] = {}  # how many times, and the last output
        self.trees: list[Any] = []
        # How the functions being read may already have ended: values, text printed, status.
        self.returns: list[list[tuple[list[dict[str, Any]], Val, bool | None]]] = []
        self.breaks: list[list[tuple[list[dict[str, Any]], Val]]] = []  # the same for the loops

    # Walking

    def read(self) -> None:
        root = self._parse(self.text)
        if root.has_error:
            self.text = _repair_forms(self.text)
            root = self._parse(self.text)
        repaired = _repair(self.text, root)
        if repaired != self.text:
            root = self._parse(repaired)
        self._unreadable(root)
        try:
            self._top(root)
            self._read_the_rest()
        except (_TooComplex, RecursionError):
            self.world.gap("too_complex", 1)

    def _unreadable(self, node: Node) -> None:
        """Say where the grammar gave up: what follows may be misread."""
        if node.type == "ERROR" and re.search(r"\w", re.sub(r"\b(0x|\d+#)$", "", self.source(node))):
            self.world.failed = self.world.failed or node.parent is None
            self.world.gap("unreadable_part", self.line(node), self.source(node)[:120])
        elif node.has_error:
            for child in node.children:
                self._unreadable(child)

    def _parse(self, text: str) -> Node:
        tree = _parser().parse(text.encode("utf-8", "replace"))
        self.trees.append(tree)  # the nodes are only valid while their tree is alive
        return tree.root_node

    def _top(self, node: Node) -> None:
        try:
            self.run(node)
        except _Flow as flow:
            if flow.kind == "exit" and flow.status is False and not self.world.depth and (
                    "elsewhere" not in self.world.marks):  # fmt: skip
                self.world.failed = True

    def _read_the_rest(self) -> None:
        marks = self.world.marks
        self.world.marks = marks | {"elsewhere"}
        try:
            for _ in range(6):
                pending = [item for key, item in self.skipped.items() if key not in self.reached]
                idle = [name for name in self.functions if name not in self.called]
                if not pending and not idle:
                    break
                self.skipped = {}
                for node, scopes, arguments in pending:
                    self.scopes = [dict(scope) for scope in scopes]
                    self.arguments = arguments
                    self._top(node)
                for name in idle:
                    self.scopes = self.scopes[:1]
                    with contextlib.suppress(_Flow):
                        self.call(name, [], None)
        finally:
            self.world.marks = marks

    def line(self, node: Node) -> int:
        return node.start_point[0] + 1 + self.first_line

    @staticmethod
    def source(node: Node) -> str:
        return node.text.decode("utf-8", "replace")

    def run(self, node: Node, pipe: Val | None = None) -> Val:
        """Run one statement and return what it prints."""
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise _TooComplex
        self.reached.add(node.id)
        handler = getattr(self, "n_" + node.type, None)
        if handler:
            return handler(node, pipe)
        if node.type in ("word", "simple_expansion", "expansion", "string", "command_name"):
            return self.command(node, [node], [], pipe)  # a command without arguments
        return self.block(node, pipe) if node.named_children else _NOTHING

    def block(self, node: Node, pipe: Val | None = None) -> Val:
        self.reached.add(node.id)
        skip = ("comment", "heredoc_body", "heredoc_end")
        return self.sequence([child for child in node.named_children if child.type not in skip], pipe)

    def sequence(self, nodes: list[Node], pipe: Val | None = None) -> Val:
        outputs: list[Val] = []
        for place, node in enumerate(nodes):
            try:
                outputs.append(self.run(node, pipe))
            except _Flow as flow:
                flow.output = self._lines([*outputs, flow.output])
                for other in nodes[place + 1 :]:
                    self._skip(other)
                raise
        return self._lines(outputs)

    n_program = n_do_group = n_compound_statement = n_else_clause = n_ERROR = block

    def n_subshell(self, node: Node, pipe: Val | None) -> Val:
        scopes, cwd = self.scopes, self.world.cwd
        self.scopes = [dict(scope) for scope in scopes]
        try:
            return self.block(node, pipe)
        except _Flow as flow:
            self.status = flow.status
            return flow.output
        finally:
            self.scopes, self.world.cwd = scopes, cwd

    @staticmethod
    def _lines(outputs: list[Val]) -> Val:
        kept = [output for output in outputs if any(output.options)]
        if len(kept) > 1:
            kept = [output for output in kept if output.text.strip(HOLE + "\n")] or kept[:1]
        return join(*kept) if kept else _NOTHING

    # Variables and words

    def _find(self, name: str) -> dict[str, Any] | None:
        return next((scope for scope in reversed(self.scopes) if name in scope), None)

    def get(self, name: str) -> Any:
        if name.isdigit():
            index = int(name)
            if index == 0:
                return known(self.world.script or "sh")
            return self.arguments[index - 1] if index <= len(self.arguments) else _NOTHING
        if name in "@*":
            return list(self.arguments)
        if name == "#":
            return known(len(self.arguments))
        if name == "BASH_SOURCE" and self.world.script:
            return known(self.world.script)
        if name in ("BASH_VERSION", "BASH") and self._find(name) is None:
            return Val((HOLE, ""))  # sh does not have it, bash does
        if name in "?$!-_":
            return {"?": known({True: "0", False: "1"}.get(self.status, HOLE))}.get(name, _UNKNOWN)
        scope = self._find(name)
        if scope is not None:
            return scope[name]
        return _UNKNOWN if name in ("RANDOM", "SECONDS", "EPOCHSECONDS", "PPID") else _NOTHING

    def text_of(self, name: str) -> Val:
        value = self.get(name)
        if isinstance(value, list):
            return join(*[p for item in value for p in (item, known(" "))][:-1]) if value else _NOTHING
        return value

    def set(self, name: str, value: Any) -> None:
        (self._find(name) or self.scopes[0])[name] = value
        if name in self.world.given and isinstance(value, Val):
            self.world.given[name] = value.text

    def n_variable_assignment(self, node: Node, pipe: Val | None = None) -> Val:
        self.assign(node)
        self.status = True
        return _NOTHING

    def assign(self, node: Node, scope: dict[str, Any] | None = None) -> None:
        name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
        if name is None:
            return
        given: Any = _NOTHING
        if value is not None:
            given = self.items(value) if value.type == "array" else self.word(value)
        key = self.source(name)
        adds = any(child.type == "+=" for child in node.children)
        if name.type == "subscript":
            key = self.source(name.child_by_field_name("name"))
            index = _single(self.word(name.child_by_field_name("index")))
            old = self.get(key)
            if isinstance(old, list) and index is not None and index.isdigit() and int(index) <= len(old):
                given = [*old[: int(index)], given, *old[int(index) + 1 :]]
            else:
                given = [*old, given] if isinstance(old, list) else [given]
        elif adds:
            old = self.get(key)
            if isinstance(old, list):
                given = old + (given if isinstance(given, list) else [given])
            else:
                given = join(old, given) if isinstance(given, Val) else [old, *given]
        if scope is not None:
            scope[key] = given
        else:
            self.set(key, given)

    def n_declaration_command(self, node: Node, pipe: Val | None = None) -> Val:
        word = self.source(node).split(None, 1)[0]
        local = word in ("local", "declare", "typeset") and len(self.scopes) > 1
        for child in node.named_children:
            if child.type == "variable_assignment":
                self.assign(child, self.scopes[-1] if local else None)
            elif child.type == "variable_name" and local:
                self.scopes[-1].setdefault(self.source(child), _NOTHING)
            if word == "export" and child.type in ("variable_assignment", "variable_name"):
                name = self.source(child).partition("=")[0].rstrip("+")
                self.world.given[name] = self.text_of(name).text
        self.status = True
        return _NOTHING

    def n_unset_command(self, node: Node, pipe: Val | None = None) -> Val:
        names = [self.source(child) for child in node.named_children]
        for name in names if "-f" not in names else []:
            if self._find(name) is not None:
                self.set(name, _NOTHING)
            self.world.given.pop(name, None)
        self.status = True
        return _NOTHING

    def items(self, node: Node) -> list[Val]:
        return [value for child in node.named_children for value in self.words(child)]

    def words(self, node: Node) -> list[Val]:
        """The arguments that this part of a command gives: none, one or several."""
        inner = node
        quoted = node.type == "string"
        if quoted and len(node.named_children) == 1 and len(self.source(node)) == \
                len(self.source(node.named_children[0])) + 2:  # fmt: skip
            inner = node.named_children[0]
        text = self.source(inner)
        if inner.type in ("simple_expansion", "expansion"):
            name = re.fullmatch(r"\$\{?(@|\*|\w+(?=\[[@*]\]\}))(\[[@*]\])?\}?", text)
            if name and (not quoted or "*" not in text):
                value = self.get(name[1])
                if isinstance(value, list):
                    return list(value)
        value = self.word(node)
        if quoted or node.type not in ("simple_expansion", "expansion", "command_substitution"):
            return [value]
        if value.origin or (value.text and not re.search(r"\s", value.text)):
            return [value]
        return [known(part) for part in value.text.split()]

    def word(self, node: Node | None) -> Val:
        if node is None:
            return _NOTHING
        kind = node.type
        text = self.source(node)
        if kind.endswith(("expansion", "substitution")):
            text = text.lstrip()  # the grammar puts the spaces before "$b" inside its node
        if kind == "raw_string":
            return self.literal(text[1:-1], node)
        if kind == "string":
            return self._pieces(node, node.start_byte + 1, node.end_byte - 1, quoted=True)
        if kind == "translated_string":
            return self.word(node.named_children[0]) if node.named_children else _NOTHING
        if kind == "ansi_c_string":
            try:
                return known(codecs.decode(text[2:-1], "unicode_escape"))
            except (UnicodeDecodeError, ValueError):
                return known(text[2:-1])
        if kind == "simple_expansion":
            return self.text_of(text.lstrip("$"))
        if kind == "expansion":
            return self.expansion(node, text)
        if kind == "command_substitution":
            return self.substitution(node)
        if kind == "process_substitution":
            self.files += 1
            path = f"/dev/fd/{62 + self.files}"
            if text.startswith("<"):
                self.world.write(known(path), self.substitution(node), self.line(node))
            return known(path)
        if kind == "arithmetic_expansion":
            return self.arithmetic(text)
        if kind == "concatenation":
            return self._pieces(node, node.start_byte, node.end_byte, quoted=False)
        if kind == "command_name":
            return self.word(node.named_children[0]) if node.named_children else known(self._bare(text))
        if kind == "array":
            return join(*self.items(node)) if node.named_children else _NOTHING
        return known(self._bare(text))

    def _bare(self, text: str) -> str:
        text = re.sub(r"\\(.)", r"\1", text, flags=re.DOTALL).replace("\n", "")
        if text == "~" or text.startswith("~/"):
            text = self.world.profile.variables.get("HOME", "/home/user") + text[1:]
        return text

    def literal(self, text: str, node: Node) -> Val:
        if len(text) >= 200 and " " not in text[:200]:
            self.world.blobs.append((text, self.line(node)))
        return known(text)

    def _pieces(self, node: Node, start: int, end: int, quoted: bool) -> Val:
        """A text made of several parts. The spaces between two parts have no node of their own."""
        raw, base = node.text, node.start_byte
        parts: list[Val] = []

        def between(stop: int) -> None:
            text = raw[start - base : stop - base].decode("utf-8", "replace")
            text = re.sub(r'\\([$`"\\\n])', lambda m: m[1].strip("\n"), text) if quoted else self._bare(text)
            parts.append(known(text))

        for child in node.named_children:
            if child.type in ("string_content", "heredoc_content") or child.start_byte < start:
                continue
            between(child.end_byte - len(child.text.lstrip()))
            parts.append(self.word(child))
            start = child.end_byte
        between(end)
        value = join(*[part for part in parts if part != _NOTHING] or [_NOTHING])
        if quoted and "$" not in self.source(node) and "`" not in self.source(node):
            return self.literal(value.text, node)
        return value

    def substitution(self, node: Node) -> Val:
        scopes, cwd, status = self.scopes, self.world.cwd, True
        self.scopes = [dict(scope) for scope in scopes]
        try:
            value = self.block(node)
            status = self.status
        except _Flow as flow:
            value, status = flow.output, flow.status
        finally:
            self.scopes, self.world.cwd = scopes, cwd
        self.status = status
        return _each(value, lambda text: text.rstrip("\n"))

    def plain(self, text: str, node: Node) -> Val:
        """A text found inside ${...}, with its own variables."""
        inner = next((c for c in node.named_children if c.type == "command_substitution"), None)
        if inner is not None and "$(" in text:
            before, _, after = text.partition(self.source(inner))
            return join(known(before.strip("\"'")), self.word(inner), known(after.strip("\"'")))
        if text[:1] == text[-1:] == "'" and len(text) > 1:
            return known(text[1:-1])
        text = re.sub(r'(?<!\\)"', "", text)
        if re.search(r"\$\{(?!\w+\})", text):
            inside = self._parse(f'x="{text}"')
            found = next((n for n in inside.children[0].named_children if n.type == "string"), None)
            if found is not None and found.end_byte == inside.end_byte:
                return self.word(found)
        parts, last = [], 0
        for match in re.finditer(r"\$(?:\{(\w+)\}|(\w+))", text):
            parts += [known(text[last : match.start()]), self.text_of(match[1] or match[2])]
            last = match.end()
        parts.append(known(self._bare(text[last:]) if not last else text[last:]))
        return join(*[part for part in parts if part != _NOTHING] or [_NOTHING])

    def expansion(self, node: Node, text: str) -> Val:
        found = re.fullmatch(
            r"\$\{([!#]?)([A-Za-z_]\w*|[0-9]+|[@*#?])(?:\[([^\]]*)\])?"
            r"(:-|:=|:\+|:\?|-|=|\+|\?|%%|%|##|#|//|/|\^\^|\^|,,|,|:|@)?(.*)\}",
            text,
            re.DOTALL,
        )
        if not found:
            return _UNKNOWN
        sign, name, index, change, rest = found.groups()
        value: Any = self.get(name)
        if index is not None and isinstance(value, list):
            number = _single(self.plain(index, node))
            if number and number.lstrip("-").isdigit():
                place = int(number)
                value = value[place] if -len(value) <= place < len(value) else _NOTHING
        if sign == "#":
            size = len(value) if isinstance(value, list) else len(value.text) if value.is_known else None
            return _UNKNOWN if size is None else known(size)
        if isinstance(value, list):
            value = self.text_of(name)
        if sign == "!":
            target = _single(value)
            value = self.text_of(target) if target else _UNKNOWN
        if not change:
            return value
        if change in (":-", "-", ":=", "="):
            if value.text and value.is_known:
                return value
            other = self.plain(rest, node)
            filled = tuple(option for option in value.options if option)
            result = union(Val(filled), other) if filled else other
            if "=" in change:
                self.set(name, result)
            return result
        if change in (":+", "+"):
            other = self.plain(rest, node) if value.text else _NOTHING
            return union(other, _NOTHING) if other.text and "" in value.options else other
        if change in (":?", "?"):
            return value
        if not value.is_known:
            return value
        if change in ("%", "%%", "#", "##"):
            pattern = self.plain(rest, node)
            return self._cut(value, change, pattern.text) if pattern.is_known else _UNKNOWN
        if change in ("/", "//"):
            old, _, new = re.sub(r"\\/", "\ue013", rest).partition("/")
            start, end = (old[:1] == "#", old[:1] == "%") if change == "/" else (False, False)
            old_text = self.plain(old[1:] if start or end else old, node).text.replace("\ue013", "/")
            new_text = self.plain(new, node).text.replace("\ue013", "/")
            pattern_text = ("^" if start else "") + _pattern(old_text) + ("$" if end else "")
            count = 0 if change == "//" else 1
            return _each(value, lambda o: re.sub(pattern_text, lambda _: new_text, o, count=count))
        if change in ("^", "^^", ",", ",,"):
            way = str.upper if "^" in change else str.lower
            return _each(value, way if len(change) == 2 else lambda o: way(o[:1]) + o[1:])
        if change == ":":
            numbers = re.fullmatch(r"\s*(-?\d+)(?::(-?\d+))?", self.plain(rest, node).text)
            if numbers:
                first, size = int(numbers[1]), numbers[2]
                return _each(value, lambda o: o[first:] if size is None else o[first:][: int(size)])
        return _UNKNOWN

    @staticmethod
    def _cut(value: Val, change: str, pattern: str) -> Val:
        longest = len(change) == 2
        if change[0] == "#":
            way = re.compile(f"(?s:{_pattern(pattern, longest)})")
            return _each(value, lambda o: o[found.end() :] if (found := way.match(o)) else o)
        way = re.compile(f"(?s:({'.*?' if longest else '.*'})(?:{_pattern(pattern)}))$(?!\\n)")
        return _each(value, lambda o: found[1] if (found := way.match(o)) else o)

    def arithmetic(self, text: str) -> Val:
        inside = re.sub(r"\$?\{?([A-Za-z_]\w*)\}?", lambda m: self.text_of(m[1]).text or "0", text[3:-2])
        sums = re.fullmatch(r"\s*(-?\d+)\s*(?:([-+*%])\s*(\d+)\s*)?", inside)
        if not sums:
            return _UNKNOWN
        a, b = int(sums[1]), int(sums[3] or 0)
        if sums[2] == "%" and not b:
            return _UNKNOWN
        return known({"+": a + b, "-": a - b, "*": a * b, "%": a % (b or 1)}.get(sums[2], a))

    # Choices and loops

    def _skip(self, node: Node | None) -> None:
        if node is not None and node.id not in self.reached:
            scopes = [dict(scope) for scope in self.scopes]
            self.skipped.setdefault(node.id, (node, scopes, self.arguments))

    def fork(self, choices: list[Callable[[], Val]]) -> Val:
        """The outcome is unknown: follow every side, then keep all the possible values."""
        before, cwd = [dict(scope) for scope in self.scopes], self.world.cwd
        ends: list[tuple[list[dict[str, Any]], Val, str]] = []
        stops: list[tuple[list[dict[str, Any]], _Flow]] = []
        for choice in choices:
            self.scopes, self.world.cwd = [dict(scope) for scope in before], cwd
            try:
                with self.world.maybe():
                    output = choice()
                ends.append((self.scopes, output, self.world.cwd))
            except _Flow as stop:
                stops.append((self.scopes, stop))
        loops = [(scopes, stop.output, cwd) for scopes, stop in stops if stop.kind in ("break", "continue")]
        returns = [(scopes, stop.output, stop.status) for scopes, stop in stops if stop.kind == "return"]
        if (ends or loops) and self.returns:
            self.returns[-1] += returns
        if ends and self.breaks:
            self.breaks[-1] += [(scopes, stop.output) for scopes, stop in stops if stop.kind == "break"]
            loops = [(scopes, stop.output, cwd) for scopes, stop in stops if stop.kind == "continue"]
        going = [*ends, *loops] if ends else loops or returns
        if not going:
            raise stops[0][1] if stops else _Flow("exit")
        self.scopes = self._merge([scopes for scopes, *_ in going])
        output = self._either([text for _, text, _ in going])
        if ends and returns and self.active:
            self.world.marks |= {"maybe"}  # until the end of the function
        if ends:
            self.world.cwd = ends[0][2]
            self.status = None
            return output
        flow = next(
            stop for _, stop in stops if (stop.kind == "return") != bool(loops) and stop.kind != "exit"
        )
        flow.output = output
        if not loops and any(status != flow.status for *_, status in returns):
            flow.status = None
        raise flow

    @staticmethod
    def _merge(ends: list[list[dict[str, Any]]]) -> list[dict[str, Any]]:
        """All the values that the variables may have after several ways of getting there."""
        merged = ends[0]
        for other in ends[1:]:
            for mine, theirs in zip(merged, other, strict=False):
                for name in {**mine, **theirs}:
                    old, found = mine.get(name, _NOTHING), theirs.get(name, _NOTHING)
                    if old is found or old == found:
                        continue
                    if not isinstance(old, Val) or not isinstance(found, Val):
                        mine[name] = found if name in theirs else old
                    else:  # the empty text comes last: it says that the value may be missing
                        mine[name] = union(old, found) if old.text else union(found, old)
        return merged

    @staticmethod
    def _either(outputs: list[Val]) -> Val:
        kept = [output for output in outputs if any(output.options)]
        return union(*kept) if kept else _NOTHING

    def test(self, nodes: list[Node]) -> tuple[Val, bool | None]:
        """What the condition prints, and whether it is true."""
        return self._lines([self.run(node) for node in nodes]), self.status

    def n_if_statement(self, node: Node, pipe: Val | None = None) -> Val:
        cases: list[tuple[list[Node], list[Node]]] = [([], [])]
        final: Node | None = None
        in_test = True
        for child in node.children:
            if child.type in ("if", "then", ";", "fi", "\n"):
                in_test = child.type == "if" or (in_test and child.type != "then")
            elif child.type == "elif_clause":
                parts: tuple[list[Node], list[Node]] = ([], [])
                place = 0
                for kid in child.children:
                    place = 1 if kid.type == "then" else place
                    if kid.is_named:
                        parts[place].append(kid)
                cases.append(parts)
            elif child.type == "else_clause":
                final = child
            elif child.is_named and child.type != "comment":
                cases[-1][0 if in_test else 1].append(child)
        maybe: list[Callable[[], Val]] = []

        def follow(nodes: list[Node]) -> Callable[[], Val]:
            return lambda: self.sequence(nodes, pipe)

        said: list[Val] = []

        def after(output: Val) -> Val:
            return self._lines([*said, output]) if said else output

        for index, (test, body) in enumerate(cases):
            printed, truth = self.test(test)
            if printed.origin or (printed.is_known and printed.text):
                said.append(printed)
            if truth is False:
                for part in body:
                    self._skip(part)
                continue
            maybe.append(follow(body))
            if truth:
                for _, other in cases[index + 1 :]:
                    for part in other:
                        self._skip(part)
                self._skip(final)
                return after(maybe[0]() if len(maybe) == 1 else self.fork(maybe))
        last = follow([final]) if final is not None else lambda: _NOTHING
        if not maybe:
            self.status = True
            return after(last())
        return after(self.fork([*maybe, last]))

    def n_case_statement(self, node: Node, pipe: Val | None = None) -> Val:
        subject = self.word(node.child_by_field_name("value"))
        exact = _single(subject)
        plain = re.fullmatch(r'"?\$\{?([A-Za-z_]\w*)\}?"?', self.source(node.child_by_field_name("value")))
        narrowed: dict[int, Val] = {}
        bodies: list[tuple[bool | None, list[Node]]] = []
        for item in node.named_children:
            if item.type != "case_item":
                continue
            patterns = item.children_by_field_name("value")
            body = [c for c in item.named_children if c.id not in {p.id for p in patterns}]
            truth: bool | None = False
            for pattern in patterns:
                wanted = (
                    self.word(pattern) if pattern.type != "extglob_pattern" else known(self.source(pattern))
                )
                if exact is None or not wanted.is_known:
                    fits = None if wanted.text == "*" or not subject.is_known else any(
                        re.fullmatch(_pattern(wanted.text), o, re.DOTALL) for o in subject.options) or False  # fmt: skip
                    if fits and plain:  # inside this choice, only these values are possible
                        old = narrowed.get(len(bodies), Val(()))
                        kept = [
                            o for o in subject.options if re.fullmatch(_pattern(wanted.text), o, re.DOTALL)
                        ]
                        narrowed[len(bodies)] = Val(tuple(dict.fromkeys([*old.options, *kept])))
                    truth = None if fits is None or fits else truth
                elif re.fullmatch(_pattern(wanted.text), exact, re.DOTALL):
                    truth = True
            bodies.append((truth, body))
        choices: list[Callable[[], Val]] = []
        done = False

        def follow(nodes: list[Node], value: Val | None) -> Val:
            if value is not None and plain:
                self.set(plain[1], value)
            return self.sequence(nodes, pipe)

        for place, (truth, body) in enumerate(bodies):
            if done or truth is False:
                for part in body:
                    self._skip(part)
                continue
            choices.append(partial(follow, body, narrowed.get(place)))
            done = truth is True
        self.status = True
        if not choices:
            return _NOTHING
        return choices[0]() if len(choices) == 1 and done else self.fork(choices)

    def _turn(self, body: Node | None, pipe: Val | None, outputs: list[Val],
              stopped: list[tuple[list[dict[str, Any]], Val]]) -> bool:  # fmt: skip
        """Run the body of a loop once. False when the loop must stop."""
        if body is None:
            return False
        before = len(outputs)
        self.breaks.append([])
        try:
            outputs.append(self.run(body, pipe))
        except _Flow as flow:
            if flow.kind not in ("break", "continue"):
                flow.output = self._lines([*outputs, flow.output])
                raise
            outputs.append(flow.output)
            return flow.kind == "continue"
        finally:
            for scopes, output in self.breaks.pop():
                stopped.append((scopes, self._lines([*outputs[:before], output])))
        return True

    def _after(self, outputs: list[Val], stopped: list[tuple[list[dict[str, Any]], Val]]) -> Val:
        """The end of a loop that may have stopped before its last turn."""
        if stopped:
            self.scopes = self._merge([self.scopes, *[scopes for scopes, _ in stopped]])
        return self._either([self._lines(outputs), *[output for _, output in stopped]])

    def n_for_statement(self, node: Node, pipe: Val | None = None) -> Val:
        body = node.child_by_field_name("body")
        name = self.source(node.child_by_field_name("variable"))
        given = node.children_by_field_name("value")
        items = [value for part in given for value in self.words(part)] if given else list(self.arguments)
        outputs: list[Val] = []
        stopped: list[tuple[list[dict[str, Any]], Val]] = []
        if not items:
            self._skip(body)
        for item in items[:MAX_TURNS]:
            self.set(name, item)
            if not self._turn(body, pipe, outputs, stopped):
                break
        return self._after(outputs, stopped)

    def n_c_style_for_statement(self, node: Node, pipe: Val | None = None) -> Val:
        for start in node.children_by_field_name("initializer"):
            if start.type == "variable_assignment":
                self.assign(start)
        outputs: list[Val] = []
        stopped: list[tuple[list[dict[str, Any]], Val]] = []
        self._turn(node.child_by_field_name("body"), pipe, outputs, stopped)
        return self._after(outputs, stopped)

    def n_while_statement(self, node: Node, pipe: Val | None = None) -> Val:
        body = node.child_by_field_name("body")
        until = node.children[0].type == "until"
        condition = node.children_by_field_name("condition")
        outputs: list[Val] = []
        stopped: list[tuple[list[dict[str, Any]], Val]] = []
        lines = pipe.text.splitlines() if pipe is not None and pipe.is_known and not pipe.origin else None
        reads = "read" in " ".join(self.source(part) for part in condition).split()
        for turn in range(MAX_TURNS):
            if reads and lines is not None:
                if turn >= len(lines):
                    break
                pipe = known(lines[turn])
            for part in condition:
                self.run(part, pipe)
            truth = self.status
            if truth is None or (reads and lines is None):
                self.fork(
                    [
                        lambda: (self._turn(body, None, outputs, stopped) and _NOTHING) or _NOTHING,
                        lambda: _NOTHING,
                    ]
                )
                break
            if truth == until:
                self._skip(body)
                break
            going = self._turn(body, None if reads else pipe, outputs, stopped)
            if not going or (truth and turn >= 3 and not reads):
                break
        self.status = True
        return self._after(outputs, stopped)

    def n_list(self, node: Node, pipe: Val | None = None) -> Val:
        left, sign, *rest = [c for c in node.children if c.is_named or c.type in ("&&", "||")]
        first = self.run(left, pipe)
        if not rest or sign.is_named:
            return first
        truth = self.status
        if truth is None:
            ends: list[bool | None] = []

            def follow() -> Val:
                output = self.run(rest[0], pipe)
                ends.append(self.status)
                return output

            second = self.fork([follow, lambda: _NOTHING])
            # "unknown && false" is false, "unknown || true" is true
            self.status = ends[0] if ends and ends[0] == (sign.type == "||") else None
            return self._either([first, second]) if sign.type == "||" else self._lines([first, second])
        if truth == (sign.type == "&&"):
            return self._lines([first, self.run(rest[0], pipe)])
        self._skip(rest[0])
        return first

    def n_negated_command(self, node: Node, pipe: Val | None = None) -> Val:
        output = self.run(node.named_children[-1], pipe)
        self.status = None if self.status is None else not self.status
        return output

    # Tests

    def n_test_command(self, node: Node, pipe: Val | None = None) -> Val:
        if self.source(node).startswith("(("):
            self.status = None
        else:
            parts = [child for child in node.named_children if child.type != "comment"]
            self.status = self.truth(parts[0]) if parts else False
        return _NOTHING

    def truth(self, node: Node) -> bool | None:
        kids = [child for child in node.children if child.type not in ("(", ")", "[[", "]]", "[", "]")]
        if node.type == "parenthesized_expression" and kids:
            return self.truth(kids[0])
        if node.type == "negation_expression" or (kids and kids[0].type == "!"):
            return self._not(kids[-1])
        if node.type == "unary_expression" and len(kids) == 2:
            return self._unary(self.source(kids[0]), kids[1])
        if node.type == "binary_expression" and len(kids) >= 3:
            sign = self.source(kids[1])
            if sign in ("&&", "||", "-a", "-o"):
                a, b = self.truth(kids[0]), self.truth(kids[2])
                if sign in ("&&", "-a"):
                    return False if a is False or b is False else None if None in (a, b) else True
                return True if a or b else None if None in (a, b) else False
            before = kids[0].children
            if kids[0].type == "unary_expression" and before[0].type == "!":  # "! a = b" is "! (a = b)"
                equal = self._compare(sign, before[-1], kids[2])
                return None if equal is None else not equal
            return self._compare(sign, kids[0], kids[2])
        value = self.word(node)
        return bool(value.text) if value.is_known else None

    def _not(self, node: Node) -> bool | None:
        """The grammar reads [ ! -f a -a b ] as "! (-f (a -a b))"."""
        kids = node.children
        if node.type == "unary_expression" and len(kids) == 2 and kids[1].type == "binary_expression":
            inner = kids[1].children
            sign = self.source(inner[1]) if len(inner) == 3 else ""
            if sign in ("-a", "-o"):
                a, b = self._unary(self.source(kids[0]), inner[0]), self.truth(inner[2])
                a = None if a is None else not a
                if sign == "-a":
                    return False if a is False or b is False else None if None in (a, b) else True
                return True if a or b else None if None in (a, b) else False
        inside = self.truth(node)
        return None if inside is None else not inside

    def _compare(self, sign: str, left: Node, last: Node) -> bool | None:
        right = known(self.source(last)) if last.type in ("regex", "extglob_pattern") else None
        if sign == "=~" and right is not None and "$" in right.text:
            right = self.plain(right.text, last) if re.search(r"\$\w|\$\{", right.text) else right
        pattern = last.type in (
            "regex",
            "extglob_pattern",
            "word",
            "simple_expansion",
            "concatenation",
        )
        return self.check(sign, [self.word(left), right or self.word(last)], pattern)

    def _unary(self, sign: str, node: Node) -> bool | None:
        """The grammar reads [ -n a -a b ] as "-n (a -a b)"."""
        kids = node.children
        if node.type == "binary_expression" and len(kids) == 3 and self.source(kids[1]) in ("-a", "-o"):
            a, b = self._unary(sign, kids[0]), self.truth(kids[2])
            if self.source(kids[1]) == "-a":
                return False if a is False or b is False else None if None in (a, b) else True
            return True if a or b else None if None in (a, b) else False
        return self.check(sign, [self.word(node)])

    def check(self, sign: str, values: list[Val], pattern: bool = False) -> bool | None:
        first = values[0]
        if sign in ("-z", "-n"):
            empty = {None if HOLE in option else not option for option in first.options}
            return None if len(empty) > 1 or None in empty else empty.pop() == (sign == "-z")
        if len(values) == 1:
            path = self.world.key(first.text)
            if sign in ("-d", "-w") and path in _FOLDERS:
                return True
            if sign in ("-f", "-e", "-x") and path.startswith("/usr/bin/") and path[9:] in _USUAL:
                return True
            if sign in ("-f", "-e", "-s", "-r", "-x", "-d", "-w") and path in {*self.world.files, *_FOLDERS}:
                return True
            copied = self.world.origin_of(first.text) if sign in ("-L", "-h") else None
            if copied is not None and copied.repository:
                return False
            return False if sign in ("-f", "-e", "-d", "-s", "-x", "-r") and not first.text else None
        a, b = _single(first), _single(values[1])
        if sign == "=~" and (a is None or b is None):
            self.set("BASH_REMATCH", [_UNKNOWN] * 10)
            return None
        if a is None or b is None:
            if first.is_known and values[1].is_known and sign in ("=", "==", "!="):
                same = set(first.options) & set(values[1].options)
                return None if same else sign == "!="
            return None
        if sign in ("=", "==", "!="):
            same_text = bool(re.fullmatch(_pattern(b), a, re.DOTALL)) if pattern else a == b
            return same_text == (sign != "!=")
        if sign == "=~":
            try:
                found = re.search(posix(b, True), a)
            except re.error:
                return None
            if found:
                self.set("BASH_REMATCH", [known(found[0]), *[known(g or "") for g in found.groups()]])
            return bool(found)
        if re.fullmatch(r"-?\d+", a.strip()) and re.fullmatch(r"-?\d+", b.strip()):
            x, y = int(a), int(b)
            return {"-eq": x == y, "-ne": x != y, "-lt": x < y, "-le": x <= y, "-gt": x > y,
                    "-ge": x >= y}.get(sign)  # fmt: skip
        return None

    def c_test(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        words = args[:-1] if args and args[-1].text == "]" else args
        opposite = False
        while words and words[0].text == "!":
            opposite, words = not opposite, words[1:]
        result: bool | None = None
        if len(words) == 3:
            result = self.check(words[1].text, [words[0], words[2]])
        elif len(words) == 2:
            result = self.check(words[0].text, [words[1]])
        elif len(words) < 2:
            result = bool(words and words[0].text) if not words or words[0].is_known else None
        self.status = None if result is None else result != opposite
        return _NOTHING

    # Functions

    def n_function_definition(self, node: Node, pipe: Val | None = None) -> Val:
        name = self.source(node.child_by_field_name("name"))
        self.functions[name] = node.child_by_field_name("body")
        self.called.discard(name)
        return _NOTHING

    def call(self, name: str, args: list[Val], pipe: Val | None) -> Val:
        self.called.add(name)
        if len(self.active) >= MAX_CALLS or self.active.count(name) >= 2:
            self.status = None
            return _UNKNOWN
        same = (name, *(arg.options for arg in args))
        times, last_output = self.calls.get(same, (0, _UNKNOWN))
        if self.steps > LONG and times >= 3:  # nothing new to learn from it
            self.status = None
            return last_output
        saved, self.arguments = self.arguments, args
        marks = self.world.marks
        self.scopes.append({})
        self.active.append(name)
        self.returns.append([])
        depth = len(self.scopes)
        last: list[tuple[list[dict[str, Any]], Val, bool | None]] = []
        try:
            body = self.functions[name]
            self.reached.add(body.id)
            self.status = True
            output = self.block(body, pipe) if body.type == "compound_statement" else self.run(body, pipe)
            last = [(self.scopes, output, self.status)]
        except _Flow as flow:
            if flow.kind == "return":
                last = [(self.scopes, flow.output, flow.status)]
            elif not self.returns[-1]:
                raise
        finally:
            self.active.pop()
            self.arguments, self.world.marks = saved, marks
            ends = [*last, *self.returns.pop()]
            if ends:
                self.scopes = self._merge([scopes for scopes, *_ in ends])
            del self.scopes[depth - 1 :]
        self.status = ends[0][2] if len({status for *_, status in ends}) == 1 else None
        output = self._either([output for _, output, _ in ends])
        self.calls[same] = times + 1, output
        return output

    # Commands

    def n_pipeline(self, node: Node, pipe: Val | None = None) -> Val:
        parts = [child for child in node.named_children if child.type != "comment"]
        opposite = bool(parts) and parts[0].type == "negated_command"  # "! a | b" is "! (a | b)"
        for child in parts:
            self.reached.add(child.id)
            pipe = self.run(child.named_children[-1] if child is parts[0] and opposite else child, pipe)
        if opposite and self.status is not None:
            self.status = not self.status
        return pipe or _NOTHING

    def n_redirected_statement(self, node: Node, pipe: Val | None = None) -> Val:
        if "/dev/tcp/" in self.source(node) or "/dev/udp/" in self.source(node):
            self.world.act("remote_control", self.line(node), self.source(node)[:120])
        body = node.child_by_field_name("body")
        redirects = node.children_by_field_name("redirect")
        after: Node | None = None
        flat: list[Node] = []
        for redirect in redirects:
            flat.append(redirect)
            if redirect.type == "heredoc_redirect":
                pipe = self.heredoc(redirect)
                flat += redirect.children_by_field_name("redirect")
                after = next((c for c in redirect.named_children if c.type in ("pipeline", "list")), after)
        for redirect in flat:
            if redirect.type == "herestring_redirect":
                pipe = self.word(redirect.named_children[-1])
            elif redirect.type == "file_redirect" and redirect.children[0].type == "<":
                source = self._target(redirect)
                pipe = _NOTHING if source.text == "/dev/null" else self.world.content(source)
        output = self.run(body, pipe) if body is not None else _NOTHING
        output = self.redirect(flat, output)
        if after is not None:
            for child in after.named_children:
                output = self.run(child, output)
        return output

    def heredoc(self, node: Node) -> Val:
        start = next((c for c in node.children if c.type == "heredoc_start"), None)
        body = next((c for c in node.children if c.type == "heredoc_body"), None)
        if body is None:
            return _NOTHING
        if start is not None and re.search(r"[\"'\\]", self.source(start)):
            value = known(self.source(body))
        else:
            value = self._pieces(body, body.start_byte, body.end_byte, quoted=True)
            if any(
                re.search(r"\$[\w{(]", self.source(c))
                for c in body.named_children
                if c.type == "heredoc_content"
            ):
                text = self.source(body).replace('"', '\\"')  # missed by the grammar after a new line
                value = self.plain(text, body) if "$(" not in text else value
        if any(child.type == "<<-" for child in node.children):
            value = _each(value, lambda text: re.sub(r"(?m)^\t+", "", text))
        return value

    def _target(self, redirect: Node) -> Val:
        return self.word(redirect.child_by_field_name("destination"))

    def redirect(self, redirects: list[Node], output: Val) -> Val:
        for node in redirects:
            if node.type != "file_redirect":
                continue
            sign = next((c.type for c in node.children if not c.is_named), "")
            number = node.child_by_field_name("descriptor")
            if sign in ("<", "<&") or (number is not None and self.source(number) != "1"):
                continue
            target = self._target(node)
            if sign == ">&" and target.text.isdigit():
                output = _NOTHING if target.text != "1" else output
                continue
            harm = damage.check("dd", ["if=/dev/zero", f"of={target.text}"])
            if harm:
                self.world.act(harm[0], self.line(node), self.source(node.parent)[:120])
            if not target.text.startswith("/dev/") and sign in (">", ">>", ">|", "&>", "&>>"):
                line = self.line(node)
                check_startup_file(self.world, target.text, output.text, line)
                if ">>" in sign:
                    self.world.append(target, output, line)
                else:
                    self.world.write(target, output, line)
            output = _NOTHING
        return output

    def n_command(self, node: Node, pipe: Val | None = None) -> Val:
        name = node.child_by_field_name("name")
        redirects = node.children_by_field_name("redirect")
        if any("/dev/tcp/" in self.source(redirect) for redirect in redirects):
            self.world.act("remote_control", self.line(node), self.source(node)[:120])
        for redirect in redirects:
            if redirect.type == "herestring_redirect":
                pipe = self.word(redirect.named_children[-1])
        scope: dict[str, Any] = {}
        for child in node.named_children:
            if child.type == "variable_assignment":
                self.assign(child, scope if name is not None else None)
        if name is None:
            return _NOTHING
        first = name.named_children[0] if name.named_children else name
        depth, given = len(self.scopes), self.world.given
        self.scopes.append(scope)
        if scope:
            self.world.given = given | {k: v.text for k, v in scope.items() if isinstance(v, Val)}
        try:
            output = self.command(node, [first], node.children_by_field_name("argument"), pipe)
        finally:
            del self.scopes[depth:]
            if scope:
                self.world.given = given
        return self.redirect(redirects, output)

    def command(self, node: Node, names: list[Node], arguments: list[Node], pipe: Val | None) -> Val:
        line, self.raw = self.line(node), self.source(node)
        words = [
            w for part in names for w in (self.words(part) if part.type != "word" else [self.word(part)])
        ]
        if not words:
            if not arguments:
                return _NOTHING
            words, arguments = self.words(arguments[0]), arguments[1:]
        raw = self.source(names[0])
        args = [value for part in arguments for value in self.words(part)]
        words += args
        if not words or not words[0].text:
            return _NOTHING
        name = _single(words[0])
        cut = re.search(r"""^\$'|(?<=\w)['"\\](?=\w)|(?<=\w)(''|"")(?=\w)""", raw)
        if name and cut and base_name(name) in _WORTH_HIDING:
            self.world.act("disguised_command", line, raw[:80])
        return self.dispatch(words[0], words[1:], pipe, line)

    def dispatch(
        self, program: Val, args: list[Val], pipe: Val | None, line: int, direct: bool = False
    ) -> Val:
        self.status = None
        if not program.is_known:
            if not self.world.execute_path(program, line):
                self.world.gap("unknown_program", line, program.text)
            return _UNKNOWN
        name = program.text
        if name in self.functions and not direct:
            return self.call(name, args, pipe)
        if name in ("command", "builtin", "exec", "sudo", "doas", "env", "time", "nohup", "xargs", "busybox"):
            handled = self._launcher(name, args, pipe, line)
            if handled is not None:
                return handled
        handler = getattr(self, "c_" + {"[": "test", ".": "source"}.get(name, base_name(name)), None)
        if handler:
            return handler(args, pipe, line)
        if base_name(name) in FILTERS:
            return self._filter(base_name(name), args, pipe)
        if name in _QUIET:
            self.status = True if name in (":", "set", "mkdir") else None
            return _NOTHING
        if self.world.execute_path(program, line):
            return _UNKNOWN
        if base_name(name) in _ENDINGS and pipe is not None:
            return pipe if not pipe.is_known or pipe.origin else _UNKNOWN
        result = run_program(self.world, name, args, pipe, line)
        return _UNKNOWN if result is None else result

    def _launcher(self, name: str, args: list[Val], pipe: Val | None, line: int) -> Val | None:
        """sudo f, command curl, exec "$@": follow the command that is behind."""
        if name == "command" and args and args[0].text in ("-v", "-V"):
            return self.c_which(args[1:], pipe, line)
        rest = list(args)
        while rest and (rest[0].text.startswith("-") or (name == "env" and "=" in rest[0].text)):
            takes = rest[0].text in WITH_VALUE.get(name, ())
            rest = rest[2:] if takes else rest[1:]
        if not rest:
            return _NOTHING
        if name == "xargs":
            given = (
                [known(part) for part in pipe.text.split()] if pipe and pipe.is_known else [pipe or _UNKNOWN]
            )
            mark = next((a.text for b, a in pairwise(args) if b.text == "-I"), "")
            if mark:
                rest = [Val(tuple(o.replace(mark, given[0].text) for o in r.options)) for r in rest]
            else:
                rest += given
            pipe = None
        if name in ("sudo", "doas"):
            inner = rest[0].text
            if inner not in self.functions and not hasattr(self, "c_" + base_name(inner)):
                return None
        # "command curl" is the program, even when the script has a function called curl
        return self.dispatch(rest[0], rest[1:], pipe, line, direct=name not in ("sudo", "doas", "time"))

    def _which(self, args: list[Val]) -> bool | None:
        names = [arg.text for arg in args if not arg.text.startswith("-")]
        if names and all(name in _USUAL or name in self.functions for name in names):
            return True
        return None

    def c_which(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        self.status = self._which(args)
        words = [arg for arg in args if not arg.text.startswith("-")]
        if not words or not words[-1].is_known:
            return _UNKNOWN
        path = known(f"/usr/bin/{words[-1].text}\n")
        return path if self.status else union(path, _NOTHING)  # it may not be there

    c_type = c_hash = c_which

    def c_echo(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        self.status = True
        quiet = False
        while args and re.fullmatch(r"-[neE]+", args[0].text):
            quiet |= "n" in args[0].text
            args = args[1:]
        parts = [part for arg in args for part in (arg, known(" "))][:-1]
        return join(*parts, *([] if quiet else [known("\n")])) if parts else _NOTHING

    def c_printf(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        self.status = True
        target = ""
        if len(args) > 2 and args[0].text == "-v":
            target, args = args[1].text, args[2:]
        if not args or not args[0].is_known:
            return _UNKNOWN
        given = list(args[1:])
        parts: list[Val] = []
        template = args[0].text
        for piece in re.split(r"(%[-+ #0]*\d*(?:\.\d+)?[a-zA-Z%])", template):
            if piece == "%%":
                parts.append(known("%"))
            elif re.fullmatch(r"%[^a-zA-Z]*[a-zA-Z]", piece):
                parts.append(given.pop(0) if given else _NOTHING)
            else:
                text = re.sub(r"\\x([\da-fA-F]{2})|\\([0-7]{3})",
                              lambda m: chr(int(m[1], 16) if m[1] else int(m[2], 8)), piece)  # fmt: skip
                parts.append(known(text.replace("\\n", "\n").replace("\\t", "\t")))
        if given and "%" in template and len(given) < 50:
            parts += [part for extra in given for part in (extra, known("\n"))]
        value = join(*[part for part in parts if part != _NOTHING] or [_NOTHING])
        if target:
            self.set(target, value)
            return _NOTHING
        return value

    def _done(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        self.status = True
        return _NOTHING

    c_true = c_shopt = c_trap = c_wait = _done

    def c_false(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        self.status = False
        return _NOTHING

    def _leave(self, kind: str, args: list[Val]) -> Val:
        if kind == "return" and not self.active:  # refused by the shell, which then goes on
            return _NOTHING
        code = _single(args[0]) if args else None
        status = self.status if not args else None if code is None else code.strip() == "0"
        raise _Flow(kind, status)

    def c_return(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        return self._leave("return", args)

    def c_exit(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        return self._leave("exit", args)

    def c_break(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        raise _Flow("break")

    def c_continue(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        raise _Flow("continue")

    def c_shift(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        count = _single(args[0]) if args else "1"
        self.arguments = self.arguments[int(count) if count and count.isdigit() else 1 :]
        return _NOTHING

    def c_set(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        texts = [arg.text for arg in args]
        if "--" in texts:
            self.arguments = args[texts.index("--") + 1 :]
        self.status = True
        return _NOTHING

    def c_cd(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        plain = [arg for arg in args if not arg.text.startswith("-")]
        home = known(self.world.profile.variables.get("HOME", "/home/user"))
        self.world.enter((plain[0] if plain else home).text)
        self.status = True
        return _NOTHING

    c_pushd = c_cd

    def c_read(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        names, skip = [], False
        for arg in args:
            if skip:
                skip = False
            elif arg.text.startswith("-"):
                skip = arg.text[-1:] in "pdnNtu"
            else:
                names.append(arg.text)
        value = pipe if pipe is not None else _UNKNOWN
        signs = self.get("IFS")
        signs = signs.text if isinstance(signs, Val) and signs.is_known and signs.text.strip() else None
        text = value.text.rstrip("\n").split("\n")[0]
        words = text.split(signs, len(names) - 1) if value.is_known and names else []
        for place, name in enumerate(names):
            self.set(name, known(words[place].strip()) if place < len(words) else
                     _NOTHING if words else value)  # fmt: skip
        self.status = True if pipe is not None else None
        return _NOTHING

    def c_eval(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        code = join(*[part for arg in args for part in (arg, known(" "))][:-1]) if args else _NOTHING
        # x='...' with something unknown inside the quotes is still only a value
        value = re.fullmatch(r"""\s*\w+=(?:'[^']*'|"[^"$`]*")\s*""", code.text)
        if ((code.origin or not code.is_known) and not value) or len(self.trees) > 60:
            self.world.execute_text(code, "shell", line)
            self.status = None
            return _UNKNOWN
        if self.world.was_decoded(code.text):
            self.world.act("encoded_code", line, code.text[:200])
        outer, self.first_line = self.first_line, line - 1
        try:
            return self.block(self._parse(code.text), pipe)
        finally:
            self.first_line = outer

    def c_source(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        found = self.world.origin_of(args[0].text) if args else None
        if found is not None and found.text is not None and not found.url and len(self.trees) <= 60:
            outer, self.first_line = self.first_line, line - 1
            try:
                return self.block(self._parse(found.text), pipe)  # the script gets its values
            finally:
                self.first_line = outer
        if args and (found is not None or self.world.lost(args[0].text)):
            self.world.execute_path(args[0], line, lang="shell")
            self._take_values(args[0])
        return _NOTHING

    def _take_values(self, path: Val) -> None:
        """What a script read with "source" leaves here: its variables and its functions."""
        text = self.world.content(path)
        if not text.is_known or len(text.text) > MAX_SOURCED or len(self.trees) > 60:
            return
        events, failed = list(self.world.events), self.world.failed
        try:
            self.block(self._parse(text.text))
        except _Flow:
            pass
        finally:
            self.world.events[:], self.world.failed = events, failed  # they belong to the other script

    def c_getopts(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        """The next option given to the script."""
        place = self.get("OPTIND").text or "1"
        index = int(place) - 1 if place.isdigit() else 0
        self.status = False
        if len(args) < 2 or index >= len(self.arguments):
            return _NOTHING
        option = re.fullmatch(r"-(\w)(.*)", self.arguments[index].text, re.DOTALL)
        if not option:
            return _NOTHING
        takes = f"{option[1]}:" in args[0].text
        glued = known(option[2]) if option[2] else None
        following = self.arguments[index + 1] if index + 1 < len(self.arguments) else _NOTHING
        self.set("OPTARG", (glued or following) if takes else _NOTHING)
        self.set("OPTIND", known(index + (3 if takes and glued is None else 2)))
        self.set(args[1].text, known(option[1] if option[1] in args[0].text else "?"))
        self.status = True
        return _NOTHING

    def c_getconf(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        return known("64\n") if args and args[0].text == "LONG_BIT" else _UNKNOWN

    def c_ldd(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        if any(arg.text == "--version" for arg in args):
            return known(
                "ldd (Ubuntu GLIBC 2.39-0ubuntu8.3) 2.39\nCopyright (C) 2024 Free Software Foundation\n"
            )
        return _UNKNOWN

    def c_dpkg(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        if any(arg.text == "--print-architecture" for arg in args):
            return known("amd64\n")
        installed = next((a for o, a in pairwise(args) if o.text in ("-i", "--install")), None)
        if installed is not None:
            self.world.execute_path(installed, line)
        return _UNKNOWN

    def c_date(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        wanted = next((arg.text[1:] for arg in args if arg.text.startswith("+")), "")
        if wanted == "%s":
            return known(f"{int(time.time())}\n")
        plain = re.fullmatch(r"(%[YmdHMSjyFT]|[^%])+", wanted)
        return known(time.strftime(wanted) + "\n") if plain else _UNKNOWN

    def c_arch(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        return known("x86_64\n")

    def c_expr(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        words = [arg.text for arg in args]
        if any(HOLE in word for word in words):
            return _UNKNOWN
        if len(words) == 4 and words[0] == "substr" and words[2].isdigit() and words[3].isdigit():
            return known(words[1][int(words[2]) - 1 :][: int(words[3])] + "\n")
        if len(words) == 3 and words[1] == ":":
            found = re.match(posix(words[2], False), words[0])
            text = (found[1] if found.groups() else str(len(found[0]))) if found else ""
            self.status = bool(text)
            return known(f"{text}\n")
        if len(words) == 3 and words[0].isdigit() and words[2].isdigit() and words[1] in "+-*":
            a, b = int(words[0]), int(words[2])
            return known(f"{a + b if words[1] == '+' else a - b if words[1] == '-' else a * b}\n")
        return _UNKNOWN

    def c_rm(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        harm = damage.harm(self.world, "rm", [arg.text for arg in args])
        if harm and "$" not in self.raw.replace("$HOME", ""):  # otherwise a value may have been lost
            self.world.act(harm[0], line, harm[1])
        if any(re.search(r"\.(ba|z)sh_history$|/var/log(/|$)", arg.text) for arg in args):
            self.world.act("erases_traces", line, " ".join(arg.text for arg in args))
        self.status = True
        return _NOTHING

    def c_chmod(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        if any(
            re.fullmatch(r"[ugoa]*\+[rwXst]*x[rwXst]*|[0-7]?[0-7]*[1357][0-7]*", arg.text) for arg in args
        ):
            for arg in args:
                self.world.install(arg, line)
        self.status = True
        return _NOTHING

    def c_history(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        if any(arg.text in ("-c", "-cw") for arg in args):
            self.world.act("erases_traces", line, "history")
        return _UNKNOWN

    # Small programs that change a text

    def c_uname(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        self.status = True
        text = "".join(arg.text for arg in args)
        parts = {"s": "Linux", "r": "6.8.0", "m": "x86_64", "p": "x86_64", "o": "GNU/Linux"}
        found = [value for letter, value in parts.items() if letter in text.replace("--", "")]
        return known((" ".join(found) or "Linux") + "\n")

    def c_id(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        text = "".join(arg.text for arg in args)
        return known("user\n" if "n" in text else "1000\n" if "u" in text or "g" in text else HOLE)

    def c_whoami(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        return known("user\n")

    def c_pwd(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        return known(self.world.cwd or self.world.profile.variables.get("PWD", "/home/user"))

    def c_mktemp(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        self.status = True
        self.files += 1
        return known(f"/tmp/tmp.{self.files}\n")

    def c_basename(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        if not args:
            return _UNKNOWN
        ending = args[1].text if len(args) > 1 else ""
        return _each(args[0], lambda o: o.rstrip("/").rsplit("/", 1)[-1].removesuffix(ending))

    def c_dirname(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        return (
            _each(args[0], lambda o: o.rpartition("/")[0] or (o if HOLE in o else ".")) if args else _UNKNOWN
        )

    def _filter(self, name: str, args: list[Val], pipe: Val | None) -> Val:
        """sed, awk, grep, cut and the others: what comes out is worked out when I know how."""
        silent = "grep" in name and any(re.match(r"-\w*q|--quiet|--silent", arg.text) for arg in args)
        lost = _NOTHING if silent else _UNKNOWN
        ready = prepare(name, [arg.text for arg in args]) if all(arg.is_known for arg in args) else None
        if ready is None:
            return lost
        files, work = ready
        if files == [NO_FILE]:
            return _NOTHING
        if len(files) > 1:
            return lost
        value = self.world.content(known(files[0])) if files and files[0] != "-" else pipe
        if value is None or not value.is_known:
            return lost if silent or value is None else Val.unknown(value.origin)
        results = [work(option) if HOLE not in option else HOLE for option in value.options]
        if results[0] is None:
            return lost
        self.status = True
        if "grep" in name:
            self.status = results[0] not in ("", "0\n")
            if silent:
                return _NOTHING
        return Val(tuple(HOLE if result is None else result for result in results), value.origin)

    def c_find(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        """The files of an archive that was just opened: the name is written after -name."""
        texts = [arg.text for arg in args]
        name = next((b for a, b in pairwise(texts) if a in ("-name", "-iname")), HOLE)
        for index, text in enumerate(texts):
            if text in ("-exec", "-execdir", "-ok") and index + 1 < len(args):
                found = join(args[0], known("/" + re.sub(r"[*?].*|\[.*", HOLE, name)))
                command = [found if arg.text == "{}" else arg for arg in args[index + 1 :]]
                ending = next(
                    (i for i, arg in enumerate(command) if arg.text in (";", "+", "\\;")), len(command)
                )
                self.dispatch(command[0], command[1:ending], None, line)
                return _NOTHING
        if not args or texts[0].startswith("-") or self.world.origin_of(texts[0]) is None:
            return _UNKNOWN
        return join(args[0], known("/" + re.sub(r"[*?].*|\[.*", HOLE, name)))

    def c_xxd(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        if pipe is None or not pipe.is_known or not any("r" in arg.text for arg in args):
            return _UNKNOWN
        try:
            text = bytes.fromhex(re.sub(r"\s|\\x", "", pipe.text)).decode("utf-8", "replace")
        except ValueError:
            return _UNKNOWN
        self.world.decoded.add(
            text.strip()
        )  # an identifier can be turned into another one: it is code if it runs
        return known(text)

    def c_osascript(self, args: list[Val], pipe: Val | None, line: int) -> Val:
        text = " ".join(arg.text for arg in args) + (pipe.text if pipe else "")
        if re.search(r"(?i)hidden answer", text):
            self.world.act("asks_password", line, text[:200])
        for code in re.findall(r'(?i)do shell script "((?:\\.|[^"\\])*)"', text):
            self.world.execute_text(known(re.sub(r"\\(.)", r"\1", code)), "shell", line)
        if not args or not any(arg.text == "-e" for arg in args):
            run_program(self.world, "osascript", args, pipe, line)
        return _UNKNOWN
