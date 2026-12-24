"""Read a PowerShell script: work out its values and record what it would do.

The script is parsed into a tree and walked. Conditions and loops whose outcome is known are
followed; when the outcome is unknown, both sides are read. Code that would be skipped is read
as well and marked "elsewhere".
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import json
import re
from dataclasses import dataclass, field
from functools import cache
from typing import Any
from urllib.parse import quote, unquote
from xml.etree import ElementTree

import tree_sitter_powershell
from tree_sitter import Language, Node, Parser

from . import damage
from .programs import ARCHIVERS, base_name, check_registry, check_startup_folder, run_program
from .unwrap import inflate, readable
from .values import HOLE, Val, join, known, union
from .world import World

MAX_STEPS = 1_500_000
MAX_TURNS = 3_000
MAX_CALLS = 40


@cache
def _language() -> Language:
    return Language(tree_sitter_powershell.language())


def _parser() -> Parser:
    return Parser(_language())  # a parser cannot be shared between threads


class _Flow(Exception):
    """return, break, continue, throw or exit."""

    def __init__(self, kind: str, value: Any = None):
        self.kind, self.value = kind, value


class _TooComplex(Exception):
    pass


@dataclass
class Block:
    node: Node
    params: list[tuple[str, Node | None, bool]] = field(default_factory=list)
    code: Val | None = None  # a block made from a text


@dataclass
class Obj:
    kind: str
    props: dict[str, Any] = field(default_factory=dict)


_UNKNOWN = Val.unknown()
_ALIASES = {
    "iex": "invoke-expression", "irm": "invoke-restmethod", "iwr": "invoke-webrequest",
    "saps": "start-process", "start": "start-process", "%": "foreach-object",
    "foreach": "foreach-object", "?": "where-object", "where": "where-object",
    "echo": "write-output", "write": "write-output", "cat": "get-content", "gc": "get-content",
    "type": "get-content", "sc": "set-content", "ac": "add-content", "ni": "new-item",
    "mkdir": "new-item", "md": "new-item", "cp": "copy-item", "copy": "copy-item",
    "cpi": "copy-item", "mv": "move-item", "move": "move-item", "mi": "move-item",
    "ren": "rename-item", "rni": "rename-item", "cd": "set-location", "sl": "set-location",
    "chdir": "set-location", "pushd": "set-location", "push-location": "set-location",
    "sal": "set-alias", "nal": "set-alias", "new-alias": "set-alias", "gcm": "get-command",
    "ipmo": "import-module", "icm": "invoke-command", "sajb": "start-job", "ii": "invoke-item",
    "select": "select-object", "sls": "select-string", "gp": "get-itemproperty",
    "sp": "set-itemproperty", "clhy": "clear-history", "sv": "set-variable",
    "nv": "set-variable", "new-variable": "set-variable", "gv": "get-variable",
    "gi": "get-item", "rvpa": "resolve-path", "kill": "stop-process",
    "start-threadjob": "start-job", "invoke-webrequest2": "invoke-webrequest",
}  # fmt: skip
# What a script learns when it asks about the computer: a common one, 64 bits.
_COMPUTER = {
    "environment::is64bitoperatingsystem": True,
    "environment::is64bitprocess": True,
    "environment::newline": known("\n"),
    "environment::machinename": known("PC"),
    "environment::username": known("user"),
    "runtimeinformation::osarchitecture": known("X64"),
    "runtimeinformation::processarchitecture": known("X64"),
}
_WEB = ("uri", "outfile", "method", "body", "infile", "headers", "contenttype", "useragent",
        "timeoutsec", "proxy", "maximumredirection", "sessionvariable", "websession",
        "credential", "certificatethumbprint", "erroraction", "errorvariable", "form",
        "proxycredential", "custommethod", "maximumretrycount", "retryintervalsec",
        "warningaction")  # fmt: skip
_KNOWN_COMMANDS = ("invoke-expression", "invoke-restmethod", "invoke-webrequest",
                   "start-process", "iex", "irm", "iwr", "new-object")  # fmt: skip
_NAME = re.compile(r"\$(?:\{([^}]+)\}|((?:(?:env|script|global|local|private|using):)?\w+))", re.I)
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}


def _unescape(text: str) -> str:
    text = re.sub(r"`(.)", lambda m: _ESCAPES.get(m[1], m[1]), text, flags=re.DOTALL)
    return text.replace('""', '"')


def _val(value: Any) -> Val:
    """Any value as PowerShell would print it."""
    if isinstance(value, Val):
        return value
    if value is None:
        return known("")
    if isinstance(value, float) and value.is_integer():
        return known(int(value))
    if isinstance(value, (bool, int, float)):
        return known(value)
    if isinstance(value, list):
        parts = [part for item in value for part in (_val(item), known(" "))][:-1]
        return join(*parts) if parts else known("")
    if isinstance(value, bytes):
        return Val((value.decode("latin-1"),), raw=True)
    if isinstance(value, Obj):
        return _val(value.props.get("content", value.props.get("path", _UNKNOWN)))
    if isinstance(value, Block):
        if value.code is not None:
            return value.code
        return known(value.node.text.decode("utf-8", "replace").strip()[1:-1])
    return _UNKNOWN


def _truth(value: Any) -> bool | None:
    if isinstance(value, Val):
        return bool(value.text) if value.is_known and len(value.options) == 1 else None
    if isinstance(value, (Obj, Block)):
        return True
    if isinstance(value, list) and len(value) == 1:
        return _truth(value[0])
    return bool(value)


def _number(value: Any) -> int | float | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, Val) and value.is_known and len(value.options) == 1:
        text = value.text.strip()
        try:
            return int(text, 0) if re.fullmatch(r"[-+]?(0x[\da-fA-F]+|\d+)", text) else float(text)
        except ValueError:
            return None
    return None


def _list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return list(value) if isinstance(value, bytes) else [value]


def _copy(value: Any) -> Any:
    """What one side of a choice changes in a list or a table must not be seen by the other side."""
    if isinstance(value, dict):
        return dict(value)
    return list(value) if isinstance(value, list) and len(value) < 2_000 else value


def _from_json(data: Any) -> Any:
    if isinstance(data, dict):
        return {str(key).lower(): _from_json(item) for key, item in data.items()}
    if isinstance(data, list):
        return [_from_json(item) for item in data]
    return known(data) if isinstance(data, str) else data


def _from_xml(node: ElementTree.Element) -> Any:
    found: dict[str, Any] = {
        name.rpartition("}")[2].lower(): known(value) for name, value in node.attrib.items()
    }
    for child in node:
        name, value = child.tag.rpartition("}")[2].lower(), _from_xml(child)
        old = found.get(name)
        found[name] = value if old is None else [*(old if isinstance(old, list) else [old]), value]
    return found or known((node.text or "").strip())


def _json(value: Any) -> Any:
    """The content of a JSON or XML page."""
    text = _val(value)
    if text.is_known and re.match(r"\s*<(\?xml|feed|rss|package|\w+[^>]*xmlns)", text.text) and (
            "<!ENTITY" not in text.text):  # fmt: skip
        try:
            root = ElementTree.fromstring(text.text.strip())
        except (ElementTree.ParseError, ValueError, RecursionError):
            return None
        return {root.tag.rpartition("}")[2].lower(): _from_xml(root)}
    if text.is_known and text.text.lstrip()[:1] in ("{", "["):
        try:
            return _from_json(json.loads(text.text))
        except (ValueError, RecursionError):
            return None
    return None


def _regex(pattern: str) -> str:
    """.NET pattern to Python pattern, for the simple cases."""
    return re.sub(r"\(\?<(\w+)>", r"(?P<\1>", pattern)


def _never(stars: bool, text: Val, wanted: Val) -> bool:
    """Whatever the unknown part of the pattern is, this text cannot match it."""
    if not text.is_known or len(text.options) > 1:
        return False
    for option in wanted.options:
        if stars:
            pattern = f"^{_stars(option)}$"
        elif re.search(rf"\[[^\]]*{HOLE}|\\{HOLE}", option):
            return False
        else:
            pattern = _regex(option)
        try:
            if re.search(pattern.replace(HOLE, ".*"), text.text, re.IGNORECASE | re.DOTALL):
                return False
        except re.error:
            return False
    return True


def _stars(pattern: str) -> str:
    return re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")


_WORD = re.compile(
    r"(?<=[ \t])(?:\$\{[^}\n]+\}|\$\((?:[^()\n]|\([^()\n]*\))*\)|\$[\w:]+|`.|[^\s`$\"'(){};|&<>,@#]"
    r"|(?<=\S)[#@])++(?=[\s;|)},]|$)"
)
_TO_QUOTE = re.compile(r"[\w+]+://|\$.*[/\\]|[/\\].*\$|-\w+:?[A-Za-z]:\\|-p\d")
_NOT_WORDS = ("comment", "parenthesized_expression", "sub_expression", "array_expression",
              "script_block_expression", "hash_literal_expression")  # fmt: skip


_LABEL = re.compile(rb"(?i)(?<![\w$.-])(?:break|continue)[ \t]+(\w+)")
_UNIX_PATH = re.compile(rb"(?m)(?:^|[;|{(]|&&)[ \t]*(?=\.?/[\w~])")


def _repair(text: str, root: Node) -> str:
    """Rewrite what the grammar misreads: quotes around $base/file or -oC:\\dir, 2L without its L."""
    data = bytearray(text.encode("utf-8", "replace"))
    words_allowed = bytearray(len(data) + 1)
    found = False
    texts: list[tuple[int, int]] = []
    todo = [root]
    while todo:  # a parent is always marked before its children
        node = todo.pop()
        start, end = node.start_byte, node.end_byte
        if node.type == "comment" or "string" in node.type:
            texts.append((start, end))
        if node.type in ("command", "ERROR"):
            found = True
            end = data.find(b"\n", end)
            end = len(data) if end < 0 else end
            words_allowed[start:end] = b"\1" * (end - start)
        elif node.type in _NOT_WORDS or "string" in node.type:
            words_allowed[start:end] = bytes(end - start)
            if node.type == "comment" or "string" in node.type:
                continue
        elif node.type == "command_name" and re.fullmatch(rb"\d+[lL]", data[start:end]):
            data[end - 1 : end] = b" "
        todo += reversed(node.children)
    if not found:
        return text
    for match in _LABEL.finditer(data):  # "continue outer" is not understood: the label goes
        if not any(start <= match.start() < end for start, end in texts):
            data[match.start(1) : match.end(1)] = b" " * len(match[1])
    for match in reversed(list(_UNIX_PATH.finditer(data))):  # ./a.exe is only understood after "&"
        place = match.end()
        if not any(start <= place < end for start, end in texts):
            data[place:place] = b"& "
            words_allowed[place:place] = b"\0\0"
    text = data.decode("utf-8", "replace")
    out, last, place, seen = [], 0, 0, 0
    for match in _WORD.finditer(text):
        word = match[0]
        if word == "-split":  # an option of certutil that the grammar takes for an operator
            line_start = text.rfind("\n", 0, match.start()) + 1
            wanted = "certutil" in text[line_start : match.start()].lower()
        else:
            wanted = _TO_QUOTE.match(word) and not re.fullmatch(r"\$\w+/\d+", word)
        if not wanted:
            continue
        place += len(text[seen : match.start()].encode("utf-8", "replace"))
        seen = match.start()
        if words_allowed[place]:
            out += [text[last : match.start()], '"', word, '"']
            last = match.end()
    return "".join([*out, text[last:]])


class Reader:
    def __init__(self, text: str, world: World):
        self.text = text.translate({0x201C: '"', 0x201D: '"', 0x2018: "'", 0x2019: "'",
                                    0x2013: "-", 0x2014: "-"})  # fmt: skip
        self.world = world
        self.scopes: list[dict[str, Any]] = [{}]
        self.functions: dict[str, Block] = {}
        self.aliases = dict(_ALIASES)
        self.environment = world.profile.variables | world.given
        self.steps = self.first_line = 0
        self.reached: set[int] = set()
        self.skipped: dict[int, tuple[Node, list[dict[str, Any]]]] = {}
        self.called: set[str] = set()
        self.returns: list[list[Any]] = []
        self.active: list[int] = []
        self.pipe: Any = None
        self.assigned: Any = None
        self.rescuing = False
        self.children: dict[int, list[Node]] = {}
        self.cores: dict[int, Node] = {}

    # Walking

    def read(self) -> None:
        tree = _parser().parse(self.text.encode("utf-8", "replace"))
        repaired = _repair(self.text, tree.root_node)
        if repaired != self.text:
            self.text = repaired
            tree = _parser().parse(self.text.encode("utf-8", "replace"))
        try:
            self._defaults(tree.root_node)
            self._top(tree.root_node)
            self._read_the_rest()
        except (_TooComplex, RecursionError):
            self.world.gap("too_complex", 1)

    def _defaults(self, root: Node) -> None:
        """The parameters of the script itself, when nobody gives them."""
        for name, default, switch in self.parameters(root):
            if default is not None or switch:
                self.scopes[0][name] = self.ev(default) if default else False

    def _top(self, node: Node) -> list[Any]:
        blocks = (
            "program",
            "script_block",
            "script_block_body",
            "statement_list",
            "statement_block",
            "ERROR",
        )
        try:
            return self.block(node) if node.type in blocks else _list(self.ev(node))
        except _Flow as flow:
            if flow.kind == "throw" and not self.world.depth and "elsewhere" not in self.world.marks:
                self.world.failed = True
            return _list(flow.value)

    def _read_the_rest(self) -> None:
        """Code that would not run here: other branches and functions that nobody calls."""
        marks = self.world.marks
        self.world.marks = marks | {"elsewhere"}
        try:
            for _ in range(6):
                pending = [item for key, item in self.skipped.items() if key not in self.reached]
                idle = [name for name in self.functions if name not in self.called]
                if not pending and not idle:
                    break
                self.skipped = {}
                for node, scopes in pending:
                    self.scopes = [dict(scope) for scope in scopes]
                    self._top(node)
                for name in idle:
                    self.scopes = self.scopes[:1]
                    with contextlib.suppress(_Flow):
                        self.call(name, [], None)
        finally:
            self.world.marks = marks

    def line(self, node: Node) -> int:
        return node.start_point[0] + 1 + self.first_line

    def kids(self, node: Node) -> list[Node]:
        found = self.children.get(node.id)
        if found is None:
            found = [c for c in node.children if c.type not in ("command_argument_sep", "comment")]
            self.children[node.id] = found
        return found

    def core(self, node: Node) -> Node:
        """Skip the wrappers that hold a single part."""
        found = self.cores.get(node.id)
        if found is None:
            found = node
            while True:
                kids = self.kids(found)
                if len(kids) != 1 or not kids[0].is_named:
                    break
                only = kids[0]
                if (only.start_byte, only.end_byte) != (found.start_byte, found.end_byte):
                    break
                found = only
            self.cores[node.id] = found
        return found

    def source(self, node: Node) -> str:
        return node.text.decode("utf-8", "replace")

    def ev(self, node: Node) -> Any:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise _TooComplex
        node = self.core(node)
        handler = getattr(self, "n_" + node.type.replace("_argument_expression", "_expression"), None)
        if handler:
            return handler(node)
        value = None
        for child in self.kids(node):
            if child.is_named:
                value = self.ev(child)
        return value

    def block(self, node: Node) -> list[Any]:
        """Run the statements one after the other and keep what they print."""
        self.reached.add(node.id)
        out: list[Any] = []
        children = [
            c for c in self.kids(node) if c.is_named and c.type not in ("param_block", "empty_statement")
        ]
        for place, child in enumerate(children):
            try:
                if child.type in ("statement_list", "script_block_body", "script_block",
                                  "named_block_list", "statement_block"):  # fmt: skip
                    out += self.block(child)
                elif child.type == "named_block":
                    for part in self.kids(child):
                        if part.type == "statement_block":
                            out += self.block(part)
                else:
                    self.reached.add(child.id)
                    value = self.ev(child)
                    if value is not None and not self._silent(child):
                        out.append(value)
            except _Flow:
                for other in children[place + 1 :]:
                    self._skip(other)
                raise
        return out

    def _silent(self, node: Node) -> bool:
        return self.core(node).type in ("assignment_expression", "post_increment_expression",
                             "pre_increment_expression", "post_decrement_expression",
                             "pre_decrement_expression", "function_statement")  # fmt: skip

    n_statement_block = n_statement_list = n_script_block = n_script_block_body = block

    # Variables

    def _find(self, name: str) -> dict[str, Any] | None:
        return next((scope for scope in reversed(self.scopes) if name in scope), None)

    def get(self, name: str) -> Any:
        name = name.lower()
        prefix, _, rest = name.partition(":")
        if prefix == "env":
            return known(self.environment.get(rest, ""))
        if rest and prefix in ("script", "global", "local", "private", "using", "variable"):
            name = rest
        fixed = {"true": True, "false": False, "null": None}
        if name in fixed:
            return fixed[name]
        scope = self._find(name)
        if scope is not None:
            return scope[name]
        if self.world.script and name in ("psscriptroot", "pscommandpath"):
            script = self.world.script.replace("/", "\\")
            return known(script.rpartition("\\")[0] if name == "psscriptroot" else script)
        if self.world.script and name == "myinvocation":
            script = self.get("pscommandpath")
            return Obj(name, {"mycommand": Obj("command", {"path": script, "definition": script}),
                              "invocationname": script})  # fmt: skip
        if name in ("home", "psscriptroot", "pwd"):
            return known(self.world.profile.variables.get("userprofile", "/home/user"))
        if name in ("executioncontext", "host", "psversiontable"):
            return Obj(name)
        return _UNKNOWN

    def set(self, name: str, value: Any) -> None:
        name = name.lower()
        prefix, _, rest = name.partition(":")
        if prefix == "env":
            text = _val(value)
            self.environment[rest] = self.world.given[rest] = text.text
        elif prefix in ("script", "global") and rest:
            self.scopes[0][rest] = value
        else:
            self.scopes[-1][rest or name] = value

    def n_variable(self, node: Node) -> Any:
        return self.get(self.source(node).lstrip("$@").strip("{}"))

    n_braced_variable = n_variable

    def n_assignment_expression(self, node: Node) -> None:
        target, operator, *rest = self.kids(node)
        op = self.source(operator).strip()
        value = self.ev(rest[-1]) if rest else _UNKNOWN
        if isinstance(value, list) and rest and rest[-1].type != "pipeline" and len(value) == 1:
            value = value[0]
        if op != "=":
            old = self.ev(target)
            value = value if op == "??=" else self.arithmetic(op[:-1], old, value)
        self.assign(target, value)
        self.assigned = value

    def value(self, node: Node) -> Any:
        """Unlike a statement, an assignment used as a value gives what it assigns: if ($x = f)."""
        found = self.ev(node)
        return self.assigned if self.core(node).type == "assignment_expression" else found

    def assign(self, target: Node, value: Any) -> None:
        target = self.core(target)
        kids = self.kids(target)
        if target.type in ("variable", "braced_variable"):
            self.set(self.source(target).lstrip("$").strip("{}"), value)
        elif target.type == "cast_expression":
            self.assign(kids[-1], self.cast(self.source(kids[0]), value))
        elif target.type in ("member_access", "element_access") and len(kids) >= 2:
            owner = self.ev(kids[0])
            index = next((k for k in kids[1:] if k.is_named), kids[-1])
            key = self.member(index) if target.type == "member_access" else self.ev(index)
            if isinstance(owner, dict):
                owner[_val(key).text.lower()] = value
            elif isinstance(owner, Obj):
                owner.props[_val(key).text.lower()] = value
            elif isinstance(owner, list) and isinstance(key, int) and -len(owner) <= key < len(owner):
                owner[key] = value
        elif target.type == "array_literal_expression":
            names = [kid for kid in kids if kid.is_named]
            values = _list(value) if isinstance(value, list) else [value] + [_UNKNOWN] * len(names)
            for name, item in zip(names, values, strict=False):
                self.assign(name, item)

    def _step_by(self, node: Node, amount: int) -> Any:
        target = next(kid for kid in self.kids(node) if kid.is_named)
        number = _number(self.ev(target))
        self.assign(target, _UNKNOWN if number is None else number + amount)
        return None

    def n_post_increment_expression(self, node: Node) -> Any:
        return self._step_by(node, 1)

    def n_post_decrement_expression(self, node: Node) -> Any:
        return self._step_by(node, -1)

    n_pre_increment_expression = n_post_increment_expression
    n_pre_decrement_expression = n_post_decrement_expression

    # Literals

    def n_integer_literal(self, node: Node) -> Any:
        return self._parse_number(self.source(node))

    n_decimal_integer_literal = n_hexadecimal_integer_literal = n_real_literal = n_integer_literal

    @staticmethod
    def _parse_number(text: str) -> Any:
        match = re.fullmatch(r"([-+]?)(0x[\da-f]+|\d+(?:\.\d+)?)l?(kb|mb|gb)?", text.strip(), re.I)
        if not match:
            return known(text)
        number = float(match[2]) if "." in match[2] else int(match[2], 0 if "x" in match[2].lower() else 10)
        scale = {"kb": 1024, "mb": 1024**2, "gb": 1024**3}.get((match[3] or "").lower(), 1)
        return number * scale * (-1 if match[1] == "-" else 1)

    def n_verbatim_string_characters(self, node: Node) -> Val:
        text = self.source(node)[1:-1].replace("''", "'")
        return self.literal(text, node)

    def n_verbatim_here_string_characters(self, node: Node) -> Val:
        return self.literal(self._here(self.source(node)), node)

    def literal(self, text: str, node: Node) -> Val:
        if len(text) >= 200 and " " not in text[:200]:
            self.world.blobs.append((text, self.line(node)))
        return known(text)

    @staticmethod
    def _here(text: str) -> str:
        text = text.split("\n", 1)[1] if "\n" in text else ""
        return text.rsplit("\n", 1)[0] if "\n" in text else ""

    def n_expandable_string_literal(self, node: Node) -> Val:
        return self._expand(node, node.start_byte + 1, node.end_byte - 1)

    def n_expandable_here_string_literal(self, node: Node) -> Val:
        raw = node.text
        start = raw.find(b"\n") + 1
        end = raw.rfind(b"\n")
        return self._expand(node, node.start_byte + start, node.start_byte + max(start, end))

    def _expand(self, node: Node, start: int, end: int) -> Val:
        raw, base = node.text, node.start_byte
        parts: list[Val] = []
        for child in self.kids(node):
            if not child.is_named or child.start_byte < start or child.end_byte > end:
                continue
            before = raw[start - base : child.start_byte - base].decode("utf-8", "replace")
            parts += [known(_unescape(before)), _val(self.ev(child))]
            start = child.end_byte
        parts.append(known(_unescape(raw[start - base : end - base].decode("utf-8", "replace"))))
        value = join(*[part for part in parts if part.text] or [known("")])
        if value.is_known and value.text == raw[1:-1].decode("utf-8", "replace"):
            return self.literal(value.text, node)
        return value

    def bare(self, text: str) -> Val:
        """An unquoted word, with its variables."""
        parts, last = [], 0
        for match in _NAME.finditer(text):
            parts += [known(text[last : match.start()]), _val(self.get(match[1] or match[2]))]
            last = match.end()
        parts.append(known(text[last:]))
        value = join(*[part for part in parts if part.text] or [known("")])
        return Val(tuple(re.sub(r"`(.)", r"\1", option) for option in value.options), value.origin)

    def n_generic_token(self, node: Node) -> Any:
        text = self.source(node)
        number = self._parse_number(text)
        return number if not isinstance(number, Val) else self.bare(text)

    def n_command_name(self, node: Node) -> Any:
        text = self.source(node)
        numbers = re.fullmatch(r"(-?\d+)\.\.(-?\d+)", text)
        if numbers:
            return self.span(int(numbers[1]), int(numbers[2]))
        number = self._parse_number(text)
        return self.run_command(node, node, []) if isinstance(number, Val) else number

    def n_type_literal(self, node: Node) -> Obj:
        return Obj("type", {"name": self.source(node).strip("[]").lower().removeprefix("system.")})

    def n_script_block_expression(self, node: Node) -> Block:
        return Block(node, self.parameters(node))

    def n_hash_literal_expression(self, node: Node) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for body in self.kids(node):
            for entry in self.kids(body):
                if entry.type == "hash_entry":
                    kids = [kid for kid in self.kids(entry) if kid.is_named]
                    key = self.source(kids[0]).strip("\"'").lower()
                    out[key] = self.ev(kids[-1]) if len(kids) > 1 else None
        return out

    # Expressions

    def n_parenthesized_expression(self, node: Node) -> Any:
        value = None
        for child in self.kids(node):
            if child.is_named:
                value = self.value(child)
        return value

    def n_sub_expression(self, node: Node) -> Any:
        out = [v for child in self.kids(node) if child.is_named for v in self._outputs(child)]
        return out[0] if len(out) == 1 else out

    def _outputs(self, node: Node) -> list[Any]:
        if node.type in ("statement_list", "statement_block"):
            return self.block(node)
        value = self.ev(node)
        return [] if value is None else [value]

    def n_array_expression(self, node: Node) -> list[Any]:
        out: list[Any] = []
        for child in self.kids(node):
            if child.is_named:
                for value in self._outputs(child):
                    out += value if isinstance(value, list) else [value]
        return out

    def n_array_literal_expression(self, node: Node) -> Any:
        items = [self.ev(child) for child in self.kids(node) if child.is_named]
        return items if len(items) > 1 else (items[0] if items else None)

    def n_expression_with_unary_operator(self, node: Node) -> Any:
        operator = self.source(self.kids(node)[0]).lower()
        value = self.ev(self.kids(node)[-1])
        if operator == "-join":
            return self.glue(value, known(""))
        if operator in ("!", "-not"):
            truth = _truth(value)
            return _UNKNOWN if truth is None else not truth
        if operator == "-split":
            text = _val(value)
            return [known(p) for p in text.text.split()] if text.is_known else _UNKNOWN
        if operator == ",":
            return [value]
        number = _number(value)
        if number is None:
            return _UNKNOWN
        return {"-": -number, "-bnot": ~int(number)}.get(operator, number)

    def _binary(self, node: Node) -> Any:
        left, operator, *rest = self.kids(node)
        if not rest:
            return self.ev(left)
        return self.operate(self.source(operator).lower(), self.ev(left), rest[-1])

    n_logical_expression = n_bitwise_expression = n_comparison_expression = _binary
    n_additive_expression = n_multiplicative_expression = n_format_expression = _binary

    def n_range_expression(self, node: Node) -> Any:
        ends = [_number(self.ev(kid)) for kid in self.kids(node) if kid.is_named]
        if len(ends) != 2 or None in ends:
            return _UNKNOWN
        return self.span(int(ends[0]), int(ends[1]))

    @staticmethod
    def span(first: int, last: int) -> list[int]:
        step = 1 if last >= first else -1
        return list(range(first, last + step, step))[:100_000]

    def operate(self, operator: str, left: Any, right_node: Node) -> Any:
        if operator in ("-and", "-or"):
            a, b = _truth(left), _truth(self.ev(right_node))
            if operator == "-and":
                return False if a is False or b is False else _UNKNOWN if None in (a, b) else True
            return True if a or b else _UNKNOWN if None in (a, b) else False
        return self.apply(operator, left, self.ev(right_node))

    def apply(self, operator: str, left: Any, right: Any) -> Any:
        if operator in ("+", "-", "*", "/", "%") or operator.startswith(("-b", "-sh")):
            return self.arithmetic(operator, left, right)
        if operator == "-f":
            return self.format(_val(left), _list(right))
        if operator == "-join":
            return self.glue(left, _val(right))
        name = re.sub(r"^-[ci]?", "-", operator) if operator not in ("-in", "-is") else operator
        if name in ("-replace", "-split"):
            return self._regex_operator(name, left, right)
        if name in ("-as", "-is"):
            return left if name == "-as" else _UNKNOWN
        return self.compare(name, left, right, operator.startswith("-c") and name != "-contains")

    def _regex_operator(self, name: str, left: Any, right: Any) -> Any:
        parts = [_val(item) for item in _list(right)]
        subject = _val(left)
        if not subject.is_known or any(not part.is_known for part in parts) or not parts:
            return Val.unknown(subject.origin)
        try:
            pattern = re.compile(_regex(parts[0].text), re.IGNORECASE)
            if name == "-split":
                return [known(part) for part in pattern.split(subject.text)]
            new = re.sub(r"\$(\d+|\{\w+\})", lambda m: rf"\g<{m[1].strip('{}')}>",
                         parts[1].text.replace("\\", "\\\\") if len(parts) > 1 else "")  # fmt: skip
            return Val((pattern.sub(new, subject.text),), subject.origin)
        except (re.error, IndexError):
            return Val.unknown(subject.origin)

    def compare(self, name: str, left: Any, right: Any, exact: bool) -> Any:
        a, b = _number(left), _number(right)
        if name in ("-eq", "-ne", "-gt", "-lt", "-ge", "-le") and None not in (a, b):
            return {"-eq": a == b, "-ne": a != b, "-gt": a > b, "-lt": a < b,
                    "-ge": a >= b, "-le": a <= b}[name]  # fmt: skip
        if left is None or right is None:
            if isinstance(left, Val) or isinstance(right, Val):
                other = left if right is None else right
                if isinstance(other, Val) and not other.is_known:
                    return _UNKNOWN
            same = left is right
            return {"-eq": same, "-ne": not same}.get(name, _UNKNOWN)
        x, y = _val(left), _val(right)
        if not x.is_known or not y.is_known or len(x.options) > 1 or len(y.options) > 1:
            if name.endswith(("match", "like")) and _never(name.endswith("like"), x, y):
                return name.startswith("-not")
            return _UNKNOWN
        s, t = (x.text, y.text) if exact else (x.text.lower(), y.text.lower())
        if name in ("-eq", "-ne"):
            return (s == t) == (name == "-eq")
        if name in ("-match", "-notmatch"):
            try:
                found = re.search(_regex(y.text), x.text, 0 if exact else re.IGNORECASE)
            except re.error:
                return _UNKNOWN
            if found:
                groups = {str(i): known(found[i] or "") for i in range(len(found.groups()) + 1)}
                groups |= {k.lower(): known(v or "") for k, v in found.groupdict().items()}
                self.set("matches", groups)
            return bool(found) == (name == "-match")
        if name in ("-like", "-notlike"):
            return bool(re.fullmatch(_stars(t), s, re.DOTALL)) == (name == "-like")
        if name in ("-contains", "-in", "-notcontains", "-notin"):
            group, item = (left, y) if "contains" in name else (right, x)
            inside = any(_val(v).text.lower() == item.text.lower() for v in _list(group))
            return inside != ("not" in name)
        return _UNKNOWN

    def arithmetic(self, operator: str, left: Any, right: Any) -> Any:
        if operator == "+":
            if isinstance(left, list):
                return left + _list(right)
            if isinstance(left, bytes) and isinstance(right, (bytes, list)):
                return left + (right if isinstance(right, bytes) else b"")
            if isinstance(left, dict) and isinstance(right, dict):
                return left | right
            if isinstance(left, (Val, Obj)) or (left is None and isinstance(right, Val)):
                return join(_val(left), _val(right))
        if operator == "*" and isinstance(left, Val) and left.is_known:
            count = _number(right)
            return known(left.text * max(0, min(int(count), 10_000))) if count is not None else _UNKNOWN
        a, b = _number(left), _number(right)
        if a is None or b is None:
            return _UNKNOWN
        try:
            if operator in ("+", "-", "*"):
                return {"+": a + b, "-": a - b, "*": a * b}[operator]
            if operator == "/":
                return a // b if a % b == 0 else a / b
            if operator == "%":
                return a % b
            x, y = int(a), int(b)
            if operator == "-shl":
                return x << min(y, 64)
            return {"-bxor": x ^ y, "-band": x & y, "-bor": x | y, "-shr": x >> max(0, y)}[operator]
        except (ZeroDivisionError, KeyError, OverflowError, ValueError):
            return _UNKNOWN

    def glue(self, value: Any, separator: Val) -> Val:
        items = _list(value)
        parts = [part for item in items for part in (_val(item), separator)][:-1]
        merged = join(*parts) if parts else known("")
        if len(items) > 1 and merged.is_known and len(merged.text) >= 200:
            self.world.blobs.append((merged.text, 1))
        return merged

    @staticmethod
    def format(template: Val, items: list[Any]) -> Val:
        if not template.is_known:
            return template
        parts: list[Val] = []
        for piece in re.split(r"(\{\{|\}\}|\{\d+[^}]*\})", template.text):
            spec = re.fullmatch(r"\{(\d+)[^}]*\}", piece)
            if spec:
                index = int(spec[1])
                parts.append(_val(items[index]) if index < len(items) else _UNKNOWN)
            elif piece:
                parts.append(known(piece[:1] if piece in ("{{", "}}") else piece))
        return join(*parts) if parts else known("")

    def n_cast_expression(self, node: Node) -> Any:
        kids = [kid for kid in self.kids(node) if kid.is_named]
        return self.cast(self.source(kids[0]), self.ev(kids[-1]))

    def cast(self, name: str, value: Any) -> Any:
        name = re.sub(r"^\s*\[(.*)\]\s*$", r"\1", name).lower().removeprefix("system.").replace(" ", "")
        if name.endswith("[]"):
            name = name[:-2]
            if name == "char":
                if isinstance(value, Val) and value.is_known:
                    return [known(c) for c in value.text]
                return [self.cast("char", item) for item in _list(value)]
            if name == "byte" and not isinstance(value, bytes):
                numbers = [_number(item) for item in _list(value)]
                if all(isinstance(n, int) and 0 <= n < 256 for n in numbers):
                    return bytes(numbers)
                return _UNKNOWN
            return value if isinstance(value, (list, bytes)) else [value]
        if name == "char":
            number = _number(value) if not isinstance(value, Val) else None
            return known(chr(int(number))) if number is not None and 0 <= number < 0x110000 else value
        if name in ("int", "long", "int32", "int64", "uint32", "uint64", "byte", "uint16"):
            number = _number(value)
            return _UNKNOWN if number is None else round(number)
        if name == "string":
            return _val(value)
        if name == "scriptblock":
            return Block(None, code=_val(value)) if not isinstance(value, Block) else value
        if name in ("bool", "switch"):
            truth = _truth(value)
            return _UNKNOWN if truth is None else truth
        if name == "xml":
            page = _json(value)
            return _UNKNOWN if page is None else page
        return value

    def n_element_access(self, node: Node) -> Any:
        kids = [kid for kid in self.kids(node) if kid.is_named]
        owner, index = self.ev(kids[0]), self.ev(kids[-1])
        if isinstance(owner, dict):
            key = _val(index)
            return owner.get(key.text.lower()) if key.is_known else _UNKNOWN
        if isinstance(owner, Val):
            owner = [known(c) for c in owner.text] if owner.is_known else None
        if isinstance(owner, bytes):
            owner = list(owner)
        if not isinstance(owner, list):
            return _UNKNOWN
        places = [_number(item) for item in _list(index)]
        if any(not isinstance(place, int) for place in places):
            return union(*[_val(item) for item in owner]) if owner else _UNKNOWN
        found = [owner[place] for place in places if -len(owner) <= place < len(owner)]
        return found if isinstance(index, list) else (found[0] if found else None)

    def member(self, node: Node) -> Val:
        node = self.core(node)
        if node.type in ("simple_name", "member_name"):
            return known(self.source(node))
        return _val(self.ev(node))

    def n_member_access(self, node: Node) -> Any:
        kids = [kid for kid in self.kids(node) if kid.is_named and kid.type != "ERROR"]
        owner = self.ev(kids[0])
        return self.property(owner, self.member(kids[-1]).text.lower())

    def property(self, owner: Any, name: str) -> Any:
        if isinstance(owner, dict):
            if name in owner:
                return owner[name]
            return {"keys": [known(k) for k in owner], "count": len(owner),
                    "values": list(owner.values())}.get(name)  # fmt: skip
        if name in ("length", "count") and isinstance(owner, (list, bytes, Val)):
            if isinstance(owner, Val):
                return len(owner.text) if owner.is_known else _UNKNOWN
            return len(owner)
        if isinstance(owner, list):
            return [self.property(item, name) for item in owner]
        if isinstance(owner, Obj):
            if owner.kind == "type":
                full = f"{owner.props['name']}::{name}"
                return _COMPUTER.get(full.rsplit(".", 1)[-1]) or Obj("static", {"name": full})
            if owner.kind == "executioncontext":
                return Obj(name)
            return owner.props.get(name, _UNKNOWN)
        if name in ("content", "result", "outerxml", "innertext", "fullname", "rawcontent", "path"):
            return owner
        data = _json(owner)
        if data is not None:
            return self.property(data, name)
        lost = isinstance(owner, Val) and not owner.is_known
        return Val.unknown(owner.origin) if lost else _UNKNOWN

    # Calls

    def arguments(self, node: Node) -> list[Any]:
        out: list[Any] = []
        for child in self.kids(node):
            if not child.is_named:
                continue
            if child.type == "argument_expression_list":
                out += self.arguments(child)
            else:
                out.append(self.ev(child))
        return out

    def n_invokation_expression(self, node: Node) -> Any:
        kids = [kid for kid in self.kids(node) if kid.is_named and kid.type != "ERROR"]
        last = kids[-1]
        args = self.arguments(last) if last.type == "argument_list" else []
        return self.invoke(kids[0], kids[1] if len(kids) > 1 else None, args, self.line(node))

    def invoke(self, target: Node, member: Node | None, args: list[Any], line: int) -> Any:
        owner = self.ev(target)
        name = self.member(member).text.lower() if member is not None else ""
        if isinstance(owner, Obj) and owner.kind == "type":
            return self.static(owner.props["name"], name, args, line)
        return self.method(owner, name, args, line)

    def static(self, kind: str, name: str, args: list[Any], line: int) -> Any:
        texts = [_val(arg) for arg in args]
        first = texts[0] if texts else _UNKNOWN
        short = kind.rsplit(".", 1)[-1]
        if name == "new":
            return self.create(kind, args, line)
        if name in ("getproperty", "getfield") and args:
            return Obj("member", {"value": self.property(Obj("type", {"name": kind}), first.text.lower())})
        if short == "convert":
            if name == "frombase64string":
                return self._from_base64(first)
            if name == "tobase64string":
                data = bytes(args[0]) if args and isinstance(args[0], (bytes, bytearray)) else None
                if data is None:
                    return _UNKNOWN
                encoded = base64.b64encode(data).decode()
                self.world.encoded_here.add(encoded)
                return known(encoded)
            if name.startswith("to") and len(args) == 2:
                try:
                    return int(first.text, int(_number(args[1]) or 10))
                except ValueError:
                    return _UNKNOWN
            if name in ("tochar", "toint32", "toint64", "tobyte", "tostring"):
                target = {"tochar": "char", "tostring": "string"}.get(name, "int")
                return self.cast(target, args[0] if args else None)
        if short == "string":
            if name == "join" and args:
                return self.glue(args[1] if len(args) == 2 else args[1:], first)
            if name == "format":
                items = args[1] if len(args) == 2 and isinstance(args[1], list) else args[1:]
                return self.format(first, items)
            if name == "concat":
                return join(*[_val(p) for arg in args for p in _list(arg)] or [known("")])
            if name.startswith("isnullor"):
                return not first.text.strip() if first.is_known else _UNKNOWN
        if short == "path":
            if name == "combine":
                return self.path_join(texts)
            if name in ("gettemppath", "gettempfilename", "getrandomfilename"):
                temp = self.world.profile.variables.get("temp", "/tmp")
                return known({"gettemppath": temp + "\\", "gettempfilename": temp + "\\tmp1.tmp"}
                             .get(name, "random.tmp"))  # fmt: skip
            if name.startswith("getfilename"):
                return known(first.text.replace("\\", "/").rsplit("/", 1)[-1])
        if short == "environment":
            if name == "getenvironmentvariable":
                return self.get("env:" + first.text)
            if name == "getfolderpath":
                folders = {"applicationdata": "appdata", "localapplicationdata": "localappdata",
                           "userprofile": "userprofile", "commonapplicationdata": "programdata",
                           "programfiles": "programfiles", "windows": "windir"}  # fmt: skip
                folder = folders.get(first.text.lower())
                if folder:
                    return self.get("env:" + folder)
                return known(rf"C:\Users\user\{first.text}")
            if name == "expandenvironmentvariables":
                return known(re.sub(r"%([^%]+)%",
                                    lambda m: self.environment.get(m[1].lower(), HOLE), first.text))  # fmt: skip
            return _UNKNOWN
        if short == "scriptblock" and name == "create":
            return Block(None, code=first)
        if short in ("file", "directory"):
            return self._file_call(name, args, texts, line)
        if short == "process" and name == "start":
            return self.start(first, frozenset(), line, texts[1:])
        if short == "assembly" and name == "loadwithpartialname":
            return Obj("assembly")
        if short == "assembly" and name in ("load", "loadfrom", "loadfile", "unsafeloadfrom"):
            if first.origin and name == "load":
                self.world.act("runs_in_memory", line, first.origin)
                self.world.emit("execute", line, url=first.origin)
            else:
                self.world.act("memory_program", line, "")
            return Obj("assembly")
        if short == "regex" and name == "replace" and len(args) >= 3:
            return self._regex_operator("-replace", args[0], args[1:3])
        if short == "regex" and name == "unescape":
            return first
        if short in ("uri", "webutility", "httputility") and name.startswith(("unescape", "urldecode")):
            return Val(tuple(unquote(option) for option in first.options))
        if short == "uri" and name in ("escapeuristring", "escapedatastring"):
            safe = "-_.~" if name == "escapedatastring" else ";/?:@&=+$,-_.!~*'()#[]" + HOLE
            return Val(tuple(quote(option, safe=safe) for option in first.options))
        if short == "array" and name == "reverse" and args and isinstance(args[0], list):
            args[0].reverse()
            return None
        if short == "marshal" and name.startswith("ptrtostring"):
            return first
        return _UNKNOWN

    def _file_call(self, name: str, args: list[Any], texts: list[Val], line: int) -> Any:
        if name.startswith("write") and len(args) > 1:
            self.save_text(texts[0], texts[1], line)
        elif name.startswith("read") and texts:
            return self.world.content(texts[0])
        elif name in ("move", "copy") and len(texts) > 1:
            self.world.move(texts[0], texts[1])
        elif name == "exists":
            return _UNKNOWN
        return None

    def save_text(self, path: Val, content: Val, line: int) -> None:
        self.world.write(path, content, line)
        check_startup_folder(self.world, path.text, line)

    @staticmethod
    def _from_base64(text: Val) -> Any:
        if not text.is_known:
            return Val.unknown(text.origin)
        packed = "".join(text.text.split())
        try:
            return base64.b64decode(packed + "=" * (-len(packed) % 4))
        except (binascii.Error, ValueError):
            return _UNKNOWN

    def create(self, kind: str, args: list[Any], line: int) -> Any:
        kind = kind.lower().removeprefix("system.")
        first = args[0] if args else None
        if kind == "string":
            if isinstance(first, list):
                return self.glue(first, known(""))
            count = _number(args[1]) if len(args) > 1 else None
            return known(_val(first).text * int(count)) if count is not None else _val(first)
        if kind == "uri":
            return join(*[_val(arg) for arg in args]) if args else _UNKNOWN
        if kind.endswith("[]") or kind.endswith("["):
            return _UNKNOWN
        if kind in ("collections.arraylist", "collections.generic.list[string]"):
            return []
        if kind.endswith(("memorystream", "gzipstream", "deflatestream", "streamreader")):
            return Obj(kind.rsplit(".", 1)[-1], {"content": self._stream(kind, first)})
        props: dict[str, Any] = {}
        if kind.endswith("processstartinfo") and args:
            props["filename"] = first
        return Obj(kind.rsplit(".", 1)[-1], props)

    def _stream(self, kind: str, source: Any) -> Any:
        """What can be read at the end of a chain of streams: bytes, unpacked, then text."""
        while isinstance(source, list) and len(source) == 1:
            source = source[0]
        data = source.props.get("content") if isinstance(source, Obj) else source
        if isinstance(data, list):
            numbers = [_number(item) for item in data]
            data = bytes(numbers) if all(isinstance(n, int) and 0 <= n < 256 for n in numbers) else _UNKNOWN
        if kind.endswith(("gzipstream", "deflatestream")):
            data = inflate(data) if isinstance(data, bytes) else data
        if kind.endswith("streamreader") and isinstance(data, bytes):
            return self._decode("utf8", data)
        return _UNKNOWN if data is None else data

    def method(self, owner: Any, name: str, args: list[Any], line: int) -> Any:
        texts = [_val(arg) for arg in args]
        first = texts[0] if texts else _UNKNOWN
        if name in ("downloadstring", "downloadstringtaskasync", "getstringasync", "openread",
                    "downloaddata", "downloaddatataskasync", "getbytearrayasync", "getasync",
                    "getstreamasync"):  # fmt: skip
            return self.world.read(first, line)
        if name.startswith("downloadfile") and len(texts) > 1:
            self.world.save(first, texts[1], line)
            return None
        if name.startswith(("uploadstring", "uploaddata", "uploadfile", "uploadvalues", "postasync")):
            self.world.emit("upload", line, url=first.text)
            return _UNKNOWN
        if name in ("invokescript", "newscriptblock"):
            if name == "invokescript":
                self.run_code(first, line)
                return _UNKNOWN
            return Block(None, code=first)
        if name == "copyfromscreen":
            self.world.act("takes_screenshot", line)
            return None
        if name in ("getawaiter", "getresult", "readtoend", "getresponse", "getresponsestream",
                    "readasstringasync", "readasbytearrayasync", "wait", "clone"):  # fmt: skip
            return _val(owner) if isinstance(owner, Obj) else owner
        if isinstance(owner, Block):
            if name.startswith("invoke"):
                return self.call_block(owner, args, None, line)
            return owner if name in ("getnewclosure", "tostring") else _UNKNOWN
        if isinstance(owner, Obj):
            return self._object_method(owner, name, args, line)
        if isinstance(owner, list):
            if name in ("add", "addrange"):
                owner += _list(args[0]) if name == "addrange" and args else args
                return None
            return union(*[_val(self.method(item, name, args, line)) for item in owner]) if owner else None
        if isinstance(owner, dict):
            if name == "add" and len(args) > 1:
                owner[first.text.lower()] = args[1]
                return None
            if name in ("containskey", "contains"):
                return first.text.lower() in owner if first.is_known else _UNKNOWN
            return _UNKNOWN
        return self.text_method(_val(owner), name, args)

    def _object_method(self, owner: Obj, name: str, args: list[Any], line: int) -> Any:
        static = owner.props.get("name", "")
        if owner.kind == "assembly" and name == "gettype" and args:
            return Obj("type", {"name": _val(args[0]).text.lower().removeprefix("system.")})
        if owner.kind == "member" and name == "getvalue":
            return owner.props["value"]
        if (owner.kind == "static" and "encoding::" in static) or owner.kind.endswith("encoding"):
            if name == "getstring" and args:
                return self._decode(static or owner.kind, args[0])
            if name == "getbytes" and args and _val(args[0]).is_known:
                wide = "unicode" in static
                return _val(args[0]).text.encode("utf-16-le" if wide else "utf-8", "replace")
            return _UNKNOWN
        if owner.kind == "webrequest" or name == "getresponse":
            return owner
        if name == "toarray":
            return owner.props.get("content", _UNKNOWN)
        if name == "copyto" and args and isinstance(args[0], Obj):
            args[0].props["content"] = owner.props.get("content", _UNKNOWN)
            return None
        if name == "write" and owner.kind == "memorystream" and args:
            owner.props["content"] = self._stream("memorystream", args[0])
            return None
        if owner.kind == "process" and name == "start":
            info = owner.props.get("startinfo", owner)
            if isinstance(info, Obj):
                return self.start(_val(info.props.get("filename")), frozenset(), line, [])
        if name in ("shellexecute", "run", "exec") and args:
            return self.start(_val(args[0]), frozenset(), line, [_val(a) for a in args[1:2]])
        if owner.kind == "stringbuilder" or name == "append":
            old = owner.props.get("content", known(""))
            owner.props["content"] = join(old, *[_val(arg) for arg in args])
            return owner
        if name == "tostring":
            return _val(owner)
        return _UNKNOWN

    @staticmethod
    def _decode(kind: str, data: Any) -> Val:
        if isinstance(data, list):
            numbers = [_number(item) for item in data]
            data = bytes(numbers) if all(isinstance(n, int) and 0 <= n < 256 for n in numbers) else None
        if isinstance(data, Val):
            return data
        if not isinstance(data, bytes):
            return _UNKNOWN
        wide = "unicode" in kind and "big" not in kind
        text = data.decode("utf-16-le" if wide else "utf-8", "replace")
        if "\ufffd" in text:
            text = readable(data) or text
        return known(text)

    def text_method(self, owner: Val, name: str, args: list[Any]) -> Any:
        texts = [_val(arg) for arg in args]
        if not owner.is_known or any(not text.is_known for text in texts):
            if name.startswith("trim") or name == "tostring":
                return owner
            return _UNKNOWN if owner.is_known else Val.unknown(owner.origin)
        words = [text.text for text in texts]
        numbers = [_number(arg) for arg in args]

        def each(change: Any) -> Val:
            return Val(tuple(dict.fromkeys(change(option) for option in owner.options)), owner.origin)

        try:
            if name.startswith("trim"):
                chars = "".join(words) or None
                strip = {"trim": str.strip, "trimstart": str.lstrip, "trimend": str.rstrip}[name]
                return each(lambda o: strip(o, chars))
            if name == "replace":
                return each(lambda o: o.replace(words[0], words[1]) if words[0] else o)
            if name.startswith("tolower"):
                return each(str.lower)
            if name.startswith("toupper"):
                return each(str.upper)
            if name == "tostring":
                return owner
            if name == "substring":
                end = numbers[0] + numbers[1] if len(numbers) > 1 else None
                return each(lambda o: o[numbers[0] : end])
            if name == "split":
                separators = [w for w in words if w] or [" "]
                pattern = "|".join(re.escape(c) for w in separators for c in (w if len(w) < 4 else [w]))
                return [known(part) for part in re.split(pattern, owner.text)]
            if name == "tochararray":
                return [known(c) for c in owner.text]
            if name in ("startswith", "endswith", "contains", "equals"):
                a, b = owner.text, words[0]
                return {"startswith": a.startswith(b), "endswith": a.endswith(b),
                        "contains": b in a, "equals": a == b}[name]  # fmt: skip
            if name in ("indexof", "lastindexof"):
                return owner.text.find(words[0]) if name == "indexof" else owner.text.rfind(words[0])
            if name == "insert":
                return each(lambda o: o[: numbers[0]] + words[1] + o[numbers[0] :])
            if name == "remove":
                end = numbers[0] + numbers[1] if len(numbers) > 1 else 10**9
                return each(lambda o: o[: numbers[0]] + o[end:])
            if name in ("padleft", "padright"):
                fill = words[1] if len(words) > 1 else " "
                pad = str.rjust if name == "padleft" else str.ljust
                return each(lambda o: pad(o, numbers[0], fill))
        except (KeyError, IndexError, TypeError):
            pass
        return _UNKNOWN

    # Choices and loops

    def _walk(self, node: Node | None) -> list[Any]:
        return self.block(node) if node is not None else []

    def _skip(self, node: Node | None) -> None:
        if node is not None and node.id not in self.reached:
            self.skipped.setdefault(node.id, (node, [dict(scope) for scope in self.scopes]))

    def fork(self, choices: list[Node | None]) -> Any:
        """The outcome is unknown: read every side, then keep all the possible values."""
        before = self.scopes
        ends: list[list[dict[str, Any]]] = []
        value: Any = None
        left: list[list[dict[str, Any]]] = []  # what a loop knows when it stops here
        flow: _Flow | None = None
        for choice in choices:
            self.scopes = [{name: _copy(value) for name, value in scope.items()} for scope in before]
            try:
                with self.world.maybe():
                    value = self._either(value, self._single(self._walk(choice)))
                ends.append(self.scopes)
            except _Flow as stop:
                if stop.kind in ("break", "continue"):
                    left.append(self.scopes)
                if stop.kind == "return" and flow is not None and flow.kind == "return":
                    stop.value = self._either(flow.value, stop.value)
                if flow is None or flow.kind != "return":
                    flow = stop
        if not ends:
            self.scopes = before
            raise flow or _Flow("exit")
        if flow is not None and flow.kind == "return" and self.returns:
            self.returns[-1].append(flow.value)
            self.world.marks |= {"maybe"}  # until the end of the function
        ends += left
        merged = ends[0]
        for other in ends[1:]:
            for mine, theirs in zip(merged, other, strict=True):
                for name, other_value in theirs.items():
                    if name not in mine:
                        mine[name] = other_value
                    elif mine[name] is not other_value and mine[name] != other_value:
                        mine[name] = self._either(mine[name], other_value)
        self.scopes = merged
        return value

    @staticmethod
    def _either(a: Any, b: Any) -> Any:
        if a is None or b is None:
            return b if a is None else a
        simple = (Val, int, float, bool, str)
        if isinstance(a, simple) and isinstance(b, simple):
            return union(_val(a), _val(b))
        return b if a is None or isinstance(a, Val) else a

    @staticmethod
    def _single(out: list[Any]) -> Any:
        if len(out) > 1:
            out = [item for item in out if item != _UNKNOWN] or out[:1]
        return None if not out else out[0] if len(out) == 1 else out

    def n_if_statement(self, node: Node) -> Any:
        pairs: list[tuple[Node | None, Node]] = []
        condition: Node | None = None
        for child in self.kids(node):
            if child.type == "statement_block":
                pairs.append((condition, child))
            elif child.type == "elseif_clauses":
                for clause in self.kids(child):
                    parts = [kid for kid in self.kids(clause) if kid.is_named]
                    if len(parts) >= 2:
                        pairs.append((parts[0], parts[-1]))
            elif child.type == "else_clause":
                pairs.append((None, next(k for k in self.kids(child) if k.type == "statement_block")))
            elif child.is_named:
                condition = child
        maybe: list[Node | None] = []
        for index, (test, body) in enumerate(pairs):
            truth = True if test is None else _truth(self.value(test))
            if truth is False:
                self._skip(body)
                continue
            if truth and not maybe:
                for _, other in pairs[index + 1 :]:
                    self._skip(other)
                return self._single(self._walk(body))
            maybe.append(body)
            if truth:
                for _, other in pairs[index + 1 :]:
                    self._skip(other)
                return self.fork(maybe)
        return self.fork([*maybe, None]) if maybe else None

    def _loop(self, body: Node | None, condition: Any, after: Any = None) -> Any:
        out: list[Any] = []
        for _ in range(MAX_TURNS):
            truth = condition()
            if truth is False:
                self._skip(body)
                break
            try:
                if truth is None:
                    value = self.fork([body, None])
                    out += _list(value)
                    break
                out += self._walk(body)
            except _Flow as flow:
                if flow.kind == "break":
                    break
                if flow.kind != "continue":
                    raise
            if after:
                after()
        return self._single(out)

    def _body(self, node: Node) -> Node | None:
        return next((kid for kid in self.kids(node) if kid.type == "statement_block"), None)

    def n_while_statement(self, node: Node) -> Any:
        condition = node.child_by_field_name("condition")
        return self._loop(self._body(node), lambda: _truth(self.value(condition)))

    def n_do_statement(self, node: Node) -> Any:
        condition = node.child_by_field_name("condition")
        until = any(kid.type == "until" for kid in node.children)
        first = [True]

        def test() -> bool | None:
            if first:
                first.clear()
                return True
            truth = _truth(self.ev(condition)) if condition else False
            return None if truth is None else truth != until

        def bounded() -> bool | None:
            truth = test()
            return False if truth is None else truth

        return self._loop(self._body(node), bounded)

    def n_for_statement(self, node: Node) -> Any:
        fields = {name: node.child_by_field_name(name)
                  for name in ("for_initializer", "for_condition", "for_iterator")}  # fmt: skip
        if fields["for_initializer"]:
            self.ev(fields["for_initializer"])
        test, step = fields["for_condition"], fields["for_iterator"]
        return self._loop(
            self._body(node),
            lambda: _truth(self.ev(test)) if test else True,
            lambda: self.ev(step) if step else None,
        )

    def n_foreach_statement(self, node: Node) -> Any:
        parts = [kid for kid in self.kids(node) if kid.is_named and kid.type != "statement_block"]
        body = self._body(node)
        if len(parts) < 2 or body is None:
            return None
        items = _list(self.ev(parts[-1]))
        out: list[Any] = []
        if not items:
            self._skip(body)
        for item in items[:MAX_TURNS]:
            self.assign(parts[0], item)
            try:
                out += self._walk(body)
            except _Flow as flow:
                if flow.kind == "break":
                    break
                if flow.kind != "continue":
                    raise
        return self._single(out)

    def n_switch_statement(self, node: Node) -> Any:
        subject = next((k for k in self.kids(node) if k.type == "switch_condition"), None)
        options = " ".join(
            self.source(k).lower() for k in self.kids(node) if k.type.startswith("switch_param")
        )
        bodies = self._find_all(node, "statement_block")
        value = self.ev(subject) if subject is not None else _UNKNOWN
        value = _val(value[0] if isinstance(value, list) and value else value)
        maybe: list[Node | None] = []
        sure = matched = False
        previous = bodies[0].start_byte if bodies else 0
        text = self.text.encode("utf-8", "replace")
        after = subject.end_byte if subject is not None else 0
        for index, body in enumerate(bodies):
            start = after if index == 0 else previous
            condition = text[start : body.start_byte].decode("utf-8", "replace").strip(" \t\r\n;(){")
            previous = body.end_byte
            truth = self._case(value, condition, options)
            if condition.lower() == "default":
                truth = None if maybe else not matched
            elif not condition:  # the condition is itself a block: { $_ -gt 1 } { ... }
                truth = None
            if truth is False or sure:
                self._skip(body)
                continue
            if truth and not maybe:
                matched = True
                try:
                    out = self._walk(body)
                except _Flow as flow:
                    if flow.kind != "break":
                        raise
                    sure = True
                    continue
                if out:
                    for other in bodies[index + 1 :]:
                        self._skip(other)
                    return self._single(out)
                continue
            maybe.append(body)
        if maybe:
            return self.fork([*maybe, None])
        return None

    @staticmethod
    def _case(value: Val, condition: str, options: str) -> bool | None:
        wanted = condition.strip("\"'")
        if not value.is_known or len(value.options) > 1 or "$" in wanted:
            return None
        text = value.text.lower()
        if "wildcard" in options:
            pattern = re.escape(wanted.lower()).replace(r"\*", ".*").replace(r"\?", ".")
            return bool(re.fullmatch(pattern, text, re.DOTALL))
        if "regex" in options:
            try:
                return bool(re.search(_regex(wanted), value.text, re.IGNORECASE))
            except re.error:
                return None
        return text == wanted.lower()

    def _find_all(self, node: Node, kind: str) -> list[Node]:
        out = []
        for child in self.kids(node):
            out += [child] if child.type == kind else self._find_all(child, kind)
        return out

    def n_try_statement(self, node: Node) -> Any:
        out: list[Any] = []
        flow: _Flow | None = None
        for child in self.kids(node):
            if child.type == "statement_block":
                try:
                    out += self._walk(child)
                except _Flow as stop:
                    if stop.kind == "throw":
                        continue
                    flow = stop
            elif child.type == "catch_clause":
                self._skip(self._body(child))
            elif child.type == "finally_clause":
                self._walk(self._body(child))
        if flow:
            raise flow
        return self._single(out)

    def n_flow_control_statement(self, node: Node) -> None:
        kids = self.kids(node)
        word = self.source(node).split(None, 1)[0].lower().rstrip(";")
        value = self.ev(kids[-1]) if len(kids) > 1 else None
        raise _Flow(word if word in ("return", "break", "continue", "throw") else "exit", value)

    # Functions and blocks

    def parameters(self, node: Node) -> list[tuple[str, Node | None, bool]]:
        found = []
        for child in self.kids(node):
            if child.type in ("param_block", "function_parameter_declaration", "parameter_list",
                              "script_block", "script_block_body"):  # fmt: skip
                found += self.parameters(child)
            elif child.type == "script_parameter":
                name = next((k for k in self.kids(child) if k.type == "variable"), None)
                default = next((k for k in self.kids(child)
                                if k.type == "script_parameter_default"), None)  # fmt: skip
                switch = "[switch]" in self.source(child).lower().replace(" ", "")
                if name is not None:
                    found.append((self.source(name).lstrip("$").lower(), default, switch))
        return found

    def n_function_statement(self, node: Node) -> None:
        name = next((k for k in self.kids(node) if k.type == "function_name"), None)
        if name is not None:
            key = self.source(name).lower().rsplit(":", 1)[-1]
            self.functions[key] = Block(node, self.parameters(node))
            self.called.discard(key)

    def n_class_statement(self, node: Node) -> None:
        for body in self._find_all(node, "script_block"):
            self._skip(body)

    def call(self, name: str, args: list[tuple[str, Any]], pipe: Any) -> Any:
        self.called.add(name)
        return self.call_block(self.functions[name], args, pipe, 0)

    def call_block(self, block: Block, args: list[Any], pipe: Any, line: int) -> Any:
        if block.code is not None:
            self.run_code(block.code, line)
            return _UNKNOWN
        if len(self.active) >= MAX_CALLS or self.active.count(block.node.id) >= 2:
            return _UNKNOWN
        pairs = [arg if isinstance(arg, tuple) else ("", arg) for arg in args]
        scope = self._bind(block, pairs)
        scope["_"] = scope["input"] = pipe if pipe is not None else scope.get("_", _UNKNOWN)
        self.scopes.append(scope)
        self.returns.append([])
        self.active.append(block.node.id)
        marks = self.world.marks
        result: Any = None
        try:
            bodies = [k for k in self.kids(block.node) if k.is_named and k.type not in
                      ("function_name", "function_parameter_declaration", "param_block")]  # fmt: skip
            out: list[Any] = []
            for body in bodies:
                out += self.block(body) if body.type.startswith("script_block") else self._outputs(body)
            result = self._single(out)
        except _Flow as flow:
            if flow.kind in ("exit", "throw") and not self.returns[-1]:
                raise
            result = flow.value if flow.kind not in ("exit", "throw") else None
        finally:
            self.world.marks = marks
            self.scopes.pop()
            self.active.pop()
            earlier = self.returns.pop()
        for value in reversed(earlier):
            result = self._either(value, result)
        return result

    def _bind(self, block: Block, pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        scope: dict[str, Any] = {}
        names = [name for name, _, _ in block.params]
        switches = {name for name, _, switch in block.params if switch}
        free: list[Any] = []
        waiting = ""
        for option, value in pairs:
            if option:
                match = next((n for n in names if n == option), None) or next(
                    (n for n in names if n.startswith(option)), None)  # fmt: skip
                waiting = ""
                if match and (match in switches or value is not None):
                    scope[match] = True if value is None else value
                elif match:
                    waiting = match
            elif waiting:
                scope[waiting], waiting = value, ""
            else:
                free.append(value)
        for name in names:
            if name not in scope and name not in switches and free:
                scope[name] = free.pop(0)
        scope["args"] = free
        # A parameter that nobody gives is empty. In code that nobody calls, it is unknown.
        absent = _UNKNOWN if free or waiting or "elsewhere" in self.world.marks else None
        for name, default, switch in block.params:
            if name not in scope:
                self.scopes.append(scope)
                scope[name] = self.ev(default) if default else (False if switch else absent)
                self.scopes.pop()
        return scope

    # Commands

    def n_pipeline(self, node: Node) -> Any:
        value = None
        for child in self.kids(node):
            if child.is_named and child.type != "pipeline_chain_tail":
                value = self.ev(child)
        return value

    def n_pipeline_chain(self, node: Node) -> Any:
        value: Any = None
        first = True
        outer = self.pipe
        try:
            for child in self.kids(node):
                if not child.is_named:
                    continue
                self.pipe = None if first else value if value is not None else _UNKNOWN
                value = self.ev(child)
                first = False
        finally:
            self.pipe = outer
        return value

    def n_command(self, node: Node) -> Any:
        name = node.child_by_field_name("command_name")
        elements = node.child_by_field_name("command_elements")
        if name is None:
            return None
        return self.run_command(node, name, self.kids(elements) if elements else [])

    def _command_args(self, elements: list[Node]) -> list[tuple[str, Any]]:
        out: list[tuple[str, Any]] = []
        previous: Node | None = None
        for element in elements:
            if element.type == "command_parameter":
                out.append((self.source(element).rstrip(":").lower(), None))
                glued = self.source(element).endswith(":")
                previous = None if not glued else element
                continue
            if element.type in ("redirection", "merging_redirection_operator", "redirections"):
                continue
            text = self.source(element)
            if text.startswith("@") and element.type != "ERROR" and re.fullmatch(r"@\w+", text):
                splat = self.get(text[1:])
                if isinstance(splat, dict):
                    out += [("-" + key, item) for key, item in splat.items()]
                else:
                    out += [("", item) for item in _list(splat)]
                continue
            if element.type == ":":
                continue
            if (
                element.type == "argument_list"
                and previous is not None
                and element.start_byte == previous.end_byte
            ):
                given = self.arguments(element)
                before = self.core(previous)
                if before.type == "member_access" and out:  # iex $web.DownloadString($u)
                    owner = [kid for kid in self.kids(before) if kid.is_named and kid.type != "ERROR"]
                    out[-1] = out[-1][0], self.invoke(owner[0], owner[-1], given, self.line(element))
                    continue
                if before.type == "generic_token" and not self.source(previous).endswith("$"):
                    out.append(("", given[0] if len(given) == 1 else given))  # New-Object Some.Type($a, $b)
                    previous = element
                    continue
            broken = element.type == "ERROR" or (element.has_error and text.startswith("$"))
            value = self.bare(text) if broken else self.ev(element)
            touching = previous is not None and element.start_byte == previous.end_byte
            if touching and out and out[-1][1] is not None and not isinstance(value, Block):
                before = _val(out[-1][1])
                if text.startswith("(") and before.text.endswith("$"):
                    before = Val(tuple(option[:-1] for option in before.options))
                out[-1] = (out[-1][0], join(before, _val(value)))
            else:
                out.append(("", value))
            previous = element
        return out

    def run_command(self, node: Node, name_node: Node, elements: list[Node]) -> Any:
        line, pipe = self.line(node), self.pipe
        self.pipe = None
        raw = self.source(name_node)
        inner = self.core(name_node)
        if name_node.type == "command_name" or inner.type == "command_name":
            target: Any = self.bare(raw)
        elif inner.type in ("path_command_name", "path_command_name_token"):
            target = self.bare(raw)
        else:
            target = self.ev(inner)
        args = self._command_args(elements)
        if isinstance(target, list) and len(target) == 1:
            target = target[0]
        if isinstance(target, Block):
            return self.call_block(target, args, pipe, line)
        if isinstance(target, Obj) and target.kind == "command":
            target = target.props["name"]
        name = _val(target)
        if not name.is_known and base_name(name.text) not in ARCHIVERS:
            if not self.world.execute_path(name, line):
                self.world.gap("unknown_program", line, name.text)
            return _UNKNOWN
        plain = name.text.strip()
        built = inner.type not in ("command_name", "path_command_name", "variable",
                                   "expandable_string_literal", "verbatim_string_characters",
                                   "member_access")  # fmt: skip
        tricky = "`" in raw or (built and "/" not in plain and "\\" not in plain)
        return self.dispatch(plain, args, pipe, line, tricky)

    def dispatch(self, name: str, args: list[tuple[str, Any]], pipe: Any, line: int,
                 tricky: bool = False) -> Any:  # fmt: skip
        key = name.lower()
        key = key.rsplit("\\", 1)[-1] if re.fullmatch(r"[\w.]+\\[\w-]+", key) else key
        if key in self.functions:
            return self.call(key, args, pipe)
        key = self.aliases.get(key, key)
        if key in self.functions:
            return self.call(key, args, pipe)
        if tricky and (key in _KNOWN_COMMANDS or base_name(key) in ("powershell", "cmd", "mshta")):
            self.world.act("disguised_command", line, name)
        handler = getattr(self, "c_" + key.replace("-", "_"), None) if "-" in key else None
        harm = damage.harm(self.world, key, [option or _val(value).text for option, value in args])
        if harm:
            self.world.act(harm[0], line, harm[1])
        if handler:
            return handler(args, pipe, line)
        if self.world.execute_path(known(name), line) and base_name(key) not in ARCHIVERS:
            return _UNKNOWN
        words: list[Val] = []
        for option, value in args:
            words += [known(option)] if option else []
            if value is not None:
                words += [_val(item) for item in _list(value)]
        piped = None if pipe is None else _val(pipe)
        result = run_program(self.world, key, words, piped, line)
        if result is not None and result.text.count("\n") == 1 and result.text.endswith("\n"):
            return Val(tuple(option.rstrip("\r\n") for option in result.options), result.origin)
        return _UNKNOWN if result is None else result

    def options(self, args: list[tuple[str, Any]], names: tuple[str, ...], places: tuple[str, ...] = (),
                switches: tuple[str, ...] = ()) -> dict[str, Any]:  # fmt: skip
        """Match arguments with parameter names, as PowerShell does: shortened names allowed."""
        out: dict[str, Any] = {}
        free: list[Any] = []
        waiting = ""
        short = {"o": "outfile", "x": "method", "d": "body", "h": "headers"}
        for option, value in args:
            if option:
                word = option.lstrip("-")
                match = next((n for n in (*names, *switches) if n == word), None)
                match = match or next((n for n in (*names, *switches) if n.startswith(word)), None)
                match = match or (short.get(word) if short.get(word) in names else None)
                waiting = ""
                if value is not None:
                    out[match or word] = value
                elif match in names:
                    waiting = match
                else:
                    out[match or word] = True
            elif waiting:
                out[waiting], waiting = value, ""
            else:
                free.append(value)
        for place in places:
            if place not in out and free:
                out[place] = free.pop(0)
        out["rest"] = free
        return out

    def run_code(self, code: Any, line: int, flags: frozenset[str] = frozenset()) -> None:
        value = _val(code)
        self.world.execute_text(value, "powershell", line, flags)

    def start(self, program: Val, flags: frozenset[str], line: int, args: list[Val]) -> Any:
        ran = self.world.execute_path(program, line, flags)
        archiver = base_name(program.text) in ARCHIVERS
        if ran and not archiver:
            return _UNKNOWN
        if not program.is_known and not archiver:
            self.world.gap("unknown_program", line, program.text)
            return _UNKNOWN
        words: list[Val] = []
        for arg in args:
            pieces = re.findall(r'"[^"]*"|\S+', arg.text) if len(args) == 1 else [arg.text]
            if len(pieces) > 1 and base_name(program.text) in ("powershell", "pwsh", "cmd"):
                match = re.search(r"(?i)(^|\s)([-/]c\w*)\s+(.*)$", arg.text, re.DOTALL)
                if match:
                    head = re.findall(r"\S+", arg.text[: match.start(2)])
                    body = match[3].strip()
                    body = body[1:-1] if body[:1] == body[-1:] == '"' else body
                    pieces = [*head, match[2], body]
            words += [known(piece.strip('"') if len(args) == 1 else piece) for piece in pieces]
        run_program(self.world, program.text, words, None, line, flags)
        return _UNKNOWN

    @staticmethod
    def path_join(parts: list[Val]) -> Val:
        out: list[Val] = []
        for part in parts:
            if out:
                out.append(known("\\"))
                part = Val(tuple(option.lstrip("\\/") for option in part.options))
            else:
                part = Val(tuple(option.rstrip("\\/") for option in part.options))
            out.append(part)
        return join(*out) if out else _UNKNOWN

    def c_invoke_expression(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("command",), ("command",))
        self.run_code(found.get("command", pipe), line)
        return _UNKNOWN

    def c_invoke_webrequest(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, _WEB, ("uri",), ("usebasicparsing", "usedefaultcredentials",
                             "disablekeepalive", "passthru", "skipcertificatecheck"))  # fmt: skip
        url = _val(found.get("uri", pipe))
        agent = _val(found["useragent"]) if "useragent" in found else known("powershell")
        self.world.agent, self.world.accept = agent.text if agent.is_known else "powershell", ""
        method = _val(found.get("method", known("get"))).text.lower()
        if method in ("post", "put", "patch") or "infile" in found or "form" in found:
            self.world.emit("upload", line, url=url.text)
            return _UNKNOWN
        if found.get("outfile") is not None and _val(found["outfile"]).text:
            self.world.save(url, _val(found["outfile"]), line)
            return None
        return self.world.read(url, line)

    c_invoke_restmethod = c_invoke_webrequest

    def c_start_bitstransfer(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("source", "destination", "displayname", "priority",
                             "description", "erroraction"), ("source", "destination"))  # fmt: skip
        self.world.save(_val(found.get("source")), _val(found.get("destination", ".")), line)
        return None

    def c_start_process(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(
            args,
            ("filepath", "argumentlist", "verb", "windowstyle", "workingdirectory", "credential",
             "redirectstandardoutput", "redirectstandarderror", "erroraction"),
            ("filepath", "argumentlist"),
            ("wait", "passthru", "nonewwindow"),
        )  # fmt: skip
        flags = set()
        if _val(found.get("verb", "")).text.lower() == "runas":
            flags.add("admin")
        if _val(found.get("windowstyle", "")).text.lower() == "hidden":
            flags.add("hidden")
        words = [_val(item) for item in _list(found.get("argumentlist"))]
        return self.start(_val(found.get("filepath")), frozenset(flags), line, words)

    def c_invoke_item(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("path", "literalpath"), ("path",))
        return self.start(_val(found.get("path", found.get("literalpath"))), frozenset(), line, [])

    def c_import_module(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("name", "erroraction"), ("name",))
        self.world.execute_path(_val(found.get("name")), line, lang="powershell")
        return None

    def c_expand_archive(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("path", "literalpath", "destinationpath"),
                             ("path", "destinationpath"), ("force",))  # fmt: skip
        source = found.get("literalpath", found.get("path", pipe))
        self.world.extract(_val(source), _val(found.get("destinationpath", ".")), line)
        return None

    def _run_block(self, args: list, pipe: Any, line: int) -> Any:
        value = None
        for option, item in args:
            if option.startswith(("-arg", "-computer", "-name", "-session")):
                continue
            if isinstance(item, Block):
                value = self.call_block(item, [], pipe, line)
        return value

    c_invoke_command = c_start_job = c_measure_command = _run_block

    def c_foreach_object(self, args: list, pipe: Any, line: int) -> Any:
        blocks = [item for _, item in args if isinstance(item, Block)]
        if not blocks:
            name = next((_val(item).text for _, item in args if item is not None), "")
            return self.property(pipe, name.lower()) if name else _UNKNOWN
        out: list[Any] = []
        for item in (_list(pipe) or [_UNKNOWN])[:MAX_TURNS]:
            for block in blocks:
                out += _list(self.call_block(block, [], item, line))
        return self._single(out)

    def c_where_object(self, args: list, pipe: Any, line: int) -> Any:
        block = next((item for _, item in args if isinstance(item, Block)), None)
        if block is None:
            return pipe
        kept, unsure = [], False
        for item in _list(pipe)[:MAX_TURNS]:
            truth = _truth(self.call_block(block, [], item, line))
            unsure |= truth is None
            if truth is not False:
                kept.append(item)
        return self._single(kept) if kept or not unsure else pipe

    def c_select_object(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("first", "last", "expandproperty", "index", "property", "skip"),
                             ("property",), ("unique",))  # fmt: skip
        if "expandproperty" in found:
            value = self.property(pipe, _val(found["expandproperty"]).text.lower())
        else:
            value = pipe
        if isinstance(value, list) and value and ("first" in found or "last" in found):
            count = _number(found.get("first", found.get("last"))) or 1
            value = value[: int(count)] if "first" in found else value[-int(count) :]
            return value[0] if len(value) == 1 else value
        return value

    def c_get_member(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("inputobject", "type", "membertype", "name"), ("name",))
        owner = found.get("inputobject", pipe)
        return [{"name": known(name)} for name in owner] if isinstance(owner, dict) else _UNKNOWN

    def _pass(self, args: list, pipe: Any, line: int) -> Any:
        return pipe

    c_sort_object = c_select_string = c_out_string = c_get_unique = _pass

    def c_write_output(self, args: list, pipe: Any, line: int) -> Any:
        items = [item for _, item in args if item is not None]
        return items[0] if len(items) == 1 else items or pipe

    def _nothing(self, args: list, pipe: Any, line: int) -> None:
        return None

    c_write_host = c_out_null = c_write_verbose = c_write_warning = c_write_error = _nothing
    c_write_progress = c_write_information = c_write_debug = c_start_sleep = _nothing
    c_remove_item = c_remove_variable = c_out_host = c_set_strictmode = _nothing

    def c_convertfrom_json(self, args: list, pipe: Any, line: int) -> Any:
        source = next((item for _, item in args if item is not None), pipe)
        data = _json(source)
        return data if data is not None else _UNKNOWN

    def c_join_path(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("path", "childpath", "additionalchildpath"),
                             ("path", "childpath", "additionalchildpath"), ("resolve",))  # fmt: skip
        parts = [found.get(name) for name in ("path", "childpath", "additionalchildpath")]
        return self.path_join([_val(part) for part in parts if part is not None])

    def c_split_path(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("path",), ("path",), ("leaf", "parent", "qualifier"))
        path = _val(found.get("path", pipe))
        pieces = [re.split(r"[\\/](?=[^\\/]*$)", option.rstrip("\\/")) for option in path.options]
        return Val(tuple(piece[-1] if "leaf" in found else piece[0] for piece in pieces))

    def c_get_content(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("path", "literalpath", "encoding", "totalcount", "erroraction"),
                             ("path",), ("raw",))  # fmt: skip
        return self.world.content(_val(found.get("path", found.get("literalpath", pipe))))

    def c_set_content(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("path", "literalpath", "filepath", "value", "inputobject",
                             "encoding", "erroraction"), ("path", "value"),
                             ("force", "nonewline", "append", "asbytestream"))  # fmt: skip
        path = found.get("path", found.get("literalpath", found.get("filepath")))
        content = found.get("value", found.get("inputobject", pipe))
        self.save_text(_val(path), _val(content), line)
        return None

    c_add_content = c_out_file = c_tee_object = c_set_content

    def c_new_item(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("path", "name", "itemtype", "value", "target", "erroraction"),
                             ("path",), ("force",))  # fmt: skip
        path = _val(found.get("path", pipe))
        if "name" in found:
            path = self.path_join([path, _val(found["name"])])
        if "value" in found:
            self.save_text(path, _val(found["value"]), line)
            check_registry(self.world, path.text, _val(found["value"]).text, line)
        return Obj("file", {"path": path, "fullname": path})

    def c_copy_item(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("path", "literalpath", "destination", "newname", "filter",
                             "include", "exclude", "erroraction"), ("path", "destination"),
                             ("force", "recurse"))  # fmt: skip
        target = found.get("destination", found.get("newname"))
        if target is not None:
            source = _val(found.get("path", found.get("literalpath", pipe)))
            if isinstance(target, Block):
                target = self.call_block(target, [], pipe, line)
            self.world.move(source, _val(target))
            check_startup_folder(self.world, _val(target).text, line)
            if any(option == "-passthru" for option, _ in args):
                return _val(target)
        return None

    def c_new_temporaryfile(self, args: list, pipe: Any, line: int) -> Any:
        return known(self.world.profile.variables.get("temp", "/tmp") + "\\tmp1.tmp")

    c_move_item = c_rename_item = c_copy_item

    def c_set_location(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("path", "literalpath"), ("path",))
        path = _val(found.get("path", found.get("literalpath")))
        self.world.enter(path.text)
        return None

    def c_get_item(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("path", "literalpath", "filter", "include", "erroraction"),
                             ("path", "filter"), ("recurse", "force", "file"))  # fmt: skip
        path = _val(found.get("path", found.get("literalpath", pipe)))
        pattern = found.get("filter", found.get("include"))
        if pattern is not None:
            path = self.path_join([path, _val(pattern)])
        return Obj("file", {"path": path, "fullname": path})

    c_get_childitem = c_resolve_path = c_get_item

    def c_get_command(self, args: list, pipe: Any, line: int) -> Any:
        wanted = _val(next((item for _, item in args if item is not None), None))
        if wanted.is_known and ("*" in wanted.text or "?" in wanted.text):
            pattern = re.escape(wanted.text.lower()).replace(r"\*", ".*").replace(r"\?", ".")
            match = next((c for c in _KNOWN_COMMANDS if re.fullmatch(pattern, c)), None)
            if match:
                return Obj("command", {"name": known(match), "content": known(match)})
        return _UNKNOWN

    def c_set_alias(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("name", "value", "scope", "option"), ("name", "value"))
        target = _val(found.get("value")).text.lower()
        self.aliases[_val(found.get("name")).text.lower()] = _ALIASES.get(target, target)
        return None

    def c_set_variable(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("name", "value", "scope", "option"), ("name", "value"))
        self.set(_val(found.get("name")).text, found.get("value", pipe))
        return None

    def c_get_variable(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("name", "scope"), ("name",), ("valueonly",))
        value = self.get(_val(found.get("name")).text)
        return value if "valueonly" in found else Obj("variable", {"value": value})

    def c_new_object(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("typename", "argumentlist", "property", "comobject"),
                             ("typename", "argumentlist"))  # fmt: skip
        if "comobject" in found:
            return Obj("com", {"name": _val(found["comobject"]).text.lower()})
        given = found.get("argumentlist")
        items = [given] if isinstance(given, list) and given and isinstance(given[0], Val) and \
            _val(found.get("typename")).text.lower() == "string" else _list(given)  # fmt: skip
        return self.create(_val(found.get("typename")).text, items, line)

    def c_convertto_securestring(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("string", "key", "securekey"), ("string",), ("asplaintext", "force"))
        return _val(found.get("string", pipe)) if "asplaintext" in found else _UNKNOWN

    # Actions on the computer

    def _on(self, value: Any) -> bool:
        return value is True or _val(value).text.lower() in ("true", "1", "2", "$true", "disabled")

    def c_set_mppreference(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ())
        detail = " ".join(f"{name}" for name in found if name != "rest")
        for option, _ in args:
            if option.startswith("-exclusion"):
                values = [_val(item) for _, item in args if item is not None]
                self.world.act("antivirus_exclusion", line, " ".join(v.text for v in values))
                return None
        values = [item for _, item in args if item is not None]
        turned_off = any(option.startswith(("-disable", "-mapsreporting", "-submitsamples",
                         "-puaprotection", "-enablecontrolled")) for option, _ in args)  # fmt: skip
        if turned_off and (not values or any(self._on(v) or v == 0 or v == 2 for v in values)):
            self.world.act("antivirus_off", line, detail)
        return None

    c_add_mppreference = c_set_mppreference

    def c_set_itemproperty(self, args: list, pipe: Any, line: int) -> Any:
        found = self.options(args, ("path", "literalpath", "name", "value", "type", "propertytype",
                             "erroraction"), ("path", "name", "value"), ("force",))  # fmt: skip
        key = _val(found.get("path", found.get("literalpath"))).text
        data = f"{_val(found.get('name')).text} {_val(found.get('value')).text}"
        check_registry(self.world, key, data, line)
        return None

    c_new_itemproperty = c_set_itemproperty

    def c_resolve_dnsname(self, args: list, pipe: Any, line: int) -> Any:
        """The answer is text chosen by the owner of the name."""
        found = self.options(args, ("name", "type", "server"), ("name", "type"))
        return Val.unknown(f"dns://{_val(found.get('name')).text}")

    def c_new_scheduledtaskaction(self, args: list, pipe: Any, line: int) -> Any:
        return Obj(
            "action", self.options(args, ("execute", "argument", "workingdirectory"), ("execute", "argument"))
        )

    def c_register_scheduledtask(self, args: list, pipe: Any, line: int) -> Any:
        action = next((item for _, item in args if isinstance(item, Obj) and item.kind == "action"), None)
        program, given = (
            (action.props.get(key) for key in ("execute", "argument")) if action else (None, None)
        )
        words = [_val(given)] if given is not None else []
        self.world.act(
            "starts_with_computer", line, " ".join(_val(part).text for part in (program, given) if part)
        )
        if program is not None:
            self.start(_val(program), frozenset(), line, words)
        return None

    c_register_scheduledjob = c_register_scheduledtask

    def c_new_service(self, args: list, pipe: Any, line: int) -> Any:
        self.world.act("installs_service", line, "")
        return None

    def c_stop_service(self, args: list, pipe: Any, line: int) -> Any:
        text = " ".join(_val(item).text for _, item in args if item is not None).lower()
        if re.search(r"windefend|wdnissvc|sense|mpssvc", text):
            self.world.act("antivirus_off", line, text)
        return None

    c_set_service = c_stop_service

    def c_set_netfirewallprofile(self, args: list, pipe: Any, line: int) -> Any:
        if any(option.startswith("-enabled") for option, _ in args):
            self.world.act("protection_off", line, "firewall")
        return None

    def c_clear_history(self, args: list, pipe: Any, line: int) -> Any:
        self.world.act("erases_traces", line, "history")
        return None

    c_clear_eventlog = c_clear_history

    def c_set_clipboard(self, args: list, pipe: Any, line: int) -> Any:
        return None

    # Parts that the grammar does not understand

    def n_ERROR(self, node: Node) -> Any:
        text = self.source(node)
        if self.rescuing or not re.search(r"\w{2,}", text):
            if len(text.strip()) > 3:
                self.world.gap("unreadable_part", self.line(node), text.strip()[:120])
            return None
        self.rescuing = True
        first, scopes = self.first_line, self.scopes
        try:
            for number, piece in enumerate(text.split("\n")):
                if piece.strip():
                    self.first_line = first + node.start_point[0] + number
                    self._keep = _parser().parse(piece.encode("utf-8", "replace"))
                    self.children, self.cores = {}, {}
                    known_before = len(self.world.events)
                    self._top(self._keep.root_node)
                    lost = self._keep.root_node.type == "ERROR" and re.search(r"\w{2,}", piece)
                    if lost and len(self.world.events) == known_before:
                        self.world.gap(
                            "unreadable_part", self.line(self._keep.root_node), piece.strip()[:120]
                        )
        finally:
            self.rescuing, self.first_line, self.scopes = False, first, scopes
            self.children, self.cores = {}, {}
        return None
