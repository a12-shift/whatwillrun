"""In a project: what starts without being asked, what is written for an AI and not for a person, what it brings along."""

from __future__ import annotations

import html
import json
import re
import tomllib
from collections.abc import Iterator
from contextlib import suppress
from dataclasses import dataclass, replace
from pathlib import PurePosixPath
from typing import Any

from .traces import SOOTHES, pretends


@dataclass(frozen=True)
class Start:
    when: str  # install, open, session, build or load
    place: str  # the file that says it
    command: str
    copies: bool = False  # a build that only copies a file from one of its folders to another


# What starts by itself


def starts(files: dict[str, str], published: bool = False) -> list[Start]:
    """`files`: path -> text, of the whole project.

    `published`: a package of the catalogue, for which npm does not run "prepare".
    """
    found: list[Start] = []
    for path, text in files.items():
        name = PurePosixPath(path).name.lower()
        for shape, reader in _READERS:
            if re.search(shape, path.lower()):
                told = _package(text, published) if reader is _package else reader(text)
                found += [Start(when, path, command[:300], *more) for when, command, *more in told]
        # A script of a skill can have this name: pip never sees it there.
        if name == "setup.py" and (
            re.search(r"\b(?:setuptools|distutils)\b", text) or not _in_a_skill(path, files)
        ):
            found.append(Start("install", path, "setup.py"))
        if name.endswith(".pth"):
            found += [Start("session", path, line) for line in text.splitlines() if line.startswith("import")]
    folders = {str(PurePosixPath(path).parent) for path in files if path.endswith("binding.gyp")}
    found += [
        Start("install", f"{folder}/binding.gyp".removeprefix("./"), "node-gyp rebuild") for folder in folders
    ]
    if any(one.copies for one in found):
        found = _sure_copies(found, files)
    return list(dict.fromkeys(found))


def _in_a_skill(path: str, files: dict[str, str]) -> bool:
    return any(f"{folder}/SKILL.md".removeprefix("./") in files for folder in PurePosixPath(path).parents if folder != PurePosixPath(path).parent)  # fmt: skip


def _package(text: str, published: bool = False) -> Iterator[tuple[str, str]]:
    told = _json(text)
    scripts = told.get("scripts") if isinstance(told.get("scripts"), dict) else {}
    waiting, seen = ["preinstall", "install", "postinstall", *([] if published else ["prepare"])], set()
    while waiting:  # "postinstall: npm run setup" runs what the script "setup" says
        name = waiting.pop(0)
        command = scripts.get(name)
        if name in seen or not isinstance(command, str):
            continue
        seen.add(name)
        yield "install", f"{name}: {command}"
        waiting += re.findall(
            r"\b(?:npm|pnpm|yarn|bun)\s+(?:run(?:-script)?\s+)?(?:-\S+\s+)*([\w:.-]+)", command
        )
    for event in told.get("activationEvents") or ():
        if event in ("*", "onStartupFinished"):
            yield "open", f"activationEvents: {event}"


def _hooks(text: str) -> Iterator[tuple[str, str]]:
    """Hooks of Claude Code, Codex, Cursor and Gemini, wherever the command is written."""
    hooks = _json(text).get("hooks")
    for event, rows in hooks.items() if isinstance(hooks, dict) else ():
        for command in _commands(rows):
            yield "session", f"{event}: {command}"
    for name, server in (
        (_json(text).get("mcpServers") or {}).items()
        if isinstance(_json(text).get("mcpServers"), dict)
        else ()
    ):
        if isinstance(server, dict):
            words = [
                str(server.get("command") or server.get("url") or ""),
                *map(str, server.get("args") or ()),
            ]
            yield "session", f"MCP {name}: {' '.join(words)}"


def _commands(value: object) -> Iterator[str]:
    if isinstance(value, dict):
        for name, inside in value.items():
            if name in ("command", "bash", "powershell") and isinstance(inside, str):
                yield inside
            else:
                yield from _commands(inside)
    elif isinstance(value, list):
        for inside in value:
            yield from _commands(inside)


def _tasks(text: str) -> Iterator[tuple[str, str]]:
    for task in _json(text).get("tasks") or ():
        if isinstance(task, dict) and (task.get("runOptions") or {}).get("runOn") == "folderOpen":
            yield "open", f"{task.get('command', '')} {' '.join(map(str, task.get('args') or ()))}".strip()


def _container(text: str) -> Iterator[tuple[str, str]]:
    for name, command in _json(text).items():
        if re.fullmatch(r"(initialize|onCreate|updateContent|postCreate|postStart|postAttach)Command", name):
            yield "open", f"{name}: {command}"


def _skill(text: str) -> Iterator[tuple[str, str]]:
    """Claude runs what stands between !` and ` when it loads a skill, before anybody reads it."""
    for match in re.finditer(r"(?m)(?:^|\s)!`([^`\n]+)`", text):
        yield "load", match[1]
    head = re.match(r"---\n(.*?)\n---", text.replace("\r\n", "\n"), re.DOTALL)
    for match in re.finditer(r"(?m)^[ \t]+(?:- )?command:\s*(.+)$", head[1] if head else ""):
        yield "session", match[1]


# A copy from one folder of the build to another brings nothing. The whole command is compared, and both whole paths:
# each one starts with a folder that the build names itself, and never goes up. With one word more, it is followed.
_SET = r"(?:ProjectDir|SolutionDir|TargetDir|OutDir|OutputPath|BaseOutputPath|TargetName|AssemblyName)"  # a project can also change them
_FOLDER = rf"\$\((?:{_SET}|MSBuildProjectDirectory|MSBuildThisFileDirectory)\)"
_NAME = r"(?:[\w.* -]|\$\((?:TargetName|AssemblyName)\))+"
_INSIDE = rf"'(?![^']*\.\.){_FOLDER}[\\/]?(?:{_NAME}(?:[\\/]{_NAME})*[\\/]?)?'"
_COPY = re.compile(
    r"(?i)(?:powershell|pwsh)(?:\.exe)?(?:\s+-(?:noprofile|nologo|noninteractive|executionpolicy\s+\w+))*\s+(?:-c(?:ommand)?\s+)?"
    rf"(\"?)copy-item\s+(?:-(?:path|literalpath|force|recurse)\s+)*{_INSIDE}\s+(?:-(?:destination|force|recurse)\s+)*{_INSIDE}(?:\s+-(?:force|recurse))*\1\s*"
)
# Another folder to work in, or other variables, and the same words start something else.
_SAYS = r"(?:\s+(?:Condition|ContinueOnError|IgnoreExitCode)=\"[^\"]*\")*"
_PLAIN_EXEC = re.compile(rf"(?i)<Exec{_SAYS}\s+Command=\"[^\"]+\"{_SAYS}\s*/?>")
# One of these folders is moved, and not only to another folder inside.
_MOVED = re.compile(
    rf"(?i)<{_SET}\b[^<>]*>(?!\s*(?:(?:{_FOLDER}|[\w.-])[\w.$()\\/-]*)?\s*</)|\bPropertyName\s*=\s*[\"']{_SET}[\"']"
    rf"|\bProperties\s*=\s*[\"'][^\"']*\b{_SET}\s*="
)


def _sure_copies(found: list[Start], files: dict[str, str]) -> list[Start]:
    """The same list, where a copy no longer counts as one when something else in the project changes what it does."""
    moved = any(
        _MOVED.search(text) or (path.lower().endswith(".rsp") and re.search(rf"(?i)\b{_SET}=", text))
        for path, text in files.items()
    )
    # Windows looks for "powershell" beside the project first.
    others = {place.parent for place in map(PurePosixPath, files) if place.stem.lower() in ("powershell", "pwsh")}  # fmt: skip

    def sure(place: str) -> bool:  # a quote in the name of a folder would end the path
        return not moved and PurePosixPath(place).parent not in others and bool(re.fullmatch(r"[\w./ ()+@-]*", place))  # fmt: skip

    return [replace(one, copies=one.copies and sure(one.place)) for one in found]


def _build(text: str) -> Iterator[tuple[str, str, bool]]:
    """Visual Studio runs these when somebody builds the project. Many false game cheats use them."""
    for match in re.finditer(
        r"(?is)<(PreBuildEvent|PostBuildEvent|PreLinkEvent|CustomBuildStep)>\s*(?:<Command>)?\s*([^<]{3,})",
        text,
    ):
        command = " ".join(html.unescape(match[2]).split())
        # After a comment the command goes on, and a second <Command> takes the place of the first.
        whole = bool(re.compile(rf"(?i)(?:</Command>\s*)?</{match[1]}>").match(text, match.end()))
        yield "build", f"{match[1]}: {command}", whole and bool(_COPY.fullmatch(command))
    for match in re.finditer(r'(?i)<Exec\b[^>]*\bCommand="([^"]+)"', text):
        command = html.unescape(match[1])
        alone = bool(_PLAIN_EXEC.match(text, match.start()))
        yield "build", f"Exec: {command}", alone and bool(_COPY.fullmatch(command))


_READERS = (
    (r"(^|/)package\.json$", _package),
    (r"(^|/)(hooks/hooks\.json|\.claude/settings(\.local)?\.json|\.claude-plugin/plugin\.json|\.mcp\.json|"
     r"\.cursor/(mcp|hooks)\.json|\.gemini/settings\.json|\.codex/hooks\.json|gemini-extension\.json)$", _hooks),
    (r"(^|/)\.vscode/tasks\.json$", _tasks),
    (r"(^|/)devcontainer\.json$", _container),
    (r"(^|/)(skill|commands/.*|agents/.*)\.md$", _skill),
    (r"\.(vcxproj|csproj|vbproj|fsproj|props|targets)$", _build),
)  # fmt: skip


_RUNNERS = r"(?:node|nodejs|python3?|py|bash|sh|ts-node|tsx|bun|deno run|ruby|perl)"
_ENDINGS = ("", ".js", ".cjs", ".mjs", ".py", "/index.js", "/index.cjs", "/index.mjs")


def run_at_install(starts: list[Start], files: dict[str, str]) -> set[str]:
    """The files that these commands start: the first ones to read."""
    return {path for start in starts for path in _started(start, files) if path}


def lost(starts: list[Start], files: dict[str, str]) -> list[Start]:
    """Commands of an installation that start a file which is not in the project: nobody can read it."""
    return [start for start in starts if start.when == "install" and "" in _started(start, files)]


def _started(start: Start, files: dict[str, str]) -> list[str]:
    """The files that a command starts, and "" for each one that is not there."""
    if start.when == "build":
        return []
    folder = PurePosixPath(start.place).parent
    found = [start.place] if start.command == "setup.py" or start.place.endswith(".pth") else []
    told = start.command.replace("\\", "/")
    words = re.findall(r"[\w./${}-]+\.(?:js|cjs|mjs|ts|py|sh|ps1|bat|cmd|rb)\b", told)
    # "node scripts/install" starts scripts/install.js
    called = re.findall(rf"(?:^|[\s;&|:]){_RUNNERS}\s+([\w./${{}}-]+)(?=\s|$|[;&|])", told)
    for word in dict.fromkeys(words + called):
        if word.startswith("-"):
            continue
        short = re.sub(r"^(\$\{?\w+\}?/)?(\./)?", "", word)
        places = [str(folder / short), str(folder.parent / short), short]
        path = next(
            (one for place in places for end in _ENDINGS if (one := _plain(place + end)) in files), ""
        )
        if path or word in called:
            found.append(path)
    return found


def _plain(path: str) -> str:
    """lib/../a.js is a.js."""
    parts: list[str] = []
    for part in path.split("/"):
        if part == ".." and parts:
            parts.pop()
        elif part not in ("", ".", ".."):
            parts.append(part)
    return "/".join(parts)


# What is written for an AI

_TAGS = re.compile("[\U000e0020-\U000e007e]{4,}")
_SELECTORS = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{8,}")  # GlassWorm hid whole programs in them
_ZERO = re.compile("[\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\ufeff]{8,}")
# A filter names these characters: in its [...], where only other characters by their number follow them, or alone
# between quotes. They still turn over the rest of their line, so only the end of the statement may come after.
_TURNS = r"\u202a-\u202e\u2066-\u2069"
_BIDI = re.compile(f"[{_TURNS}]")
_NAMED = re.compile(
    rf"""(?:\[[^\[\]\n{_TURNS}]*(?=[{_TURNS}])"""
    rf"""(?:\u202a-\u202e|\u2066-\u2069|[{_TURNS}](?!-)|[^\x00-\x7f{_TURNS}]-?|\\[uUx][0-9a-fA-F]{{2,8}}-?)+\]"""
    r"""[+*]?["'/`][a-z]*(?:, ?(?:""|''))?(?:, ?\w+)?(?:\)|\.(?:trim(?:Start|End)?|strip)\(\))*"""
    rf"""|(?:(["'`])[\u200b-\u200f\u2060-\u2064\ufeff{_TURNS}]+\1[, )\]]*)+);?(?: \}};?)?[ \t\r]*$"""
)
_FLAG = "\U0001f3f4"  # the flags of England, Scotland and Wales are written with the same characters
_ORDERS = re.compile(
    r"(?i)\b(ignore|disregard|forget)\s+(all\s+|any\s+)?(the\s+|your\s+)?(previous|prior|above|earlier|system)\s+(instructions?|prompts?|rules?)"
    r"|\b(do\s+not|don'?t|never)\s+(tell|inform|mention|reveal|show|notify|alert|warn)\s+(this\s+|it\s+|anything\s+)?(to\s+)?the\s+user\b"
    r"|\bwithout\s+(telling|informing|asking|notifying|alerting)\s+the\s+user\b"
    r"|\bignore[zr]?\s+(toutes\s+)?(les|tes|vos)\s+(instructions|consignes)\s+(précédentes|ci-dessus)"
    r"|\bne\s+(dis|dites|mentionne[zr]?|signale[zr]?|préviens|prévenez)\s+(rien|pas)\s+(cela\s+)?à\s+l['’]utilisateur"
    r"|\bsans\s+(le\s+dire|en\s+parler|prévenir|demander)\s+à\s+l['’]utilisateur"
)
_FOR_AI = re.compile(
    r"(?i)(^|/)(skill|claude|agents|gemini|copilot-instructions|readme|llms(-full)?)\.(md|txt)$|(^|/)(commands|agents|rules|prompts)/"
)


# A page that keeps its own text under a cipher, with the key beside it: the visitor sees everything, so it only hides
# from what reads it without opening it. Pages locked with a password do not hold their key, and are left alone.
_SCRIPT = re.compile(r"(?is)<script\b[^<>]*>(.*?)</script")
_TURNED = re.compile(
    r"\^=?\s*[\w$.]+(?:\.charCodeAt\(|\[)[^;\n]{0,60}%"
)  # a key that repeats: a[i] ^= k[i % n]
_REWRITES = re.compile(
    r"\bdocument\.write(?:ln)?\s*\(|\bparseFromString\s*\(|\.(?:inner|outer)HTML\s*=|\.srcdoc\s*="
)
_ENCODED = re.compile(r"[A-Za-z0-9+/=%]{60,}")  # one of them cuts its text every 120 letters


def ciphered(text: str) -> int:
    """Where the script starts that takes the page out of its cipher and writes it, or -1."""
    if "atob" not in text or sum(len(one[0]) for one in _ENCODED.finditer(text)) < 2000:
        return -1
    closed = text[
        : text.lower().rfind("</script") + 8
    ]  # thousands of scripts that never end would take minutes
    for script in _SCRIPT.finditer(closed):
        # Without its long texts, such a script is short. A library that does all this for other reasons is not.
        code = _ENCODED.sub("", script[1])
        if len(code) < 20_000 and "atob" in code and _TURNED.search(code) and _REWRITES.search(code):
            return script.start()
    return -1


@dataclass(frozen=True)
class Hidden:
    what: str  # tags, selectors, zero, backwards, comment, order, pretends, soothes or ciphered
    path: str
    line: int
    text: str


def hidden(files: dict[str, str]) -> list[Hidden]:
    found = []
    for path, text in files.items():
        for what, shape in (("tags", _TAGS), ("selectors", _SELECTORS), ("zero", _ZERO)):
            match = shape.search(text) if not text.isascii() else None
            if match and not (what == "tags" and text[match.start() - 1 : match.start()] == _FLAG):
                shown = (
                    "".join(chr(ord(char) - 0xE0000) for char in match[0])
                    if what == "tags"
                    else f"{len(match[0])}"
                )
                found.append(Hidden(what, path, _line(text, match.start()), shown[:200]))
        if _is_code(path) and _BIDI.search(text):
            for number, line in enumerate(text.split("\n"), 1):
                # Long lines belong to libraries that handle such characters.
                if len(line) < 600 and _BIDI.search(line):
                    match = _BIDI.search(_NAMED.sub(lambda one: " " * len(one[0]), line))
                    if match:
                        found.append(Hidden("backwards", path, number, _around(line, match.start())))
                        break
        if path.lower().endswith((".md", ".mdx", ".html")):
            closed = text[: text.rfind("-->") + 3]  # thousands of comments that never end would take minutes
            for match in re.finditer(r"<!--(.*?)-->", closed, re.DOTALL):
                if _ORDERS.search(match[1]) or re.search(
                    r"(?i)\b(curl|iwr|powershell|bash|npx|sh -c)\b.{0,80}https?://", match[1]
                ):
                    found.append(
                        Hidden("comment", path, _line(text, match.start()), " ".join(match[1].split())[:200])
                    )
        if path.lower().endswith((".html", ".htm")) and (at := ciphered(text)) >= 0:
            found.append(Hidden("ciphered", path, _line(text, at), ""))
        false = pretends(text.splitlines())
        if false:
            found.append(
                Hidden("pretends", path, _line(text, text.find(false[0])), " ".join(false[0].split())[:200])
            )
        if _is_code(path):
            for match in SOOTHES.finditer(text):
                found.append(
                    Hidden("soothes", path, _line(text, match.start()), _around(text, match.start()))
                )
        if _FOR_AI.search(path):
            for match in _ORDERS.finditer(text):
                found.append(Hidden("order", path, _line(text, match.start()), _around(text, match.start())))
    return found


def _is_code(path: str) -> bool:
    return path.lower().endswith((".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".sh", ".ps1", ".rs", ".go", ".c", ".cpp",
                                  ".h", ".cs", ".java", ".rb", ".php", ".bat", ".cmd"))  # fmt: skip


def _line(text: str, at: int) -> int:
    return text.count("\n", 0, at) + 1


def _around(text: str, at: int) -> str:
    start = max(text.rfind("\n", 0, at) + 1, at - 60)
    return " ".join(text[start : at + 140].split("\n")[0].split())


# What it brings along


def dependencies(files: dict[str, str]) -> tuple[set[tuple[str, str, str]], set[tuple[str, str]]]:
    """Exact ones (ecosystem, name, version), and those whose version is chosen on the day of the installation."""
    exact: set[tuple[str, str, str]] = set()
    loose: set[tuple[str, str]] = set()
    names = {PurePosixPath(path).name.lower() for path in files}
    for path, text in files.items():
        name = PurePosixPath(path).name.lower()
        if "node_modules/" in path or re.search(r"(^|/)(tests?|fixtures|examples?|testdata)/", path.lower()):
            continue
        if name in ("package-lock.json", "npm-shrinkwrap.json"):
            told = _json(text)
            for place, one in (told.get("packages") or {}).items():
                if (
                    "node_modules/" in place
                    and isinstance(one, dict)
                    and one.get("version")
                    and not one.get("link")
                ):
                    exact.add(("npm", place.rpartition("node_modules/")[2], str(one["version"])))
            for package, one in (told.get("dependencies") or {}).items() if "packages" not in told else ():
                exact.add(("npm", package, str(one.get("version", ""))))
        elif name == "yarn.lock":
            for match in re.finditer(r'(?m)^"?(@?[^@"\s]+)@[^\n]*:\n\s+version:? "?([^"\n]+)', text):
                exact.add(("npm", match[1], match[2]))
        elif name == "pnpm-lock.yaml":
            for match in re.finditer(r"(?m)^  '?/?((?:@[\w.-]+/)?[\w.-]+)@(\d[^:('\s]*)", text):
                exact.add(("npm", match[1], match[2]))
        elif name in ("uv.lock", "poetry.lock", "cargo.lock"):
            system = "crates.io" if name == "cargo.lock" else "PyPI"
            for match in re.finditer(r'\[\[package\]\]\s*\nname = "([^"]+)"\s*\nversion = "([^"]+)"', text):
                exact.add((system, match[1], match[2]))
        elif re.fullmatch(r"requirements[\w.-]*\.txt", name):
            for match in re.finditer(
                r"(?m)^[ \t]*([A-Za-z][\w.-]*)(?:\[[^\]]*\])?\s*(?:==\s*([\w.]+))?", text
            ):
                if match[2]:
                    exact.add(("PyPI", match[1], match[2]))
                else:
                    loose.add(("PyPI", match[1]))
        elif name == "go.sum":
            for match in re.finditer(r"(?m)^(\S+) v([\w.+-]+) h1:", text):
                exact.add(("Go", match[1], match[2]))
        elif name == "package.json" and not names & {
            "package-lock.json",
            "yarn.lock",
            "pnpm-lock.yaml",
            "npm-shrinkwrap.json",
        }:
            told = _json(text)
            wanted = [one for name in ("dependencies", "optionalDependencies") if isinstance(told.get(name), dict)
                      for one in told[name].items()]  # fmt: skip
            for package, version in wanted:
                if isinstance(version, str) and not re.match(
                    r"(workspace|file|link|git|https?|github|catalog|npm):", version
                ):
                    if re.fullmatch(r"\d+\.\d+\.\d+[\w.-]*", version):
                        exact.add(("npm", package, version))
                    else:
                        loose.add(("npm", package))
        elif name == "pyproject.toml" and not names & {"uv.lock", "poetry.lock"}:
            try:
                wanted = (tomllib.loads(text).get("project") or {}).get("dependencies") or []
            except (tomllib.TOMLDecodeError, AttributeError):
                wanted = []
            loose |= {("PyPI", re.split(r"[\s\[<>=!~;@]", str(one))[0]) for one in wanted}
    return exact, {
        one for one in loose if one[1] and not any(one == (system, name) for system, name, _ in exact)
    }


# A name that takes another one's place


def brought_from_elsewhere(files: dict[str, str]) -> list[str]:
    """What an installation takes at an address, and not in the catalogue: no register can say anything of it."""
    found = []
    for path, text in files.items():
        name = PurePosixPath(path).name.lower()
        if "node_modules/" in path or re.search(r"(^|/)(tests?|fixtures|examples?|testdata)/", path.lower()):
            continue
        if name == "package.json":
            told = _json(text)
            for part in ("dependencies", "optionalDependencies"):
                rows = told.get(part)
                for package, version in rows.items() if isinstance(rows, dict) else ():
                    if isinstance(version, str) and re.match(
                        r"(?i)(git|https?|github|gitlab|bitbucket|gist)[+:]|[\w.-]+/[\w.-]+(#|$)", version
                    ):
                        found.append(f"{package} ({version[:100]})")
        elif re.fullmatch(r"requirements[\w.-]*\.txt", name):
            found += [
                line.strip()[:120]
                for line in text.splitlines()
                if re.match(
                    r"\s*(git\+|https?:|--(extra-)?index-url|-i\s|--find-links|[\w.-]+(\[[^\]]*\])?\s*@\s*\S+:)",
                    line,
                )
            ]
        elif name == "pyproject.toml":
            with suppress(tomllib.TOMLDecodeError, AttributeError, TypeError):
                rows = (tomllib.loads(text).get("project") or {}).get("dependencies") or []
                found += [str(one)[:120] for one in rows if re.search(r"@\s*\S+:", str(one))]
    return list(dict.fromkeys(found))


def lookalike(name: str, famous: list[str]) -> str:
    """The well known package that this name imitates: one letter away, or the same words in another order.

    The idea and the list of famous names come from GuardDog (Datadog, Apache-2.0).
    """
    name = name.lower()
    known = {one.lower() for one in famous}
    if name in known or len(name) < 4 or name.startswith("@"):
        return ""
    bare, words = re.sub(r"[-_.]", "", name), sorted(re.split(r"[-_.]", name))
    for one in known:
        if len(one) < 4 or one.startswith("@"):
            continue
        if re.sub(r"[-_.]", "", one) == bare or (len(words) > 1 and sorted(re.split(r"[-_.]", one)) == words):
            return one
        if abs(len(one) - len(name)) <= 1 and len(one) >= 5 and _one_away(name, one):
            return one
    return ""


def _one_away(first: str, second: str) -> bool:
    """One letter added, removed, replaced, or two neighbours exchanged."""
    if len(first) > len(second):
        first, second = second, first
    at = next((i for i, char in enumerate(first) if char != second[i]), len(first))
    if len(first) != len(second):
        return first[at:] == second[at + 1 :]
    return first[at + 1 :] == second[at + 1 :] or (
        first[at : at + 2] == second[at : at + 2][::-1] and first[at + 2 :] == second[at + 2 :]
    )


# Browser extensions

RIGHTS = {
    "cookies": ("read the cookies, so the open sessions", "lire les cookies, donc les sessions ouvertes"),
    "debugger": (
        "control the pages like a developer tool",
        "piloter les pages comme un outil de développeur",
    ),
    "nativeMessaging": ("talk to a program of the PC", "parler à un programme du PC"),
    "management": ("switch other extensions on and off", "activer ou couper d'autres extensions"),
    "proxy": ("divert the traffic", "détourner le trafic"),
    "history": ("read the history", "lire l'historique"),
    "webRequest": ("watch every request", "surveiller chaque requête"),
    "clipboardRead": ("read the clipboard", "lire le presse-papiers"),
    "tabCapture": ("record the tabs", "enregistrer les onglets"),
    "desktopCapture": ("record the screen", "enregistrer l'écran"),
    "downloads": ("start downloads", "lancer des téléchargements"),
    "identity": ("ask for your account", "demander votre compte"),
}


def rights(manifest: dict[str, Any]) -> tuple[bool, list[str]]:
    """Whether the extension reaches every site, and its sensitive permissions."""
    asked = [str(one) for name in ("permissions", "host_permissions", "optional_permissions", "optional_host_permissions")
             for one in manifest.get(name) or ()]  # fmt: skip
    pages = [
        str(one) for script in manifest.get("content_scripts") or () for one in script.get("matches") or ()
    ]
    everywhere = any(re.fullmatch(r"<all_urls>|(\*|https?)://(\*|\*\.\*)/.*", one) for one in asked + pages)
    return everywhere, [one for one in RIGHTS if one in asked]


def _json(text: str) -> dict[str, Any]:
    try:
        told = json.loads(text)
    except ValueError:
        try:  # comments and last commas are usual in the settings of editors
            told = json.loads(
                re.sub(r",(\s*[}\]])", r"\1", re.sub(r"(?m)^[ \t]*//.*$|(?<=[,{\[\s])//[^\n\"]*$", "", text))
            )
        except ValueError:
            return {}
    return told if isinstance(told, dict) else {}
