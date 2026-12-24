"""What common programs do with their arguments, whichever script calls them."""

from __future__ import annotations

import re
from collections.abc import Callable

from . import damage
from .values import HOLE, Val, join, known
from .world import World

Flags = frozenset[str]
NO_FLAGS: Flags = frozenset()
# Often downloaded only to open the real package.
ARCHIVERS = {"7z", "7za", "7zr", "unzip", "tar"}

# Programs that only launch another one.
_WRAPPERS = {
    "sudo": "admin",
    "doas": "admin",
    "gsudo": "admin",
    "env": "",
    "exec": "",
    "command": "",
    "builtin": "",
    "nohup": "background",
    "setsid": "background",
    "time": "",
    "nice": "",
    "timeout": "",
    "conhost": "hidden",
    "start": "",
    "call": "",
    "forfiles": "",
    "pcalua": "",
}
_SHELLS = {"sh", "bash", "zsh", "dash", "ash", "ksh", "fish", "busybox"}
_INTERPRETERS = {
    "python": "python",
    "python3": "python",
    "py": "python",
    "node": "javascript",
    "deno": "javascript",
    "bun": "javascript",
    "perl": "perl",
    "ruby": "ruby",
    "php": "php",
    "osascript": "applescript",
    "wscript": "vbscript",
    "cscript": "vbscript",
}
# System stores check what they publish. The others let anyone publish anything.
_STORES = {
    "apt", "apt-get", "dnf", "yum", "zypper", "pacman", "apk", "brew", "winget",
    "scoop", "choco", "snap", "flatpak", "port", "rustup",
}  # fmt: skip
_OPEN_REGISTRIES = {
    "npm": ("install", "i", "add", "exec", "x", "create", "init"),
    "pnpm": ("add", "install", "i", "dlx", "create"),
    "yarn": ("add", "dlx", "create", "global"),
    "bun": ("add", "install", "i", "x", "create"),
    "pip": ("install", "download"),
    "pip3": ("install", "download"),
    "pipx": ("install", "run"),
    "uv": ("add", "tool", "pip"),
    "cargo": ("install", "add"),
    "gem": ("install",),
    "go": ("install", "get", "run"),
    "docker": ("run", "pull"),
    "podman": ("run", "pull"),
    "code": ("--install-extension",),
    "claude": ("mcp", "plugin"),
}
_RUN_PACKAGE = {"npx", "bunx", "pnpx", "uvx"}
_SKIP_WORDS = {"install", "run", "add", "tool", "pip", "global", "marketplace", "mcp", "plugin"}


def base_name(name: str) -> str:
    name = name.strip().strip("\"'").replace("\\", "/").rsplit("/", 1)[-1].lower()
    return re.sub(r"\.(exe|com|cmd|bat)$", "", name)


def quote(text: str) -> str:
    return f'"{text}"' if re.search(r"[\s&|<>^]", text) else text


def _option(args: list[Val], *names: str) -> Val | None:
    """Value after an option, or glued to it."""
    for index, arg in enumerate(args):
        text = arg.text
        for name in names:
            if text == name and index + 1 < len(args):
                return args[index + 1]
            if name.startswith("--") and text.startswith(name + "="):
                return known(text[len(name) + 1 :])
    return None


def _file_name(url: str) -> str:
    return re.split(r"[?#]", url)[0].rstrip("/").rsplit("/", 1)[-1] or "index.html"


# Downloads

_CURL_WITH_VALUE = set("AbcCdDeEFhHKmoPQrtTuUwxXyYz")
_CURL_LONG_FLAGS = {
    "--anyauth",
    "--basic",
    "--compressed",
    "--create-dirs",
    "--disable",
    "--fail",
    "--fail-with-body",
    "--get",
    "--globoff",
    "--head",
    "--http1.1",
    "--http2",
    "--include",
    "--insecure",
    "--ipv4",
    "--ipv6",
    "--location",
    "--location-trusted",
    "--no-buffer",
    "--no-progress-meter",
    "--parallel",
    "--progress-bar",
    "--proto-default",
    "--remote-name",
    "--remote-name-all",
    "--remote-time",
    "--remote-header-name",
    "--retry-all-errors",
    "--retry-connrefused",
    "--show-error",
    "--silent",
    "--ssl-no-revoke",
    "--ssl-reqd",
    "--ssl-revoke-best-effort",
    "--sslv2",
    "--sslv3",
    "--tlsv1",
    "--tlsv1.0",
    "--tlsv1.1",
    "--tlsv1.2",
    "--tlsv1.3",
    "--verbose",
    "--netrc",
    "--netrc-optional",
    "--fail-early",
    "--tcp-nodelay",
    "--tcp-fastopen",
    "--path-as-is",
    "--raw",
    "--append",
    "--use-ascii",
    "--digest",
    "--ntlm",
    "--negotiate",
    "--http1.0",
    "--http2-prior-knowledge",
    "--http3",
    "--http3-only",
    "--ca-native",
    "--crlf",
    "--next",
    "--post301",
    "--post302",
    "--post303",
    "--proxytunnel",
    "--remove-on-error",
    "--skip-existing",
    "--clobber",
    "--styled-output",
    "--suppress-connect-headers",
    "--tr-encoding",
    "--version",
    "--junk-session-cookies",
    "--list-only",
    "--ignore-content-length",
    "--doh-insecure",
    "--proxy-insecure",
    "--disable-epsv",
    "--xattr",
}
_CURL_LONG_WITH_ADDRESS = {"--url", "--proxy", "--referer", "--preproxy", "--doh-url"}  # fmt: skip


def _curl(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    urls: list[Val] = []
    output: Val | None = None
    remote_name = sends = head = False
    shown = ""
    world.agent, world.accept = "curl", ""
    index = 0
    while index < len(args):
        arg, text = args[index], args[index].text
        following = args[index + 1] if index + 1 < len(args) else Val.unknown()
        index += 1
        if text.startswith("--"):
            name, _, glued = text.partition("=")
            if name in _CURL_LONG_FLAGS or name.startswith("--no-"):
                remote_name |= name.startswith("--remote-name")
                head |= name == "--head"
                continue
            if not glued and name not in _CURL_LONG_WITH_ADDRESS and re.match(r"https?://", following.text):
                continue  # an option that I do not know, and that takes no value
            value = known(glued) if glued else following
            index += 0 if glued else 1
            if name == "--output":
                output = value
            elif name == "--url":
                urls.append(value)
            elif name == "--write-out":
                shown = value.text
            elif name == "--user-agent" and value.is_known:
                world.agent = value.text
            elif name == "--header" and re.match(r"(?i)accept:", value.text) and value.is_known:
                world.accept = value.text[7:].strip()
            elif name.startswith(("--data", "--form", "--upload", "--json")):
                sends = True
        elif text.startswith("-") and len(text) > 1:
            for place, letter in enumerate(text[1:], 2):
                remote_name |= letter == "O"
                head |= letter == "I"
                if letter not in _CURL_WITH_VALUE:
                    continue
                if text[place:]:
                    value = known(text[place:])
                else:
                    value, index = following, index + 1
                if letter == "o":
                    output = value
                if letter == "w":
                    shown = value.text
                if letter == "A" and value.is_known:
                    world.agent = value.text
                if letter == "H" and re.match(r"(?i)accept:", value.text) and value.is_known:
                    world.accept = value.text[7:].strip()
                sends |= letter in "dFT"
                break
        elif text:
            urls.append(arg)
    result = Val.unknown()
    for url in urls:
        if sends:
            world.emit("upload", line, url=url.text)
        elif re.search(r"%\{(url_effective|redirect_url)\}", shown) and (
                output is None or output.text == "/dev/null"):  # fmt: skip
            result = _written_out(shown, world.follow(url, line), None)
        elif head and shown == "" and output is None:
            result = join(known("HTTP/2 302\r\nlocation: "), world.follow(url, line), known("\r\n"))
        elif output is not None and output.text not in ("-", "/dev/stdout"):
            world.save(url, output, line)
            result = _written_out(shown, Val.unknown(), output) if shown else result
        elif remote_name:
            output = known(_file_name(url.text))
            world.save(url, output, line)
            result = _written_out(shown, Val.unknown(), output) if shown else result
        else:
            result = world.read(url, line)
            if shown:
                result = join(result, _written_out(shown, Val.unknown(), None))
    return result


def _written_out(shown: str, final_url: Val, output: Val | None) -> Val:
    """What curl -w prints once the answer has arrived. The answer is supposed to be a good one."""
    values = {"http_code": known("200"), "response_code": known("200"), "url_effective": final_url,
              "redirect_url": final_url, "filename_effective": output or known(""),
              "stderr": known(""), "stdout": known("")}  # fmt: skip
    parts = [values.get(piece[2:-1], Val.unknown()) if piece.startswith("%{") else known(piece.replace("\\n", "\n"))
             for piece in re.split(r"(%\{[^}]*\})", shown) if piece]  # fmt: skip
    return join(*parts)


def _wget(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    urls: list[Val] = []
    output: Val | None = None
    folder = ""
    world.agent, world.accept = "curl", ""
    index = 0
    while index < len(args):
        arg, text = args[index], args[index].text
        index += 1
        if text.startswith("--output-document="):
            output = known(text.partition("=")[2])
        elif text.startswith("--post"):
            world.emit("upload", line, url=args[-1].text)
            return Val.unknown()
        elif re.fullmatch(r"-[a-zA-Z]*O.*", text):
            glued = text.partition("O")[2]
            output = known(glued) if glued else args[index] if index < len(args) else None
            index += 0 if glued else 1
        elif text in ("-P", "--directory-prefix") and index < len(args):
            folder = args[index].text + "/"
            index += 1
        elif text in ("-t", "-T", "-U", "-o", "-a", "--header", "--tries") and index < len(args):
            index += 1
        elif not text.startswith("-"):
            urls.append(arg)
    result = Val.unknown()
    for url in urls:
        if output is not None and output.text in ("-", "/dev/stdout"):
            result = world.read(url, line)
        else:
            world.save(url, output or known(folder + _file_name(url.text)), line)
    return result


def _certutil(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    words = [arg.text.lower().lstrip("-/") for arg in args]
    plain = [arg for arg in args if not re.match(r"[-/]", arg.text)]
    if "urlcache" in words or "verifyctl" in words:
        for index, arg in enumerate(plain):
            if "://" in arg.text:
                target = plain[index + 1] if index + 1 < len(plain) else None
                world.save(arg, target or known(_file_name(arg.text)), line)
    elif words and any(word in ("decode", "decodehex") for word in words) and len(plain) >= 2:
        found = world.origin_of(plain[0].text)
        world.write(plain[-1], Val.unknown(found.url if found else ""), line)
        world.act("encoded_file", line, plain[0].text)
    return Val.unknown()


def _bitsadmin(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    for index, arg in enumerate(args[:-1]):
        if "://" in arg.text:
            world.save(arg, args[index + 1], line)
    return Val.unknown()


# Interpreters

_PS_OPTIONS = {
    "command": True, "encodedcommand": True, "file": True, "windowstyle": True,
    "executionpolicy": True, "inputformat": True, "outputformat": True, "version": True,
    "workingdirectory": True, "configurationname": True, "psconsolefile": True,
    "encodedarguments": True, "settingsfile": True, "custompipename": True,
    "noprofile": False, "nologo": False, "noninteractive": False, "noexit": False,
    "sta": False, "mta": False, "login": False, "help": False,
}  # fmt: skip
_PS_SHORT = {"c": "command", "e": "encodedcommand", "ec": "encodedcommand", "f": "file",
             "w": "windowstyle", "ep": "executionpolicy", "ex": "executionpolicy",
             "nop": "noprofile", "noni": "noninteractive"}  # fmt: skip


def _powershell(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    index = 0
    while index < len(args):
        text = args[index].text
        if not re.match(r"[-/–—][a-zA-Z]", text):
            break
        word, _, glued = text[1:].lower().partition(":")
        name = _PS_SHORT.get(word) or next((o for o in _PS_OPTIONS if o.startswith(word)), "")
        index += 1
        if not _PS_OPTIONS.get(name):
            continue
        rest = args[index:]
        value = known(glued) if glued else rest[0] if rest else Val.unknown()
        if name == "command":
            if rest and rest[0].text == "-" and pipe:
                break
            code = join(*[p for arg in rest for p in (arg, known(" "))][:-1]) if rest else value
            world.execute_text(code, "powershell", line, flags)
            return Val.unknown()
        if name == "encodedcommand":
            from .unwrap import open_blob

            layer = open_blob(value.text) if value.is_known else None
            if value.is_known and value.text not in world.encoded_here:
                world.act("encoded_command", line, layer.text[:200] if layer else value.text[:80])
            code = known(layer.text) if layer else Val.unknown()
            world.execute_text(code, "powershell", line, flags)
            return Val.unknown()
        if name == "file":
            if value.text != "-":
                world.execute_path(value, line, flags, "powershell")
                return Val.unknown()
            break
        if name == "windowstyle" and value.text.lower() in ("hidden", "1", "h", "hid"):
            flags |= {"hidden"}
        index += 0 if glued else 1
    if pipe is not None:
        world.execute_text(pipe, "powershell", line, flags)
    elif index < len(args):
        code = join(*[p for arg in args[index:] for p in (arg, known(" "))][:-1])
        world.execute_text(code, "powershell", line, flags)
    return Val.unknown()


def _cmd(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    for index, arg in enumerate(args):
        match = re.match(r"/[ckr]", arg.text, re.IGNORECASE)
        if match:
            rest = [arg.text[2:], *(a.text if len(args) == index + 2 else quote(a.text)
                                    for a in args[index + 1 :])]  # fmt: skip
            code = " ".join(part for part in rest if part)
            world.execute_text(Val((code,)), "batch", line, flags)
            return Val.unknown()
    if pipe is not None:
        world.execute_text(pipe, "batch", line, flags)
    return Val.unknown()


def _shell(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    given: list[Val] = []
    for index, arg in enumerate(args):
        text = arg.text
        if re.fullmatch(r"-[a-z]*c", text):
            if index + 1 < len(args):
                world.execute_text(args[index + 1], "shell", line, flags)
            return Val.unknown()
        if text in ("--version", "--help", "-n"):
            return Val.unknown()
        if text == "-" or text == "/dev/stdin" or re.fullmatch(r"-[a-z]*s", text):
            given = args[index + 1 :]
            given = given[1:] if given and given[0].text == "--" else given
            break
        if text.startswith(("-", "+")):
            continue
        if arg.origin:
            world.execute_text(arg, "shell", line, flags)
        elif pipe is None or not text.startswith(HOLE):
            world.execute_path(arg, line, flags, "shell", tuple(args[index + 1 :]))
        return Val.unknown()
    if pipe is not None:
        world.execute_text(pipe, "shell", line, flags, tuple(given))
    return Val.unknown()


def _interpreter(language: str) -> Callable[..., Val]:
    def run(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
        for index, arg in enumerate(args):
            text = arg.text
            if text in ("-c", "-e", "-r", "--eval", "eval") and index + 1 < len(args):
                world.execute_text(args[index + 1], language, line, flags)
                return Val.unknown()
            if text == "-m" and index + 1 < len(args):
                run_program(world, args[index + 1].text, args[index + 2 :], pipe, line, flags)
                return Val.unknown()
            if text == "-":
                break
            if text.startswith("-") or text.lower().startswith("//"):
                continue
            if re.match(r"https?://", text):
                world.execute_text(world.read(arg, line), language, line, flags)
            elif arg.origin:
                world.execute_text(arg, language, line, flags)
            else:
                world.execute_path(arg, line, flags, language)
            return Val.unknown()
        if pipe is not None:
            world.execute_text(pipe, language, line, flags)
        return Val.unknown()

    return run


def _mshta(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    target = join(*args) if args else Val.unknown()
    if re.match(r"\s*https?://", target.text, re.IGNORECASE):
        page = world.read(target, line)
        world.act("page_as_program", line, target.text)
        world.execute_text(Val(page.options, target.text), "html", line, flags)
    elif re.match(r"\s*(java|vb)script:", target.text, re.IGNORECASE):
        world.act("page_as_program", line, target.text[:120])
        world.execute_text(target, "javascript", line, flags)
    else:
        world.execute_path(target, line, flags, "html")
    return Val.unknown()


def _remote_library(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    for arg in args:
        remote = re.search(r"(?:/i:)?(https?://\S+)", arg.text, re.IGNORECASE)
        share = re.match(r"\\\\[^\\]+\\", arg.text)
        if remote or share:
            url = known(remote[1] if remote else arg.text)
            world.read(url, line)
            world.act("remote_library", line, arg.text)
            world.execute_text(Val.unknown(url.text), "", line, flags)
        elif arg.text.lower().endswith((".dll", ".sct", ".cpl", ".ocx")) or "," in arg.text:
            world.execute_path(known(arg.text.split(",")[0]), line, flags)
    return Val.unknown()


def _msiexec(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    if any(arg.text.lower() in ("/q", "/qn", "/quiet", "-qn", "/passive") for arg in args):
        flags |= {"hidden", "silent"}
    for arg in args:
        if re.match(r"https?://", arg.text, re.IGNORECASE):
            world.read(arg, line)
            world.execute_text(Val.unknown(arg.text), "", line, flags)
        elif not arg.text.startswith(("/", "-")):
            world.execute_path(arg, line, flags)
    return Val.unknown()


# Files


def _tar(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    target = _option(args, "-C", "--directory") or known(".")
    first = args[0].text if args else ""
    if not (re.match(r"[a-zA-Z]*x", first) or any(re.match(r"-[a-zA-Z]*x|--extract$", a.text) for a in args)):
        return Val.unknown()
    source = _option(args, "-f", "--file")
    for index, arg in enumerate(args[:-1]):
        if source is None and re.fullmatch(r"-?[a-zA-Z]*f", arg.text):
            source = args[index + 1]
    if source is not None and source.text != "-":
        if any(re.fullmatch(r"-[a-zA-Z]*O[a-zA-Z]*|--to-stdout", arg.text) for arg in args):
            found = world.origin_of(source.text)
            return Val.unknown(found.url if found else "")
        world.extract(source, target, line)
    elif pipe is not None and pipe.origin:
        world.save(Val((pipe.origin,)), known("piped.tar"), line)
        world.extract(known("piped.tar"), target, line)
    return Val.unknown()


def _unzip(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    password = _option(args, "-P")
    target = _option(args, "-d") or known(".")
    for index, arg in enumerate(args[:-1]):
        if re.fullmatch(r"-[a-zA-Z]*d", arg.text):
            target = args[index + 1]
    skip = {id(password), id(target)}
    for arg in args:
        if not arg.text.startswith("-") and id(arg) not in skip:
            world.extract(arg, target, line, password.text if password else "")
            break
    return Val.unknown()


def _decompress(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    """gunzip x.gz gives x; with -c it prints it."""
    files = [arg for arg in args if not arg.text.startswith("-")]
    if not files:
        return pipe if pipe is not None and pipe.origin else Val.unknown()
    found = world.origin_of(files[0].text)
    options = "".join(arg.text for arg in args if re.fullmatch(r"-[a-zA-Z]+", arg.text))
    if "c" in options:
        return Val.unknown(found.url if found else "")
    target = _option(args, "-o") or known(re.sub(r"\.(gz|xz|zst|bz2|lz4)$", "", files[0].text))
    world.move(files[0], target, line)
    return known("")


def _seven_zip(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    plain = [arg for arg in args if not arg.text.startswith("-")]
    glued = {arg.text[1:2].lower(): arg.text[2:] for arg in args if arg.text.startswith("-")}
    if len(plain) >= 2 and plain[0].text.lower() in ("x", "e"):
        password = glued.get("p", "").strip("\"'")
        world.extract(plain[1], known(glued.get("o", ".").strip("\"'")), line, password)
    return Val.unknown()


def _move(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    plain = [arg for arg in args if not re.match(r"-|/[a-zA-Z]$", arg.text)]
    folder = _option(args, "-t")
    if len(plain) >= 2:
        target = folder or plain[-1]
        for source in plain[:-1]:
            world.move(source, target, line)
    return Val.unknown()


def _git(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    folder = known(world.cwd)
    index = 0
    while index < len(args) and args[index].text.startswith("-"):  # git -C dir clone...
        text = args[index].text
        if text.startswith("--git-dir="):
            folder = known(text.partition("=")[2].removesuffix("/.git"))
        if text in ("-C", "-c", "--git-dir", "--work-tree") and index + 1 < len(args):
            folder = args[index + 1] if text == "-C" else folder
            index += 1
        index += 1
    verb, rest = (args[index].text, args[index + 1 :]) if index < len(args) else ("", [])
    words = [arg for arg in rest if not arg.text.startswith("-")]
    source = next((a for a in words if re.search(r"://|^[\w.-]+@|^[^\s+*]+/[^\s*]+$", a.text)), None)
    if source is None:
        return Val.unknown()
    if verb == "clone":
        after = words[words.index(source) + 1 :]
        world.clone(source, after[-1] if after else known(_file_name(source.text).removesuffix(".git")), line)
    elif verb == "remote" or (verb == "config" and any("remote." in arg.text for arg in words)):
        world.clone(source, folder, line)
    return Val.unknown()


def _cat(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    files = [arg for arg in args if not arg.text.startswith("-")]
    if not files:
        return pipe or Val.unknown()
    return files[0] if files[0].origin else world.content(files[0])


def _tee(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    content = pipe or Val.unknown()
    for arg in args:
        if not arg.text.startswith("-"):
            check_startup_file(world, arg.text, content.text, line)
            world.write(arg, content, line)
    return content


def _base64(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    from .sniff import script_language
    from .unwrap import open_blob

    if pipe is None or not any(re.match(r"-[a-zA-Z]*[dD]|--decode", arg.text) for arg in args):
        return Val.unknown()
    layer = open_blob(pipe.text) if pipe.is_known else None
    if layer is None:
        return Val.unknown(pipe.origin)
    if pipe.origin and not script_language(layer.text):  # often a signature
        world.decoded.add(layer.text.strip())
    else:
        world.act("encoded_code", line, layer.text[:200])
    return known(layer.text)


# System settings

_STARTUP_FILES = re.compile(
    r"\.(bashrc|zshrc|profile|bash_profile|zprofile|zshenv)$|/etc/profile|start menu/programs/startup"
    r"|/launch(agents|daemons)/|/autostart/|/etc/cron|/systemd/",
    re.IGNORECASE,
)


def check_startup_folder(world: World, path: str, line: int) -> None:
    if re.search(r"start menu[\\/]programs[\\/]startup", path, re.IGNORECASE):
        world.act("starts_with_computer", line, path)


def check_startup_file(world: World, path: str, content: str, line: int) -> None:
    path = path.replace("\\", "/")
    if path.endswith("/etc/ld.so.preload"):
        world.act("loads_everywhere", line, content.strip()[:80] or path)
    if path.endswith("authorized_keys"):
        world.act("opens_the_door", line, content.strip()[:80] or path)
    if not _STARTUP_FILES.search(path):
        return
    if re.search(r"(curl|wget|iwr|irm|base64|/dev/tcp)", content):
        world.act("starts_with_computer", line, path)
    elif re.search(r"startup|launch|autostart|cron|systemd", path, re.IGNORECASE):
        world.act("installs_service", line, path)


def _schtasks(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    if any(arg.text.lower() == "/create" for arg in args):
        action = _option(args, "/tr", "/TR")
        world.act("starts_with_computer", line, action.text if action else "")
        if action is not None:
            world.execute_text(action, "batch", line)
    return Val.unknown()


def _net(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    """`net use Z: \\\\server\\share` gives a letter to a folder of another computer: what runs from Z: comes from there."""
    far = [arg.text for arg in args[1:] if world.lost(arg.text)]
    if args and args[0].text.lower() == "use" and far:
        world.gap("unknown_origin", line, far[0])
    return Val.unknown()


def _explorer(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    for arg in args:
        if world.lost(arg.text):
            world.gap("unknown_origin", line, arg.text)
    return Val.unknown()


def _reg(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    if args and args[0].text.lower() == "add" and len(args) > 1:
        check_registry(world, args[1].text, " ".join(arg.text for arg in args[2:]), line)
    return Val.unknown()


def check_registry(world: World, key: str, data: str, line: int) -> None:
    key, data = key.lower().replace("/", "\\"), data.lower()
    if re.search(r"currentversion\\(run|runonce|policies\\explorer\\run)$|\\winlogon$", key):
        world.act("starts_with_computer", line, key)
        command = re.search(r"/d (.+?)( /f)?$", data)
        if command and re.search(r"https?:|powershell|mshta|cmd", command[1]):
            world.execute_text(known(command[1]), "batch", line)
    elif "windows defender" in key and re.search(r"disable|exclusion", key + data):
        world.act("antivirus_off", line, key)
    elif "enablelua" in data or "enablelua" in key:
        world.act("protection_off", line, "EnableLUA")


def _sc(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    text = " ".join(arg.text for arg in args).lower()
    if re.search(r"\b(windefend|wdfilter|sense|mpssvc|wscsvc)\b", text):
        if re.search(r"\b(stop|delete|disabled)\b", text):
            world.act("antivirus_off", line, text)
    elif re.match(r"create\b", text):
        world.act("installs_service", line, text[:80])
    return Val.unknown()


def _netsh(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    text = " ".join(arg.text for arg in args).lower()
    if "firewall" in text and re.search(r"state off|opmode (mode=)?disable", text):
        world.act("protection_off", line, text)
    return Val.unknown()


def _service(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    if any(arg.text in ("enable", "load", "bootstrap", "-") for arg in args):
        world.act("installs_service", line, " ".join(arg.text for arg in args)[:80])
    return Val.unknown()


def _crontab(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    if any(arg.text in ("-l", "-r") for arg in args):
        return known("")
    files = [arg for arg in args if not arg.text.startswith("-")]
    table = world.content(files[0]) if files else pipe or Val.unknown()
    rule, evidence = "installs_service", "crontab"
    for row in table.text.splitlines():
        found = re.match(r"\s*(?:@\w+|(?:[\d*/,-]+\s+){5})\s*(\S.*)", row)
        if found and re.search(r"\b(curl|wget|base64)\b|/dev/tcp|/tmp/", found[1]):
            rule, evidence = "starts_with_computer", found[1]
            world.execute_text(known(found[1]), "shell", line)
    world.act(rule, line, evidence)
    return Val.unknown()


def _name_server(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    """The answer is text chosen by the owner of the name."""
    name = next(
        (arg.text for arg in args if re.search(r"\w\.\w|@", arg.text) and arg.text[:1] not in "-+"), ""
    )
    return Val.unknown(f"dns://{name}")


def _finger(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    return Val.unknown(f"finger://{args[-1].text}" if args else "")


def _new_source(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    words = [arg.text for arg in args if not arg.text.startswith("-")]
    if words:
        world.act("adds_source", line, words[-1])
    return Val.unknown()


def _dscl(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    if any("authonly" in arg.text.lower() for arg in args):  # tries the password that was just typed
        world.act("asks_password", line, "dscl " + " ".join(arg.text for arg in args))
    return Val.unknown()


def _by_windows(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    """A signed script of Windows that runs what follows the first ";"."""
    code = args[0].text.partition(";")[2] if args else ""
    if code:
        world.act("disguised_command", line, args[0].text[:200])
        world.execute_text(known(code), "powershell", line, flags | {"hidden"})
    return Val.unknown()


def _wevtutil(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    if args and args[0].text.lower() in ("cl", "clear-log"):
        world.act("erases_traces", line, " ".join(arg.text for arg in args))
    return Val.unknown()


def _xattr(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    text = " ".join(arg.text for arg in args)
    if "quarantine" in text or re.search(r"-\w*c", text):
        world.act("quarantine_removed", line, text[:80])
    return Val.unknown()


def _netcat(world: World, args: list[Val], pipe: Val | None, line: int, flags: Flags) -> Val:
    if any(re.fullmatch(r"-\w*[ec]\w*|--(exec|sh-exec)", arg.text) for arg in args):
        world.act("remote_control", line, " ".join(arg.text for arg in args))
    return Val.unknown()


# Packages


_PACKAGE_OPTIONS = {
    "--python", "-p", "--with", "--index-url", "-i", "--extra-index-url", "--index", "--registry", "--prefix",
    "--target", "-t", "--root", "--version", "--constraint", "-c", "--find-links", "-f", "--cache", "--loglevel", "-o",
}  # fmt: skip


def _image(words: list[str]) -> list[str]:
    """The image in: docker run [options, most of them with a value] IMAGE [command]."""
    place = next((index for index, word in enumerate(words) if word in ("run", "pull")), len(words)) + 1
    while place < len(words) and words[place].startswith("-"):
        alone = (
            "=" in words[place] or words[place] in _DOCKER_ALONE or re.fullmatch(r"-[ditP]+", words[place])
        )
        place += 1 if alone else 2
    return words[place : place + 1]


_DOCKER_ALONE = {"--rm", "--privileged", "--detach", "--interactive", "--tty", "--init", "--read-only", "--quiet", "-q",
                 "--publish-all", "--no-healthcheck", "--oom-kill-disable", "--all-tags", "-a"}  # fmt: skip


def _package(world: World, name: str, args: list[Val], line: int) -> Val | None:
    asked = _option(args, "--from", "--package")  # uvx --from PACKAGE program
    if asked is not None and name in ("uv", "uvx", "npx", "pipx"):
        world.emit("package", line, name=name, detail=asked.text)
        return Val.unknown()
    words = [arg.text for before, arg in zip([known(""), *args], args, strict=False)
             if not arg.text.startswith("-") and before.text not in _PACKAGE_OPTIONS]  # fmt: skip
    if name in _RUN_PACKAGE:
        if words:
            world.emit("package", line, name=name, detail=words[0])
        return Val.unknown()
    if name in _STORES:
        verbs = [arg.text for arg in args if not arg.text.startswith("-")]
        if verbs[:1] == ["tap"] or verbs[1:2] == ["add"]:  # brew tap, scoop bucket add, choco source add
            world.act("adds_source", line, verbs[-1])
            return Val.unknown()
        if any(word in ("install", "add", "-S", "-Sy") for word in [a.text for a in args]):
            detail = " ".join(word for word in words if word not in ("install", "add"))
            world.emit("package", line, name=name, detail=detail, flags=frozenset({"store"}))
        return Val.unknown()
    verbs = _OPEN_REGISTRIES.get(name)
    if verbs is None:
        return None
    if not any(arg.text in verbs for arg in args):
        return None
    wanted = [word for word in words if word not in verbs and word not in _SKIP_WORDS]
    if name in ("docker", "podman"):
        wanted = [word for word in _image([arg.text for arg in args]) if word]
    if wanted and re.match(r"(git\+)?https?://", wanted[0]):
        address = re.sub(r"^git\+|[@#][^/]*$", "", wanted[0])
        if wanted[0].startswith("git+") or address.endswith(".git"):
            world.clone(known(address), known(_file_name(address)), line)
        else:
            world.read(known(address), line)
            world.emit("execute", line, url=address, flags=frozenset({"installed"}))
    if wanted:
        world.emit("package", line, name=name, detail=wanted[0])
    return Val.unknown()


_PROGRAMS: dict[str, Callable[..., Val]] = {
    "curl": _curl,
    "wget": _wget,
    "certutil": _certutil,
    "bitsadmin": _bitsadmin,
    "powershell": _powershell,
    "pwsh": _powershell,
    "cmd": _cmd,
    "mshta": _mshta,
    "regsvr32": _remote_library,
    "rundll32": _remote_library,
    "msiexec": _msiexec,
    "tar": _tar,
    "bsdtar": _tar,
    "unzip": _unzip,
    **{
        name: _decompress
        for name in ("gunzip", "gzip", "unxz", "xz", "zstd", "unzstd", "bunzip2", "bzip2", "lz4")
    },
    "zcat": lambda world, args, pipe, line, flags: _decompress(
        world, [known("-c"), *args], pipe, line, flags
    ),
    "7z": _seven_zip,
    "7za": _seven_zip,
    "7zr": _seven_zip,
    "mv": _move,
    "cp": _move,
    "ln": _move,
    "install": _move,
    "move": _move,
    "copy": _move,
    "ren": _move,
    "git": _git,
    "cat": _cat,
    "type": _cat,
    "tee": _tee,
    "base64": _base64,
    "schtasks": _schtasks,
    "net": _net,
    "explorer": _explorer,
    "reg": _reg,
    "sc": _sc,
    "netsh": _netsh,
    "systemctl": _service,
    "launchctl": _service,
    "crontab": _crontab,
    "dscl": _dscl,
    "add-apt-repository": _new_source,
    "syncappvpublishingserver.vbs": _by_windows,
    "nslookup": _name_server,
    "dig": _name_server,
    "host": _name_server,
    "finger": _finger,
    "wevtutil": _wevtutil,
    "xattr": _xattr,
    "nc": _netcat,
    "ncat": _netcat,
    "netcat": _netcat,
    **{name: _shell for name in _SHELLS},
    **{name: _interpreter(language) for name, language in _INTERPRETERS.items()},
}


# The options of these programs that are followed by a value.
WITH_VALUE = {
    "sudo": {"-u", "-g", "-p", "-C", "-h", "-r", "-t", "-T", "-U", "-D"},
    "doas": {"-u", "-C"},
    "env": {"-u", "-C"},
    "exec": {"-a"},
    "nice": {"-n"},
    "ionice": {"-c", "-n"},
    "time": {"-o", "-f"},
    "timeout": {"-s", "-k"},
    "xargs": {"-I", "-L", "-n", "-P", "-d", "-a", "-s", "-E"},
}


def _unwrap(name: str, args: list[Val]) -> tuple[str, list[Val]] | None:
    """The command behind sudo, env, start..."""
    takes_value = WITH_VALUE.get(name, set())
    index = 0
    while index < len(args):
        text = args[index].text
        if text in takes_value or text.lower() == "/d":
            index += 2
        elif name == "pcalua" and text.lower() == "-a" and index + 1 < len(args):
            rest = [arg for arg in args[index + 2 :] if arg.text.lower() not in ("-c", "-d")]
            return args[index + 1].text, rest
        elif (
            text.startswith("-")
            or re.fullmatch(r"[A-Za-z_]\w*=.*", text, re.DOTALL)
            or (name == "start" and (text.startswith("/") or text == "" or " " in text))
            or (name == "timeout" and re.fullmatch(r"[\d.]+[smhd]?", text))
        ):
            index += 1
        elif name == "forfiles" and text.lower() in ("/p", "/m", "/c"):
            index += 1 if text.lower() == "/c" else 2
        else:
            return text, args[index + 1 :]
    return None


def run_program(
    world: World,
    name: str,
    args: list[Val],
    pipe: Val | None,
    line: int,
    flags: Flags = NO_FLAGS,
) -> Val | None:
    """Record what this program does. None means that the program is not known here."""
    short = base_name(name)
    harm = damage.harm(world, short, [arg.text for arg in args])
    if harm:
        world.act(harm[0], line, harm[1])
    if short in _WRAPPERS:
        if short == "start" and any(arg.text.lower() == "/min" for arg in args):
            flags |= {"hidden"}
        inner = _unwrap(short, args)
        if inner is None:
            return Val.unknown()
        if _WRAPPERS[short]:
            flags |= {_WRAPPERS[short]}
        if world.execute_path(known(inner[0]), line, flags):
            return Val.unknown()
        return run_program(world, inner[0], inner[1], pipe, line, flags) or Val.unknown()
    package = _package(world, short, args, line)
    if package is not None:
        return package
    program = _PROGRAMS.get(short)
    return program(world, args, pipe, line, flags) if program else None
