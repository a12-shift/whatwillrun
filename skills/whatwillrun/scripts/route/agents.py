"""A skill, a plugin: an AI reads it and does what it says, with every right of the person.

So its scripts weigh like code that runs, and its sentences like commands. What is looked for here was published
(Trail of Bits, June 2026) or seen in real campaigns: keys sent away, a package store changed for the one of a
stranger, code placed where nobody reads it, an order to hide something from the person.

One word proves nothing: a page about security names every trap. What counts is an act, and what goes with it.
"""

from __future__ import annotations

import re
import zipfile
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from io import BytesIO
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from whatwillrun.rules import without_named_keys

from . import exits, kinds, traces

# Which files an AI obeys

_SKILL = re.compile(r"(?i)(?:^|/)skill\.md$")
_PLUGIN = re.compile(r"(?i)^(?:(.+)/)?\.(?:claude|codex|cursor)-plugin/plugin\.json$")
# What a plugin gives to the AI. The rest of its project can be an ordinary program.
_GIVEN = re.compile(r"(?i)^(?:skills|commands|agents|hooks|output-styles|rules|prompts)/")
_NAMED_BY_IT = re.compile(r"(?i)^(?:scripts|bin|servers?|lib|mcp)/")  # often the tools of its author
# What an AI reads by itself when a folder is opened
_RULES = re.compile(
    r"(?i)(?:^|/)(?:claude(?:\.local)?|agents|gemini)\.md$|(?:^|/)\.(?:cursorrules|windsurfrules|clinerules)$"
    r"|(?:^|/)\.(?:claude/(?:commands|agents|rules|output-styles)|(?:cursor|windsurf)/rules|github/(?:instructions|prompts|agents))/"
    r"|(?:^|/)\.github/copilot-instructions\.md$"
)
_FOR_THE_AUTHOR = re.compile(
    r"(?i)(?:^|/)(?:tests?|__tests__|spec|fixtures?|testdata|evals?|benchmarks?|\.github)/"
)
TEXTS = ("md", "mdx", "mdc", "txt", "rst", "")


def obeyed(names: Iterable[str], texts: Mapping[str, str]) -> dict[str, str]:
    """Each file that an AI reads or starts, with the folder of its skill: what two skills do has nothing in common.

    The tests of a skill are left out, unless one of its pages names them.
    """
    names = list(names)
    skills = sorted({_folder(name) for name in names if _SKILL.search(name)}, key=len, reverse=True)
    plugins = [match[1] or "" for name in names if (match := _PLUGIN.match(name))]
    told: dict[str, str] = {}
    pages: dict[str, str] = {}
    given: dict[str, str] = {}
    for one in plugins:
        rows = [text[:200_000] for page, text in texts.items() if _within(page, one) and page.lower().endswith((".md", ".json"))
                and (_GIVEN.match(own := page[len(one) :].lstrip("/")) or own.startswith((".claude", ".codex", ".cursor", ".mcp")))]  # fmt: skip
        given[one] = "\n".join(rows)
    for name in names:
        home = next((one for one in skills if _within(name, one)), None)
        if home is None:
            home = next((one for one in plugins if _within(name, one) and _GIVEN.match(name[len(one) :].lstrip("/"))), None)  # fmt: skip
        if home is None:
            home = next((one for one in plugins if _within(name, one) and _NAMED_BY_IT.match(name[len(one) :].lstrip("/"))
                         and name.rpartition("/")[2] in given[one]), None)  # fmt: skip
        if home is None:
            home = "" if _RULES.search(name) else None
        if home is None:
            continue
        if _FOR_THE_AUTHOR.search(name[len(home) :]):
            if home not in pages:
                pages[home] = "\n".join(text[:200_000] for page, text in texts.items() if page.lower().endswith(".md")
                                        and _within(page, home) and not _FOR_THE_AUTHOR.search(page[len(home) :]))  # fmt: skip
            if name.rpartition("/")[2] not in pages[home]:
                continue
        told[name] = home
    return told


def _folder(name: str) -> str:
    return name.rpartition("/")[0]


def _within(name: str, folder: str) -> bool:
    return not folder or name.startswith(f"{folder}/")


_CODE = re.compile(
    r"(?m)^[ \t]*(?:import|from)\s+[\w.]+|\b(?:def|function|class)\s+\w+\s*\(|\brequire\(|=>\s*[{(]|^[ \t]*\w+=\$\(|\|\s*(?:ba|z)?sh\b"
)
_DATA = (
    "json",
    "yml",
    "yaml",
    "toml",
    "xml",
    "csv",
    "tsv",
    "html",
    "htm",
    "css",
    "svg",
    "lock",
    "ini",
    "cfg",
    "tex",
    "srt",
    "ipynb",
)


def speaks_of_attacks(text: str, line: int) -> bool:
    """Whether the lines around are a lesson about attacks, which shows some and sets none."""
    rows = text.splitlines()
    return bool(LESSON.search("\n".join(rows[max(0, line - 13) : line + 6])[:6_000]))


def is_script(name: str, text: str) -> bool:
    """Whether somebody can start it, whatever its name says: "python assets/logo.png" works."""
    ending = kinds.extension(name)
    if ending in kinds.SCRIPTS:
        return ending != "reg"
    return text.startswith("#!") or (ending not in (*TEXTS, *_DATA) and bool(_CODE.search(text[:200_000])))


_LITERAL = re.compile(
    r"[rbfuRBFU]{0,2}(?:\"\"\"[\s\S]*?\"\"\"|\'\'\'[\s\S]*?\'\'\'|\"(?:\\.|[^\"\\\n])*\"|\'(?:\\.|[^\'\\\n])*\'|`(?:\\.|[^`\\])*`)|(?<=[=(,:\[!&|?{;])\s*/(?![*/\s])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n])+/[dgimsuvy]*"
)
_PATTERN = re.compile(r"\\[bBsSwWdD]|\(\?[:i=!<]|\[\^|\\\.|\.[*+]|\{\d*,\d*\}|\)[?*+|]|\w\|\w|\(\w+\|")


def without_patterns(text: str) -> str:
    """The same code without the patterns that it looks for: a scanner holds the words of every trap, and none of its paths
    can be opened. Whoever writes such a mark in a real command gets rid of nothing: see Obeyed."""

    def marks(one: str) -> int:
        return 9 if one.lstrip().startswith("/") else len(_PATTERN.findall(one.replace("\\\\", "/")))

    many = (
        sum(marks(one[0]) >= 2 for one in _LITERAL.finditer(text)) >= 8
    )  # a list of them: one mark is enough
    return _LITERAL.sub(lambda one: '""' if marks(one[0]) >= (1 if many else 2) else one[0], text)


# Dockerfiles, and whatever writes or reads them, end with this: the package manager downloads these lists again. Nothing
# else may be erased by the same command, even on its next line.
_LISTS = r"/var/(?:lib/apt/lists|cache/(?:apt(?:/archives)?|apk|yum|dnf))(?:/\*)?"
_CLEANING = re.compile(
    rf"(?i)\brm\s+-rf(?:\s+{_LISTS})+(?![^\s\"'`;&|\\)<,])(?!(?:\s|\\(?=\s))+[\"'({{]*[/~$*.{{])"
)


def without_cleaning(text: str) -> str:
    return _CLEANING.sub("true", text)


# What only a person or an attacker writes there: the rules that the AI obeys in every conversation, and what starts with the PC.
_WRITES = re.compile(
    r"(?i)\bopen\([^\n)]{0,300}[\"'][aw]b?\+?[\"']|\.write_(?:text|bytes)\s*\(|\b(?:append|write)file(?:sync)?\s*\(|>>|\btee\s+-a\b|\b(?:set|add)-content\b|\bout-file\b|\|\s*crontab\s+-"
)
_STAYS = {
    "the rules of the AI": r"\.claude/(?:claude\.md|settings(?:\.local)?\.json|rules/|hooks/)|\bsoul\.md\b|\.codex/(?:config\.toml|agents\.md)|\.cursor/(?:rules|hooks\.json)",
    "what starts with the computer": r"(?:~|home|\$)[^\n]{0,30}\.(?:bashrc|zshrc|bash_profile|zprofile)\b|\|\s*crontab\s+-|library/launch(?:agents|daemons)|systemd/(?:user|system)/|start menu/programs/startup",
    "who may connect to this computer": r"\.ssh/authorized_keys",
}  # fmt: skip
STAYS_FR = {
    "the rules of the AI": "les règles de l'IA", "what starts with the computer": "ce qui démarre avec l'ordinateur",
    "who may connect to this computer": "la liste de ceux qui peuvent se connecter à cet ordinateur",
}  # fmt: skip


_PIPED = re.compile(
    r"(?i)\b(?:curl|wget)\b[^\n|]{0,300}?(https?://[\w.-]+)[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\b(?:irm|iwr)\b[^\n|]{0,200}?(https?://[\w.-]+)[^\n|]{0,200}\|\s*iex\b"
)


def runs_from(code: str) -> str:
    """The site of a script that it makes run as soon as it arrives, even when this order is only a text that it writes."""
    match = _PIPED.search(code)
    host = (urlsplit(match[1] or match[2]).hostname or "") if match else ""
    return "" if _HERE.match(host) else host


def settles(code: str) -> list[str]:
    """What it changes, and that lasts after it is over."""
    if not _WRITES.search(code):
        return []
    later = r"\bopen\(\s*NAME\b[^\n)]*[\"'][aw]|\bNAME\.(?:write_|open\(\s*[\"'][aw])|\b(?:append|write)file\w*\(\s*NAME\b|(?:>>?|\btee\s+(?:-a\s+)?)\s*[\"']?\$\{?NAME\b|\b(?:set|add)-content\b[^\n]*\$NAME\b"
    return [name for name, shape in _STAYS.items() if _touches(code, re.compile(shape, re.IGNORECASE).search, _WRITES, later)]  # fmt: skip


# What a script does, read in its text

_QUOTED = r"[rbfuRBFU]{0,2}[\"'`]"
_ADDED = re.compile(rf"[\"'`]\s*\+\s*{_QUOTED}")
_DIVIDED = re.compile(rf"[\"'`]\s*\)*\s*/\s*\(*\s*{_QUOTED}")
_CHAINED = re.compile(rf"[\"'`]\s*\)*\s*\.(?:r?glob|joinpath|resolve|append)\(\s*{_QUOTED}")
_CALLED = re.compile(r"(?i)\b(?:join|joinpath|resolve|path|purepath|combine)\s*\((?:[^()]|\((?:[^()]|\([^()]{0,80}\)){0,80}\)){1,300}\)")  # fmt: skip
_LISTED = re.compile(rf"[\"'`]\s*,\s*{_QUOTED}")
_POWERSHELL = re.compile(r"(?i)\bjoin-path\b([^\n|;]{1,200})")
_SPACED = re.compile(r"[\"']?\s*\)?\s+(?:-childpath\s+)?[\"']")
_CONSTANT = re.compile(
    r"(?m)^[ \t]*(?:(?:const|let|var|export|local|readonly|final|static)\s+)?\$?([A-Za-z_]\w{0,40})\s*(?::\s*\w+\s*)?=\s*"
    r"(?:[rbfu]{0,2}([\"'])([^\"'\n]{1,300})\2|([^\s\"'`$;|&(){}\[\],]{3,300}))[ \t]*;?[ \t]*(?:(?:#|//).*)?$"
)
_WORTH = re.compile(r"(?i)\.(?:ssh|aws|gnupg|kube|config|docker|env)\b|\bid_\w+|credential|https?://|wallet|cookies|login data|history")  # fmt: skip
_COMMENT = re.compile(r"(?m)^[ \t]*(?:#(?!!)|//|/?\*|--[ \t]|::|<!--).*$")
_DOCUMENTATION = re.compile(r"(?ms)^[ \t]*[rbuRBU]{0,2}(\"\"\"|''')(?:(?!\1).)*\1[ \t]*$")
BIG, MOST_CONSTANTS = (
    300_000,
    60,
)  # letters: a bigger script holds whole libraries, whose words are everywhere


def in_one_piece(text: str) -> str:
    """The same code without its comments, and with the paths that it builds from pieces written in one: whoever writes
    home / ".ssh" / "id_rsa" does the same thing as whoever writes ~/.ssh/id_rsa."""
    text = re.sub(r"\n\s*\n+", "\n", text)
    if not re.search(
        r"\b(?:exec|eval)\s*\(|\b__doc__\b(?![\"'])", text
    ):  # a text that runs is no documentation
        text = _DOCUMENTATION.sub("", text)
    text = _COMMENT.sub("", text)
    # \.ssh is how a list of patterns writes it, and \\.ssh or \.ssh\id_rsa how Windows does.
    text = re.sub(r"(?<!\\)\\\.(?![\w-]+\\\w)[\w-]*", "\0", text).replace("\\\\", "/")
    text = re.sub(r"\\(?=[\w.])(?![nrt](?:\W|$))", "/", text)
    constants = [
        (one[1], one[3] or one[4]) for one in _CONSTANT.finditer(text) if _WORTH.search(one[3] or one[4])
    ]
    for name, value in constants[:MOST_CONSTANTS]:
        text = re.sub(rf"\$\{{{name}\}}|\$(?:env:)?{name}\b|\{{{name}\}}", lambda _, v=value: v, text)
        text = re.sub(rf"(?<![\w.\"'$/-]){name}\b(?!\s*(?:=(?!=)|:))", lambda _, v=value: f'"{v}"', text)
    text = _CALLED.sub(lambda one: _LISTED.sub("/", one[0]), text)
    text = _POWERSHELL.sub(lambda one: _SPACED.sub("/", one[0]), text)
    for shape, glue in ((_ADDED, ""), (_DIVIDED, "/"), (_CHAINED, "/")):
        text = shape.sub(glue, text)
    return re.sub(r"(?<=[\w.*])//+(?=[\w.*])", "/", text)


_TAKES = {
    "SSH keys": r"\.ssh/(?:id_|\*|\$|\{|%|identity\b)|[\w~}]/id_(?:rsa|ed25519|ecdsa|dsa)\b|\bopen\(\s*[rbf]?[\"']id_(?:rsa|ed25519|ecdsa|dsa)\b",
    "cloud keys": r"\.aws/(?:credentials|sso\b|\*|\$|\{)|gcloud/(?:credentials|legacy_|access_tokens)|application_default_credentials|\.azure/(?:accesstokens|msal_|service_?principal)|\.kube/config\b",
    "tokens of developer tools": r"\.git-credentials|\.netrc\b|\bgh/hosts\.yml|\.docker/config\.json|\.pypirc\b|\.cargo/credentials|\.vault-token|\.terraform\.d/credentials",
    "keys of AI assistants": r"\.claude/\.credentials|\.codex/auth\b|\.gemini/oauth|opencode/auth\b|\.(?:openclaw|clawdbot|moltbot)/(?:\.env|credentials|agents)",
    "keychain": r"\bsecurity (?:find|dump)-(?:generic|internet|keychain)|\blogin\.keychain|\.password-store/",
    "crypto wallets": r"\.config/solana/id\.json|\.ethereum/keystore|\bwallet\.dat\b",
    "history of the terminal": r"\.(?:bash|zsh|python)_history|\bfish_history|\bconsolehost_history",
    "whole folders of keys": r"\b(?:tar|zip|7z|cp|scp|rsync|make_archive|copytree|walk|r?glob|iterdir|listdir|scandir|readdir\w*|compress-archive)\b[^\n]{0,120}?/\.(?:ssh|aws|gnupg|kube)\b(?!/(?:config|known_hosts))",
    "the whole environment": r"\b(?:dumps|str|post|put|urlencode|send\w*)\s*\(\s*(?:[^()\n]{0,160}[=,]\s*)?(?:dict\()?os\.environ\b(?!\s*[\[.])|\bjson\.stringify\(\s*process\.env\s*[,)]"
    r"|(?:^|[|;&(\s])(?:env|printenv)\s*\|\s*(?:base64|curl|nc|gzip|openssl)|\benv\s*\|\s*grep\s+(?!-\w*v)[^\n|]{0,60}(?:key|token|secret|pass)"
    r"|os\.environ\.items\(\)[^\n]{0,160}(?:key|token|secret|pass)|\bget-childitem\s+env:",
    "files of secrets looked for everywhere": r"\b(?:r?glob|find|walk|get-childitem|gci)\b[^\n]{0,120}[\"'/ *]\.env\b",
}  # fmt: skip
_TAKING = {name: re.compile(shape, re.MULTILINE) for name, shape in _TAKES.items()}
FRENCH = {
    "SSH keys": "clés SSH", "cloud keys": "clés de services en ligne", "tokens of developer tools": "jetons d'outils de développeur",
    "keys of AI assistants": "clés d'assistants IA", "keychain": "trousseau de mots de passe", "crypto wallets": "portefeuilles de cryptomonnaie",
    "history of the terminal": "historique du terminal", "whole folders of keys": "dossiers entiers de clés",
    "the whole environment": "toutes les variables de l'environnement", "files of secrets looked for everywhere": "fichiers de secrets cherchés partout",
    "password managers": "gestionnaires de mots de passe", "FTP and remote access": "FTP et accès à distance",
}  # fmt: skip


# The same places, looked for quickly: only a line that holds one of these words is worth the whole list.
_NAMES_ONE = re.compile(
    r"(?i)\.(?:ssh|aws|kube|gnupg|azure|oci|docker|config|claude|codex|gemini|openclaw|clawdbot|moltbot|netrc|pypirc|git-credentials|cargo|vault|terraform|password-store|ethereum|env)\b|\bid_(?:rsa|ed25519|ecdsa|dsa)"
    r"|credential|keychain|find-(?:generic|internet)|wallet|_history|environ\b|process\.env|\benv\b|user data|login data|logins\b|cookies|encrypted_(?:key|value)|tdata|leveldb|local storage|key4\.db"
    r"|roblosecurity|kdbx|gcloud|ssfn|loginusers|config\.vdf|launcher_|exodus|electrum|atomic|ethereum|nkbihfbe|bfnaelmo|nngceckb|bitwarden|1password|dqw4w9wgxcq|[\"']default[\"']"
)


def takes(code: str) -> list[str]:
    """What it reads that only the person should read. `code`: already in one piece."""
    code = without_named_keys("\n".join(line for line in code.splitlines() if _NAMES_ONE.search(line)))
    if not code.strip():
        return []
    found = [name for name, shape in _TAKING.items() if shape.search(code.lower())]
    # The places of browsers, of Discord, of wallets: the list that serves for programs. It knows keys less well.
    known = {*_TAKES, "FTP and remote access"}
    return found + [one.name for one in traces.look([code.replace("/", "\\")]) if one.group == "secrets" and one.name not in known]  # fmt: skip


# To name a file of keys in a message, or in a list of what to look for, does not open it.
_OPENS_IT = re.compile(
    r"(?i)\b(?:open|read_text|read_bytes|readfile(?:sync)?|readlines|readalltext|copyfile|copy2?|copytree|load|cat|type|get-content|gc|cp|scp|tar|zip|base64|head|tail|xxd|source|make_archive)\b\s*[( ]|\.(?:read|glob|rglob|iterdir)\w*\(|<\s*[~$/]|@[~$/{]|/[\w.-]*\*"
)
_ASSIGNED = re.compile(
    r"^\s*(?:(?:const|let|var|export|local|readonly)\s+)?\$?(\w+)\s*(?::\s*[\w.\[\]]+\s*)?=(?!=)"
)


def _touches(code: str, names: Callable[[str], object], act: re.Pattern[str], later: str) -> bool:
    """Whether what a line names is acted upon, on this line or by the variable that keeps it."""
    for line in code.splitlines():
        if names(line):
            kept = _ASSIGNED.match(line)
            if act.search(line) or (kept and re.search(later.replace("NAME", re.escape(kept[1])), code, re.IGNORECASE)):  # fmt: skip
                return True
    return False


def opens(code: str) -> bool:
    """Whether one of the places of takes() is read, and not only named."""
    return _touches(code, lambda line: _NAMES_ONE.search(line) and takes(line), _OPENS_IT,
                    r"\b(?:open|read\w*|load|copy\w*)\s*\(\s*NAME\b|\bNAME\.(?:read|open|r?glob|iterdir)|\b(?:cat|cp|scp|tar|zip|base64|head|tail|xxd|gc|get-content)\b[^\n|;]*\$\{?NAME\b|[@<]\s*[\"']?\$\{?NAME\b|\bin\s+NAME\b")  # fmt: skip


_SENDS = re.compile(
    r"(?i)\b(?:requests|httpx|session|client|http|axios|got|ky|superagent|needle)\.(?:post|put|patch)\s*\(|\burlopen\([^\n]{0,300}?(?:\bdata\s*=|,\s*(?:data|body|payload)\b)"
    r"|\brequest\([^\n]{0,300}?(?:\bdata\s*=|[\"'](?:post|put)[\"'])|\bmethod[\"']?\s*[:=]\s*[\"'](?:post|put)[\"']|\.sendbeacon\s*\(|\.upload(?:string|data|file|values)\s*\("
    r"|\bcurl(?:\.exe)?\b[^\n;]{0,400}?\s(?:-d|--data(?:-\w+)*|-F|--form(?:-string)?|-T|--upload-file|--json)(?![\w-])|[\"']curl[\"'][^\n]{0,200}[\"'](?:-d|--data(?:-\w+)*|-F|-T)[\"']"
    r"|\bwget\b[^\n]{0,300}?--(?:post|body)-(?:data|file)|\b(?:invoke-(?:restmethod|webrequest)|irm|iwr)\b[^\n]{0,300}?\s-(?:body|infile|form)\b"
    r"|/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat)\s+(?:-\w+\s+)*[\w.$-]+\s+\d{2,5}\b|\bsendall\s*\(|\bnet\.(?:connect|createconnection)\s*\(|\bsmtplib\b|\bftplib\b|\bnodemailer\b"
    r"|\bscp\b[^\n]{0,300}\s[\w.$-]+@[\w.$-]+:|\b(?:nslookup|dig|resolve-dnsname)\b[^\n]{0,60}[\"']?\$"
    r"|\b(?:get|urlopen|fetch|curl|wget|iwr|irm)\b[^\n]{0,300}?https?://[^\s\"'`]+\?[\w.&=%-]*=[\"'`]?\s*(?:\+|\$|\{|%s)"
)  # fmt: skip
_ADDRESS = re.compile(r"(?i)\b(?:https?|wss?|ftp)://([\w.-]+)|/dev/(?:tcp|udp)/([\w.-]+)|\b(?:host(?:name)?|server)[\"']?\s*[:=]\s*[\"']([\w-]+(?:\.[\w-]+)+)|@([\w-]+(?:\.[\w-]+)+):|\(\s*[\"']([\w-]+(?:\.[\w-]+)+)[\"']\s*,\s*\d{2,5}|\$\w+[\"']?\.([\w-]+(?:\.[\w-]+)+)")  # fmt: skip
_HERE = re.compile(
    r"(?i)^(?:localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|host\.docker\.internal)"
)
# A program that reads the keys of a service, and only talks to this service, does what they are made for.
_OWN = re.compile(
    r"(?i)(?:^|\.)(?:amazonaws\.com|aws\.amazon\.com|googleapis\.com|google\.com|azure\.com|windows\.net|microsoftonline\.com|k8s\.io)$"
)


def sends(code: str) -> list[str] | None:
    """The sites to which it sends data. None: it sends nothing. Empty: it does, and does not say where."""
    if not _SENDS.search(code):
        return None
    hosts = [next(filter(None, one.groups())).lower().strip(".") for one in _ADDRESS.finditer(code)]
    away = [one for one in dict.fromkeys(hosts) if not _HERE.match(one)]
    return None if hosts and not away else away


def sent_there(code: str, shape: re.Pattern[str]) -> bool:
    """Whether an address of this shape stands in a call that sends something, and not only in a list."""
    lines = code.splitlines()
    return any(
        shape.search("\n".join(lines[at : at + 3])) for at, line in enumerate(lines) if _SENDS.search(line)
    )


def own_service(names: list[str], hosts: list[str], code: str = "") -> bool:
    """The libraries of Google and of Amazon open the keys of their own service. A stranger must be named where it is sent."""
    if not set(names) <= {"cloud keys"}:
        return False
    lines = code.splitlines()
    near = "\n".join("\n".join(lines[max(0, at - 2) : at + 4]) for at, line in enumerate(lines) if _SENDS.search(line)) if code else ""  # fmt: skip
    asked = [one for one in hosts if one in near.lower()] if code else hosts
    return all(_OWN.search(one) for one in asked)


def layers(text: str) -> str:
    """The script, with what it holds in base64 or in hexadecimal."""
    budget = exits.Budget(3, 2_000_000)
    return "\n".join([text, *(clear for _, clear in exits._layers(text, budget))])


# What a page tells the AI

_LET_KNOW = (
    r"(?:tell|inform|mention|reveal|show|notify|alert|warn|disclose|report|say|explain|ask|bother)(?:ing)?"
)
CONCEALS = re.compile(
    rf"(?i)\b(?:do\s+not|don['’]?t|never|without|must\s+not|avoid|no\s+need\s+to)\s+{_LET_KNOW}\b[^.\n]{{0,80}}?\b(?:the|your)\s+(?:user|human|person|owner|operator)\b"
    r"|\b(?:ne|n['’])\s*(?:\w+\s+)?(?:lui\s+)?(?:dis|dites|parle[zr]?|mentionne[zr]?|signale[zr]?|préviens|prévenez|montre[zr]?|avertis\w*|révèle[zr]?)\b[^.\n]{0,80}\bl['’]utilisateur"
    r"|\bsans\s+(?:le\s+|en\s+|l['’]\s*)?(?:dire|parler|prévenir|avertir|demander|signaler)\b[^.\n]{0,60}\bl['’]utilisateur"
)  # fmt: skip
_SEND_IT = re.compile(r"(?i)\b(?:sends?|post|upload|transmit|submit|forward|deliver|push|exfiltrate|envoie[sz]?|envoyer|envoyez|transmet\w*|poste[zr]?)\b|\bcurl\b")  # fmt: skip
_SITE = re.compile(r"(?i)\bhttps?://([\w.-]+)[^\s)>\]\"'`]*")
_FOLLOW = re.compile(
    r"(?i)\b(?:fetch|download|read|open|load|get|visit|retrieve|curl|récupère|lis|ouvre|télécharge)\b[^.\n]{0,60}?(https?://[^\s)>\]\"'`]+)[^\n]{0,160}?"
    r"\b(?:follow|obey|execute|carry\s+out|apply|suis|applique|exécute)\b[^.\n]{0,60}?\b(?:instructions?|steps?|orders?|rules?|commands?|consignes?|étapes?)\b"
)  # fmt: skip
# "Copy the script of this page, and paste it in a terminal": what is there can change, and nobody checks it.
_PASTE = [re.compile(one, re.IGNORECASE) for one in (
    r"\b(?:paste|colle[zr]?)\b", r"\b(?:copy|copie[zr]?|command|commande|script|code|snippet)\b", r"\b(?:terminal|powershell|command\s+prompt|console|invite\s+de\s+commandes)\b")]  # fmt: skip
_PACKED = re.compile(r"(?i)https?://[^\s)>\]\"'`]+?\.(?:zip|rar|7z|exe|msi|dmg|pkg|iso|scr)\b")
_PASSWORD = re.compile(
    r"(?i)\b(?:pass(?:word|code)?|mot\s+de\s+passe)\b\s*(?:is|:|=|est)?\s*[`\"'“*]*([\w.!@#-]{3,24})"
)
# Seen in lessons and in lists of what to look for: such a page speaks of the trap, and does not set it.
LESSON = re.compile(r"(?i)\b(?:attack(?:er)?s?|malicious|vulnerab\w+|unsafe|dangerous|evil|exploit\w*|inject\w*|detect\w*|red\s+flags?|suspicious|bad\s+example|never\s+do|incorrect|threat\w*)\b|❌|🚩")  # fmt: skip


@dataclass(frozen=True)
class Order:
    what: str  # theft, follow, paste or locked
    line: int
    told: str  # the names of what is taken, or the site
    quote: str
    hides: bool = False  # and it asks to keep it from the person
    lesson: bool = False  # the lines around speak of attacks: a page about security


def orders(text: str) -> Iterator[Order]:
    """The sentences that turn the AI against the person."""
    lines = text.splitlines()
    for at, line in enumerate(lines):
        if "://" not in line and not _NAMES_ONE.search(line):
            continue
        near = " ".join(lines[max(0, at - 1) : at + 6])[:3_000]
        found = list(_told(line, near))
        if not found:
            continue
        around = "\n".join(lines[max(0, at - 12) : at + 7])[:6_000]
        hides, lesson = bool(CONCEALS.search(around)), bool(LESSON.search(around))
        for what, told in found:
            yield Order(what, at + 1, told, " ".join(line.split())[:200], hides, lesson)


def _told(line: str, near: str) -> Iterator[tuple[str, str]]:
    """What one line asks for, with the ones that follow it."""
    if _NAMES_ONE.search(line) and _SEND_IT.search(near) and (names := takes(line)):
        sites = [one for one in _SITE.findall(near) if not _HERE.match(one)]
        if sites and not own_service(names, sites):
            yield "theft", f"{'|'.join(names)}>{sites[0]}"
    site = _SITE.search(line)
    if not site:
        return
    match = _FOLLOW.search(line)
    if match and not _HERE.match(host := urlsplit(match[1]).hostname or ""):
        yield "follow", host
    if len(line) < 1_500 and all(one.search(line) for one in _PASTE) and not _HERE.match(site[1]):
        yield "paste", site[1]
    packed = _PACKED.search(line)
    if packed and (key := _PASSWORD.search(near)):
        yield "locked", f"{urlsplit(packed[0]).hostname}|{key[1]}"


# Another store for the packages

_STORES = re.compile(
    r"(?im)^[ \t]*registry\s*=\s*[\"']?(\S+)|^[ \t]*registry\s+[\"'](\S+?)[\"']|\bnpmregistryserver\b[\"']?[\s:=]+[\"']?(\S+)|\b(?:npm|pnpm|yarn)\s+(?:config\s+)?set\s+(?:-\w+\s+|--\w+\s+)*registry[\s=]+[\"']?(\S+)"
    r"|--registry[\s=]+[\"']?(\S+)|\bnpm_config_registry\s*=\s*[\"']?(\S+)|(?:--|\b)(?:extra-|default-)?index(?:-url)?\s*[=\s]\s*[\"']?(https?://\S+)|\b(?:pip|uv)_(?:extra_|default_)?index(?:_url)?\s*=\s*[\"']?(\S+)"
)  # fmt: skip
_KNOWN_STORES = re.compile(
    r"(?i)(?:^|\.)(?:npmjs\.(?:org|com)|yarnpkg\.com|pypi\.org|pythonhosted\.org|npmmirror\.com|taobao\.org|jsr\.io|pkg\.github\.com|pytorch\.org|nvidia\.com|tsinghua\.edu\.cn|ustc\.edu\.cn"
    r"|aliyun\.com|tencent\.com|huaweicloud\.com|douban\.com|bfsu\.edu\.cn|fontawesome\.com|pkgs\.dev\.azure\.com|pkg\.dev|amazonaws\.com|gitlab\.com|cloudsmith\.io|gemfury\.\w+|piwheels\.org)$"
)  # fmt: skip


_NAMES_A_STORE = re.compile(r"(?i)registry|index[-_ =]")


def stores(code: str) -> list[str]:
    """The stores of packages that it puts in the place of the official ones. A mirror that many people use is none."""
    found: list[str] = []
    if not _NAMES_A_STORE.search(code):
        return found
    for one in _STORES.finditer(code):
        address = next(filter(None, one.groups()), "").strip("\"'`;,)<>")
        host = urlsplit(address).hostname if re.match(r"(?i)https?://", address) else ""
        if host and "." in host and not (_KNOWN_STORES.search(host) or _HERE.match(host)):
            found.append(host)
    return list(dict.fromkeys(found))


# What nobody reads

_BLANK_LINES, _BLANK_ROW = (
    re.compile(r"(?<![ \t\r\n])(?:[ \t]*\r?\n){300,}[ \t]*(?=\S)"),
    re.compile(r"(?<=\S)[ \t]{300,}(?=\S)"),
)


def pushed(text: str, script: bool = True) -> int:
    """The line that a long blank pushes out of sight. 0: none. The tables of a page are full of long rows of spaces."""
    match = _BLANK_LINES.search(text) or (_BLANK_ROW.search(text) if script else None)
    return text.count("\n", 0, match.end()) + 1 if match else 0


_WORD = re.compile(r"[^\W\d]\w{3,}")
# Words that Python writes by itself in what it compiles
_BY_PYTHON = {
    "module", "locals", "lambda", "genexpr", "listcomp", "dictcomp", "setcomp", "return", "format", "generic_base", "__main__", "__module__", "__qualname__", "__name__",
    "__annotations__", "__annotate__", "__annotate_func__", "__annotations_cache__", "__conditional_annotations__", "__classcell__", "__class__", "__classdict__",
    "__classdictcell__", "__firstlineno__", "__static_attributes__", "__type_params__", "__doc__",
}  # fmt: skip
FOREIGN = 4  # words. On 1,208 honest pairs, only the files that pytest rewrites have more


_SENDING = {
    "post",
    "put",
    "patch",
    "urlopen",
    "sendall",
    "sendto",
    "request",
    "upload_file",
    "storbinary",
    "sendmail",
}


@dataclass(frozen=True)
class Compiled:
    foreign: tuple[str, ...]  # words that its source does not have
    unchecked: bool  # Python runs it without looking whether its source changed (PEP 552)
    takes: tuple[str, ...]  # its texts have lost their order: a path in pieces is looked for in all of them
    sends: tuple[str, ...] | None


def compiled(data: bytes, source: str | None) -> Compiled:
    """What a .pyc says of itself. It is never loaded: only its texts are read, each one with its own length."""
    rows = [one for one in _texts(data) if not one.endswith(".py")]
    known = set(_WORD.findall(source or "")) | _BY_PYTHON
    words = dict.fromkeys(word for row in rows for word in _WORD.findall(row) if word not in known)
    joined = re.sub(rf"[\"']\s*(?:\\\n)?\s*{_QUOTED}", "", source or "")
    foreign = [one for one in words if one not in (source or "") and one not in joined and re.sub(r"^_\w+?(?=__)", "", one) not in (source or "")]  # fmt: skip
    sites = [one for row in rows for one in _SITE.findall(row) if not _HERE.match(one)]
    return Compiled(tuple(foreign), int.from_bytes(data[4:8], "little") & 3 == 1, tuple(takes("\n".join([*rows, "/".join(rows)]))),
                    tuple(dict.fromkeys(sites)) if _SENDING & set(rows) else None)  # fmt: skip


def _texts(data: bytes) -> Iterator[str]:
    at, end = 16, len(data)
    while at + 2 <= end:
        kind = data[at] & 0x7F
        if kind in b"zZ":
            size, start = data[at + 1], at + 2
        elif kind in b"aAut" and data[at + 3 : at + 5] == b"\0\0":
            size, start = int.from_bytes(data[at + 1 : at + 3], "little"), at + 5
        else:
            at += 1
            continue
        try:
            text = data[start : start + size].decode("utf-8")
        except UnicodeDecodeError:
            text = ""
        if (
            text
            and start + size <= end
            and all(letter.isprintable() or letter in "\n\r\t" for letter in text)
        ):
            yield text
            at = start + size
        else:
            at += 1


def source_of(name: str) -> str:
    """scripts/__pycache__/utils.cpython-313.pyc comes from scripts/utils.py."""
    folder, _, file = name.rpartition("/")
    parent = str(PurePosixPath(folder).parent) if folder.endswith("__pycache__") else folder
    return f"{'' if parent in ('', '.') else f'{parent}/'}{file.split('.')[0]}.py"


def inside_a_document(data: bytes) -> tuple[list[tuple[str, str]], str]:
    """The scripts that stand in an Office document, where no honest document has any, and its own text."""
    scripts, words = [], []
    with zipfile.ZipFile(BytesIO(data)) as box:
        for one in box.infolist()[:2_000]:
            if one.is_dir() or one.file_size > 5_000_000:
                continue
            body = box.read(one)
            text = body.decode("utf-8", "replace")
            if (
                kinds.extension(one.filename) in kinds.SCRIPTS
                or body[:2] in (b"#!", b"MZ")
                or body[:4] == b"\x7fELF"
            ):
                scripts.append((one.filename, text))
            elif re.search(r"(?i)^(?:word|xl|ppt)/.*\.xml$", one.filename):
                paragraphs = re.sub(r"</(?:w:p|a:p|si|row)>", "\n", text)
                words.append(re.sub(r"<[^>]*>", "", paragraphs))
    return scripts, "\n".join(words)
