"""What must never leave with a ticket or a shared report: a secret, a name, a folder, the private part of an address.

The order counts. An address is cut first, while it is whole: once a mail inside it was replaced, nobody finds its end.
"""

from __future__ import annotations

import getpass
import os
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote, urlsplit

from . import sites

GONE = "(...)"

# Secrets that can be known by their shape: GitHub, GitLab, OpenAI and Anthropic, AWS, Slack, Google, npm, PyPI, Hugging Face, a signed session.
_KEY = (r"\b(?:gh[pousr]_\w{16,}|github_pat_\w{16,}|glpat-[\w-]{12,}|sk-(?=[\w-]*\d)[\w-]{16,}|AKIA[0-9A-Z]{12,}|xox[abprs]-[\w-]{8,}|AIza[\w-]{24,}"
        r"|npm_\w{24,}|pypi-[\w-]{24,}|hf_\w{20,}|eyJ[\w-]{6,}\.[\w-]{6,}(?:\.[\w-]*)?)")  # fmt: skip
_KEYS = re.compile(_KEY)
_WORD = r"(?:\w*(?:token|secret|passw(?:or)?d|passphrase|api_?key|access_?key)\w*|pwd|mot de passe|api[- ]key|session(?:_?id)?)"
# After a colon, a password holds a number: "password: Chrome" is a sentence. A value that a program works out is no secret.
_VALUE = re.compile(
    rf"(?i)(\b{_WORD}[\"']?(?:\s*=\s*|\s*:\s*(?=[^\s\"']*\d)))([\"']?)(?![…$%<{{(=])[^\s\"';&|<>,()]{{4,}}"
)
_HEADER = re.compile(r"(?i)\b(authorization[\"']?\s*[:=]\s*[\"']?(?:\w+\s+)?|bearer\s+)(?!…|\w+\s+…)[^\s\"';&|<>,]{4,}|\b((?:set-)?cookie:\s*)[^\"'\r\n|]+")  # fmt: skip
_LOGIN = r"\bcurl(?:\.exe)?\b[^|;&]*?\s(?:-u|--user|--proxy-user)[ =]?[\"']?(?!https?:)[^\s:\"']+:[^\s\"']"
_LOGINS = re.compile(rf"(?i)({_LOGIN[: _LOGIN.index('(?!https')]})(?!https?:|…)[^\s:\"']+:[^\s\"']+")
# A command that holds one of these is not shown at all: what surrounds a password often says whose it is.
HOLDS = re.compile(
    rf"(?i:\b(?:authorization|bearer|(?:api|access|auth|secret)[-_ ]?(?:key|token)|token|passw(?:or)?d|pwd|secret)\b|\b{_WORD}\s*=\s*[^\s=]"
    rf"|://[^/\s:@]+:[^/\s@]+@|(?<![\w-])cookie\s*:|{_LOGIN}|\bnet1?\s+use\b.*\s/user:\S|\bsshpass\b|\bmysql(?:dump|admin)?\b.*\s-p\S)|{_KEY}"
)


def secrets(text: str) -> str:
    text = _KEYS.sub("…", text)
    text = _HEADER.sub(lambda one: f"{one[1] or one[2]}…", text)
    text = _VALUE.sub(lambda one: f"{one[1]}{one[2]}…", text)
    return _LOGINS.sub(lambda one: f"{one[1]}…", text)


# The addresses

_ADDRESS = re.compile(
    r"(?i)(?<![a-z])((?:h(?:tt|xx)ps?|wss?|ftps?)(?:://|\[:\]//|\[://\]))((?:[^\s\"'<>`)]|\)(?=[\w&=/%.-]))+)"
)
_BARE = re.compile(
    r"(?i)(?<![\w@./\\:-])((?:[a-z0-9-]+(?:\.|\[\.\]|\(\.\)))+[a-z]{2,24})(?::\d+)?(/[^\s\"'<>`]*)"
)


def addresses(text: str) -> str:
    """Each address up to what is private in it: no query, and only the site when the path was made for one person."""

    def one(match: re.Match[str]) -> str:
        scheme = re.sub(r"[\[\]]", "", match[1]).lower().replace("hxxp", "http")
        told, end = _end(match[2])
        try:
            parts = urlsplit(scheme + _dots(told))
            host = parts.hostname or ""
            private = sites.read(f"{parts.scheme}://{host}{parts.path}").private
        except ValueError:
            return f"https://{GONE}{end}"
        if private:
            return f"{parts.scheme}://{host}/{GONE}{end}"
        return f"{parts.scheme}://{host}{parts.path}" + ("?..." if parts.query else "") + end

    def bare(match: re.Match[str]) -> str:
        host = _dots(match[1])
        if not sites.read(f"https://{host}").site:  # a folder and a file: main.py/x
            return match[0]
        told, end = _end(match[2])
        path, asked, _ = told.partition("?")
        if sites.read(f"https://{host}{path}").private:
            return f"{match[1]}/{GONE}{end}"
        return f"{match[1]}{path}{'?...' if asked else ''}{end}"

    return _BARE.sub(bare, _ADDRESS.sub(one, text))


def _dots(text: str) -> str:
    return re.sub(r"\[\.\]|\(\.\)", ".", text)


def _end(told: str) -> tuple[str, str]:
    """The point or the parenthesis that closes a sentence is not a part of the address."""
    kept = told.rstrip(").,;:!?]}*_")
    if told.startswith(GONE, len(kept)) or kept.endswith("("):  # already cut
        kept = told[: told.rindex(GONE) + len(GONE)] if GONE in told else told
    elif told[len(kept) :].startswith("?..."):
        kept += "?..."
    return kept, told[len(kept) :]


# The folders

_SEPARATOR = r"[\\/]+"
_PART = r"(?:[^\\/:*?\"'<>|\r\n]|(?<=\w)'(?=\w)){1,120}"
_START = (
    r"[a-z]:[\\/]+|~[\\/]+|\\\\+[\w.$-]+\\+|/mnt/[a-z]/|/[a-z]/(?=[^\s\\/:]+/)|/(?:volumes|media)/"
    r"|/(?:home|users)/someone/|%(?:userprofile|homepath|onedrive\w*)%[\\/]+|\$(?:env:)?(?:home|userprofile|onedrive)[\\/]+"
)
_FOLDER = re.compile(rf"(?i)(?<![\w/])({_START})((?:{_PART}{_SEPARATOR})*)([^\\/\s\"'<>|]*(?:(?<=\w)'\w+)?)")
# A name of folder can go on after a space. A word that starts with a capital letter is taken for a part of it.
_MORE = re.compile(r"(?: (?:- )?[A-ZÀ-Þ][\w.'-]*)+")
# Folders that every PC has: they say where the thing goes, and nothing of the person.
_COMMON = re.compile(
    r"(?i)^([a-z]:[\\/]+(windows|program files( \(x86\))?|programdata)([\\/]|$)|(~|[a-z]:[\\/]+users[\\/]+[^\\/]+|/home/someone|%userprofile%|\$(env:)?(home|userprofile))[\\/]+(appdata|library|\.[\w-]+)([\\/]|$))"
)
_HOME = re.compile(r"(?i)^(~|[a-z]:[\\/]+users[\\/]+[^\\/]+|/(home|users)/someone|%\w+%|\$(env:)?\w+)[\\/]+")


_BARE_HOME = re.compile(r"(?i)^([a-z]:[\\/]+users|/home|/users)[\\/]+someone[).,;:!?]*$")


def folders(text: str) -> str:
    text = re.sub(r"(?i)\bfile:/{2,3}(?=[a-z](?::|%3a))", "", text)
    text = re.sub(r"(?i)(?<![\w/])[a-z](?::|%3a)(?:%5c|%2f)[^\s\"'<>]+", lambda one: unquote(one[0]), text)
    # A name can hold a space: up to the next folder when there is one, or else up to the next word.
    text = re.sub(
        r"(?i)([a-z]:[\\/]+users[\\/]+|/home/|/users/)(?!(?:public|default|all users)\b)(?:[^\\/\"'<>|\r\n]{1,60}(?=[\\/])|[^\\/\s\"']+(?-i:(?: [A-ZÀ-Þ][\w'-]*)*))",
        r"\1someone",
        text,
    )
    out, at = [], 0
    for match in _FOLDER.finditer(text):
        if match.start() < at:
            continue
        shown, end = _placed(match), match.end()
        if shown.endswith(GONE) and match[3]:
            more = _MORE.match(text, end)
            end = more.end() if more else end
        out += [text[at : match.start()], shown]
        at = end
    return "".join(out) + text[at:]


def _placed(match: re.Match[str]) -> str:
    """Only the name of a file says something of the thing. The folders say something of the person."""
    whole, between, last = match[0], match[2], match[3]
    if _COMMON.match(whole) or _BARE_HOME.match(whole) or last.startswith(GONE):
        return whole
    slash = "/" if "/" in whole and "\\" not in whole else "\\"
    own = _HOME.match(whole)
    head = own[0] if own else ""
    name = last.rstrip(").,;:!?")
    end = last[len(name) :]
    is_file = bool(re.search(r"[^.]\.\w{1,6}$", name))
    if own and own[0] == match[1] + between and is_file:
        return whole
    if not name:
        return f"{head}{GONE}{slash if between else ''}{end}" if between or not own else whole
    if is_file:
        return f"{head}{GONE if between or not own else ''}{slash if between or not own else ''}{last}"
    return f"{head}{GONE}{end}"


# The names

_TAGS = r"latest|next|beta|alpha|canary|nightly|dev|edge|insiders|experimental|rc|stable|main|master|head|sha256|git|pr-\d+"
_MAIL = re.compile(
    rf"(?i)(?<![\w.+/@-])(?!git@)[\w.+-]{{1,64}}(?:@|%40)(?!v?\d+(?:\.\d+){{0,2}}(?![\d.]))(?!(?:{_TAGS})\b)[\w-]+(?:\.[\w-]+)*"
)


@lru_cache(maxsize=8)
def hiding(names: tuple[str, ...]) -> re.Pattern[str] | None:
    """The names of private things, whole, without their folder and without the end that tells their kind.

    An ordinary word stays, such as the "server" of server.js: it says nothing of anybody.
    """
    told = {part for name in names for part in (name, Path(name).name) if len(part) > 3}
    told |= {
        stem for name in names if len(stem := Path(name).stem) > 7 or (len(stem) > 3 and not stem.isalpha())
    }
    whole = "|".join(re.escape(name) for name in sorted(told, key=len, reverse=True))
    return re.compile(rf"(?<!\w)(?:{whole})(?!\w)", re.IGNORECASE) if whole else None


def anonymous(text: str, hidden: re.Pattern[str] | None = None) -> str:
    """Without the secrets, the name of the person, their folders, their mail and the private part of an address."""
    text = addresses(secrets(text))
    if hidden:
        text = hidden.sub(GONE, text)
    for place in {str(Path.home()), str(Path.home()).replace("\\", "/")}:
        text = re.sub(re.escape(place), "~", text, flags=re.IGNORECASE)
    text = folders(text)
    try:
        name = getpass.getuser()
    except (OSError, KeyError, ImportError):
        name = ""
    for own in {name, Path.home().name, os.environ.get("COMPUTERNAME", "")}:
        if len(own) > 2:  # CV_marie.zip and marie2026.zip hold it too
            text = re.sub(rf"(?i)(?<![^\W\d_]){re.escape(own)}(?![^\W\d_])", "someone", text)
    return _MAIL.sub(f"{GONE}@{GONE}", text)
