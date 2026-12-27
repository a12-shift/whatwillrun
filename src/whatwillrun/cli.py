"""The command line."""

from __future__ import annotations

import argparse
import locale
import os
import sys

from . import __version__
from .catalog import Winget
from .chain import Chain
from .deep import study
from .fetch import Fetcher
from .github import GitHub
from .languages import READERS
from .messages import INFECTED, LANGUAGES, TEXTS, Speaker
from .model import CHECK, NOTHING, STOP, Report
from .render import to_json, to_text
from .reputation import MalwareBazaar, VirusTotal, Web
from .target import Target, missing, one_word, parse

EXIT_CODES = {NOTHING: 0, CHECK: 1, STOP: 2}
FAILED = 3


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="whatwillrun",
        description="See what will really run before you install something. Nothing is run.",
        epilog="Exit codes: 0 nothing found, 1 check first, 2 stop, 3 the check itself failed. "
        "Optional keys, read from the environment: VT_API_KEY, ABUSECH_AUTH_KEY, GITHUB_TOKEN.",
    )
    parser.add_argument("what", nargs="*", help="a command between quotes, an address, owner/repo, a file or a "
                        "fingerprint; nothing or - to paste it")  # fmt: skip
    parser.add_argument("--deep", action="store_true", help="look closer at what is reported: where it comes from, "
                        "whether the antivirus engines agree; can lift a STOP that has an explanation")  # fmt: skip
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    parser.add_argument("--lang", choices=LANGUAGES, help="language of the answer")
    parser.add_argument("--shell", choices=READERS, help="language of the command, when the guess is wrong")
    parser.add_argument("--offline", action="store_true", help="read the text only, contact nobody")
    parser.add_argument("--infected", action="store_true", help="what to do if you already ran it")
    parser.add_argument("--version", action="version", version=f"whatwillrun {__version__}")
    return parser


def _language(wanted: str | None) -> str:
    if wanted:
        return wanted
    told = os.environ.get("LC_ALL") or os.environ.get("LC_MESSAGES") or os.environ.get("LANG") or ""
    if not told:
        told = locale.getlocale()[0] or ""
    return "fr" if told.lower().startswith(("fr", "french")) else "en"


def _pasted(speaker: Speaker) -> str:
    if not sys.stdin.isatty():
        return sys.stdin.read()
    print(speaker.say(TEXTS, "paste"), file=sys.stderr)
    lines: list[str] = []
    for line in sys.stdin:
        if not line.strip() and lines:
            break
        lines.append(line)
    return "".join(lines)


def check(target: Target, offline: bool = False, web: Web | None = None, deep: bool = False) -> Report:
    """Follow a target to the end. This is the function to call from Python."""
    web = web or Fetcher(offline=offline)
    keys = os.environ
    virustotal = VirusTotal(web, keys.get("VT_API_KEY") or keys.get("VIRUSTOTAL_API_KEY") or "")
    github = GitHub(web, keys.get("GITHUB_TOKEN") or keys.get("GH_TOKEN") or "")
    bazaar = MalwareBazaar(web, keys.get("ABUSECH_AUTH_KEY") or "")
    report = Chain(web, virustotal, github, bazaar, Winget(web, github)).follow(target)
    if deep:
        study(report, github)
    return report


def main(arguments: list[str] | None = None, web: Web | None = None) -> int:
    options = _parser().parse_args(arguments)
    speaker = Speaker(_language(options.lang))
    if options.infected:
        print(INFECTED[speaker.place])
        return 0
    if len(options.what) > 1 and not sys.stdout.isatty() and not options.json:
        # Without quotes around the command, its pipe goes on after this tool: the terminal would run what is printed here.
        print(speaker.say(TEXTS, "quotes"), file=sys.stderr)
        return FAILED
    text = " ".join(options.what)
    if text in ("", "-"):
        text = _pasted(speaker)
    if not text.strip():
        print(speaker.say(TEXTS, "empty"), file=sys.stderr)
        return FAILED
    if not options.shell and missing(text):
        print(speaker.say(TEXTS, "missing", name=text.strip()), file=sys.stderr)
        return FAILED
    if not options.shell and one_word(text):
        print(speaker.say(TEXTS, "one_word", name=text.strip()), file=sys.stderr)
        return FAILED
    target = parse(text, options.shell or "")
    if not options.offline and target.kind != "hash":
        print(speaker.say(TEXTS, "notice"), file=sys.stderr)
    try:
        report = check(target, options.offline, web, options.deep)
    except OSError:
        print(speaker.say(TEXTS, "cannot_read", name=target.value), file=sys.stderr)
        return FAILED
    except Exception as error:  # the exit code of a crash, 1, would be taken for an answer
        print(speaker.say(TEXTS, "broken", error=f"{type(error).__name__}: {error}"), file=sys.stderr)
        return FAILED
    if options.json:
        print(to_json(report))
    else:
        color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        print(to_text(report, LANGUAGES[speaker.place], color), end="")
    return EXIT_CODES[report.answer]


def entry() -> None:
    for stream in (sys.stdin, sys.stdout, sys.stderr):  # Windows reads what is piped in its own old alphabet
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(FAILED)
