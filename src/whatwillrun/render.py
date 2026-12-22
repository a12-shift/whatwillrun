"""Turn a report into a text for people, or into JSON for other programs."""

from __future__ import annotations

import json
import unicodedata
from typing import Any
from urllib.parse import urlsplit

from . import __version__
from .messages import CONCLUSIONS, FACTS, FLAGS, KINDS, REPUTATION, RULES, TEXTS, Speaker
from .model import CHECK, NOTHING, STOP, Report, Signal, Step
from .rules import NOTE
from .rules import RULES as LEVELS
from .verdict import unverified

_COLORS = {STOP: "\x1b[1;37;41m", CHECK: "\x1b[1;30;43m", NOTHING: "\x1b[1;30;42m"}
_LANGUAGES = {"powershell": "PowerShell", "shell": "shell", "batch": "batch", "python": "Python",
              "javascript": "JavaScript", "vbscript": "VBScript", "html": "HTML"}  # fmt: skip


def safe(text: str, limit: int = 160) -> str:
    """A text that comes from outside, without anything that could act on the terminal."""
    out = []
    for char in " ".join(text.split()):
        odd = unicodedata.category(char) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp")
        out.append(f"\\u{ord(char):04x}" if odd else char)
    shown = "".join(out)
    return shown if len(shown) <= limit else shown[: limit - 1] + "…"


def _size(number: float, french: bool = False) -> str:
    unit = "o" if french else "B"
    if number < 1000:
        return f"{number} {unit}"
    number, unit = (number / 1000, f"K{unit}") if number < 1_000_000 else (number / 1_000_000, f"M{unit}")
    shown = f"{number:.0f}" if number >= 10 else f"{number:.1f}"
    return f"{shown.replace('.', ',') if french else shown} {unit}"


class _Page:
    def __init__(self, report: Report, speaker: Speaker, color: bool):
        self.report, self.speaker, self.color = report, speaker, color
        self.lines: list[str] = []

    def text(self, key: str, **values: object) -> str:
        return self.speaker.say(TEXTS, key, **values)

    def paint(self, text: str, code: str) -> str:
        return f"{code}{text}\x1b[0m" if self.color else text

    def section(self, key: str, rows: list[str]) -> None:
        if rows:
            self.lines += ["", self.paint(self.text(key), "\x1b[1m"), *rows]

    def build(self) -> str:
        report = self.report
        answer, _, rest = self.text("lifted" if report.lifted else report.answer).partition(".")
        head = self.paint(f" {answer} ", _COLORS[report.answer]) if self.color else f"{answer}."
        self.lines.append(f"{head}{rest}")
        self.section("chain", self._steps())
        self.section("why_stop", [self._signal(signal) for signal in report.lifted])
        self.section("why", [self._signal(signal) for signal in report.reasons[:10]])
        self.section("closer_look", self._closer_look())
        shown = ("doubt", "never_seen", "rarely_seen", "closed_archive")  # already written elsewhere
        notes = {s.rule: s for s in report.signals
                 if LEVELS[s.rule].level == NOTE and not s.elsewhere and s.rule not in shown}  # fmt: skip
        self.section("signs", [self._signal(signal) for signal in list(notes.values())[:6]])
        self.section("origin", self._origins())
        self.section("contacts", self._contacts())
        self.section("unchecked", self._unchecked())
        self.section("advice", ["  " + self.text(self._advice())])
        return "\n".join(self.lines) + "\n"

    def _advice(self) -> str:
        """A program that several engines report deserves more than a word of caution."""
        rules = {signal.rule for signal in self.report.reasons}
        settled = {f.step for f in self.report.findings or () if f.conclusion == "false_alarm"}
        reported = any(s.rule == "detected" and s.step not in settled for s in self.report.reasons)
        if self.report.answer != CHECK or "detected" not in rules or not reported:
            return f"advice_{self.report.answer}"
        return "try_deep" if self.report.findings is None else "reported_unexplained"

    def _closer_look(self) -> list[str]:
        rows: list[str] = []
        steps = {step.number: step for step in self.report.steps}
        colon = " : " if self.speaker.place else ": "
        for finding in self.report.findings or ():
            step, found = steps[finding.step], steps[finding.step].reputation
            rows.append(
                f"  - {safe(step.name, 60)}{colon}{self.speaker.say(CONCLUSIONS, finding.conclusion)}."
            )
            family = f" ({safe(found.family, 40)})" if found and found.family else ""
            name = step.sample.family if step.sample else ""
            values = {"major": found.major if found else 0, "sandboxes": found.sandboxes if found else 0,
                      "sample": f" ({safe(name, 40)})" if name else ""}  # fmt: skip
            rows += [
                f"      {self.speaker.say(FACTS, fact, family=family, **values)}" for fact in finding.facts
            ]
        return [*rows, f"  {self.text('closer_limit')}"] if rows else []

    def _place(self, step: int, line: int) -> str:
        return self.text("step_line", step=step, line=line) if line else self.text("step", step=step)

    def _signal(self, signal: Signal) -> str:
        text = f"  - {self.speaker.say(RULES, signal.rule)} ({self._place(signal.step, signal.line)})"
        evidence = safe(signal.evidence)
        return text + (f"\n      {self.paint(evidence, chr(27) + '[2m')}" if evidence else "")

    def _title(self, step: Step) -> str:
        if step.kind == "command":
            return self.text("command_line", line=step.line) if step.parent else self.text("your_command")
        language = _LANGUAGES.get(step.language, step.language)
        inside = step.kind == "archive" and bool(step.member)
        kind = self.speaker.say(KINDS, "program" if inside else step.kind, language=language)
        kind = " ".join(kind.split())
        name = safe(step.name, 60)
        return f"{name} ({kind})" if name else kind

    def _facts(self, step: Step) -> list[str]:
        facts = [self.speaker.say(FLAGS, flag) for flag in FLAGS if flag in step.flags]
        if step.size:
            facts.append(_size(step.size, bool(self.speaker.place)))
        found = step.reputation
        if found and found.state in REPUTATION:
            facts.append(self.speaker.say(REPUTATION, found.state, malicious=found.malicious,
                                          engines=found.engines))  # fmt: skip
        if step.confirmed:
            facts.append(self.text("in_bazaar"))
        if step.vouched and step.listing and step.listing.state:
            facts.append(self.text(f"listed_{step.listing.state}", package=safe(step.listing.package)))
        if step.member and step.url:
            facts.append(self.text("in_archive", name=safe(step.url.rsplit("/", 1)[-1], 60)))
        return facts

    def _steps(self) -> list[str]:
        shown = [step for step in self.report.steps if not step.elsewhere]
        width = max((min(46, 2 * s.depth + len(self._title(s))) for s in shown), default=0)
        rows = []
        for step in shown:
            title = "  " * step.depth + self._title(step)
            facts = ", ".join(self._facts(step))
            rows.append(f"  {step.number:>2}. {title:<{width}}  {facts}".rstrip())
            if step.kind == "command" and step.name:
                rows.append("  " + " " * (4 + 2 * step.depth) + safe(step.name, 100))
            elif step.url and step.kind != "repository":
                rows.append("  " + " " * (4 + 2 * step.depth) + safe(step.url, 140))
        hidden = len(self.report.steps) - len(shown)
        if hidden:
            rows.append(f"      {self.text('elsewhere', count=hidden)}")
        return rows

    def _origins(self) -> list[str]:
        rows: dict[str, str] = {}
        for step in self.report.steps:
            if step.elsewhere:
                continue
            project = step.project
            if project is not None:
                if project.error:
                    rows[project.name] = self.text("project_unknown", name=safe(project.name))
                else:
                    rows[project.name] = self.text(
                        "project", name=safe(project.name), stars=f"{project.stars:,}".replace(",", " "),
                        year=project.created[:4], followers=f"{project.followers:,}".replace(",", " "),
                    )  # fmt: skip
            elif step.url:
                host = _host(step.url)
                rows.setdefault(host, host)
        return [f"  - {row}" for row in rows.values() if row]

    def _contacts(self) -> list[str]:
        known = {_host(step.url) for step in self.report.steps}
        hosts = [_host(url) for step in self.report.steps if not step.elsewhere for url in step.contacts]
        return [f"  - {host}" for host in dict.fromkeys(hosts) if host and host not in known][:10]

    def _why_unverified(self, step: Step) -> str:
        rules = {s.rule for s in self.report.signals if s.step == step.number}
        people = step.reputation.sources if step.reputation else 0
        if "closed_archive" in rules:
            key = "content_closed"
        elif "rarely_seen" in rules:
            key = "content_rare_one" if people <= 1 else "content_rare"
        else:
            key = "content_unopened"
        return self.text(key, sha256=step.sha256, people=people)

    def _unchecked(self) -> list[str]:
        rows, trusted = [], []
        colon = " : " if self.speaker.place else ": "
        for step in self.report.steps:
            if step.elsewhere:
                continue
            title = f"{step.number}. {safe(step.name, 60) or self._title(step)}"
            if step.reason:
                rows.append(f"  - {title}{colon}{self.speaker.reason(step.reason)}")
            elif step.kind in ("program", "archive") and unverified(step) and step.sha256:
                rows.append(f"  - {title}{colon}{self._why_unverified(step)}")
            elif step.kind in ("program", "archive") and step.listing and step.listing.state == "site":
                rows.append(
                    f"  - {title}{colon}{self.text('content_site', package=safe(step.listing.package))}"
                )
            elif step.kind in ("program", "archive"):
                trusted.append(safe(step.name, 60))
        for gap in self.report.gaps[:8]:
            evidence = f"{colon}{safe(gap.evidence, 100)}" if gap.evidence else ""
            rows.append(
                f"  - {self.speaker.reason(gap.reason)} ({self._place(gap.step, gap.line)}){evidence}"
            )
        if trusted:
            rows.append(f"  - {self.text('content_trusted', names=', '.join(trusted))}")
        states = {step.reputation.state for step in self.report.steps if step.reputation}
        rows += [f"  - {self.text(state)}" for state in ("no_key", "limited", "bad_key") if state in states]
        if any(step.sample and step.sample.state == "bad_key" for step in self.report.steps):
            rows.append(f"  - {self.text('bazaar_bad_key')}")
        if any(step.project and step.project.error == "limited" for step in self.report.steps):
            rows.append(f"  - {self.text('github_limited')}")
        return rows


def _host(url: str) -> str:
    try:
        return urlsplit(url).netloc
    except ValueError:
        return ""


def to_text(report: Report, language: str = "en", color: bool = False) -> str:
    return _Page(report, Speaker(language), color).build()


def to_json(report: Report) -> str:
    """Stable format: fields may be added, never renamed without a new schema number."""

    def step(item: Step) -> dict[str, Any]:
        data: dict[str, Any] = {
            "number": item.number, "kind": item.kind, "parent": item.parent, "line": item.line,
            "name": item.name, "url": item.url, "member": item.member, "language": item.language,
            "file_type": item.file_type, "sha256": item.sha256, "size": item.size,
            "not_read_because": item.reason, "flags": sorted(item.flags), "elsewhere": item.elsewhere,
            "contacts": item.contacts,
        }  # fmt: skip
        if item.reputation:
            found = item.reputation
            data["virustotal"] = {"state": found.state, "malicious": found.malicious, "engines": found.engines,
                                  "family": found.family, "sources": found.sources,
                                  "major": found.major, "sandboxes": found.sandboxes, "closed": found.closed,
                                  "revoked_certificate": found.revoked}  # fmt: skip
            data["team_cymru"] = item.registry
        if item.sample:
            data["malware_bazaar"] = {"state": item.sample.state, "family": item.sample.family}
        if item.listing:
            data["winget"] = {"state": item.listing.state, "package": item.listing.package}
        if item.project:
            data["project"] = {"name": item.project.name, "stars": item.project.stars,
                               "created": item.project.created, "followers": item.project.followers,
                               "established": item.project.established}  # fmt: skip
        return data

    def signal(item: Signal) -> dict[str, Any]:
        rule = LEVELS[item.rule]
        return {"rule": item.rule, "level": rule.level, "family": rule.family, "step": item.step,
                "line": item.line, "evidence": item.evidence, "elsewhere": item.elsewhere,
                "meaning": RULES[item.rule][0]}  # fmt: skip

    closer: dict[str, Any] = {}
    if report.findings is not None:
        closer = {
            "closer_look": [
                {"step": f.step, "conclusion": f.conclusion, "facts": list(f.facts)} for f in report.findings
            ],
            "lifted": [signal(item) for item in report.lifted],
        }
    return json.dumps(
        {
            "schema": 1,
            "version": __version__,
            "target": report.target,
            "answer": report.answer,
            "steps": [step(item) for item in report.steps],
            "signals": [signal(item) for item in report.signals],
            "not_checked": [
                {"reason": gap.reason, "step": gap.step, "line": gap.line, "evidence": gap.evidence}
                for gap in report.gaps
            ],
        }
        | closer,
        ensure_ascii=True,
        indent=2,
    )
