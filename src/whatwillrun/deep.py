"""The closer look: why a program is reported, and whether each reason has an answer that can be checked.

A STOP is lifted only when every reason behind it is explained by facts, and it becomes CHECK FIRST, never
NOTHING FOUND. What is written in a script is never lifted: no reputation erases it.
"""

from __future__ import annotations

import re

from .github import GitHub, Origin
from .model import Finding, Report, Signal, Step
from .reputation import Reputation
from .verdict import decide

MALICIOUS, TOOL, FALSE_ALARM, UNDECIDED = "malicious", "dangerous_tool", "false_alarm", "undecided"
_REPORTED = ("known_malware", "detected")


def study(report: Report, github: GitHub) -> None:
    """Look closer at each program, then answer again."""
    report.findings = []
    for step in report.steps:
        if step.elsewhere or step.kind not in ("program", "archive") or not step.sha256:
            continue
        origin = github.origin(step.url) if step.known_source else Origin()
        if origin.same_hand is False and not origin.attested:
            report.signals.append(Signal("new_hand", step.number, 0, origin.uploader))
        if any(signal.rule in _REPORTED and signal.step == step.number for signal in report.signals):
            report.findings.append(_finding(step, origin))
    projects = {
        step.project.name: step for step in reversed(report.steps) if step.project and not step.elsewhere
    }
    for name, step in projects.items():
        project = step.project
        if project and not project.established and not project.error:
            other = github.better_known(name, project.stars)
            if other:
                report.signals.append(Signal("better_known", step.number, 0, other))
    if any(finding.conclusion == MALICIOUS for finding in report.findings):
        for finding in report.findings:
            if finding.conclusion == MALICIOUS and not _has(report, "known_malware", finding.step):
                report.signals.append(Signal("known_malware", finding.step, 0, _count(report, finding.step)))
    explained = {f.step for f in report.findings if f.conclusion in (TOOL, FALSE_ALARM)}
    decide(report, explained)


def _finding(step: Step, origin: Origin) -> Finding:
    found = step.reputation if step.reputation and step.reputation.state in _STATES else Reputation("")
    if not found.state and not step.confirmed:
        return Finding(step.number, UNDECIDED, ("no_virustotal",))
    proven = step.known_source and (origin.attested or bool(origin.same_hand))
    names = [found.family] if found.family or not step.confirmed else []
    if step.sample and step.confirmed:
        names.append(step.sample.family)
    project = step.project.name if step.project else ""
    named = proven and all(_same_name(name, project) for name in names)
    facts = ["sample"] if step.confirmed else []
    if found.state:
        facts.append("agree" if found.major >= 3 or found.family else "disagree")
    if named:
        facts.append("own_name")
    if found.sandboxes >= 2:
        facts.append("sandboxes")
    facts.append("attested" if proven and origin.attested else "same_hand" if proven else "origin_unknown")
    if named:
        conclusion = TOOL
    elif step.confirmed or found.state == "malware" or (found.sandboxes >= 2 and not proven):
        conclusion = MALICIOUS
    elif proven and found.major < 3 and not found.family:
        conclusion = FALSE_ALARM
    else:
        conclusion = UNDECIDED
    return Finding(step.number, conclusion, tuple(facts))


_STATES = ("malware", "detected")


def _same_name(family: str, project: str) -> bool:
    """True when the engines give the name of the project itself: they know the tool, not an intruder."""
    said = re.sub(r"[^a-z0-9]", "", family.lower())
    real = re.sub(r"[^a-z0-9]", "", project.rpartition("/")[2].lower())
    return min(len(said), len(real)) >= 3 and (said in real or real in said)


def _has(report: Report, rule: str, step: int) -> bool:
    return any(signal.rule == rule and signal.step == step for signal in report.signals)


def _count(report: Report, number: int) -> str:
    found = next(step.reputation for step in report.steps if step.number == number)
    return f"{found.malicious}/{found.engines}" if found else ""
