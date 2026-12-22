"""From the signals to one of the three answers."""

from __future__ import annotations

from collections.abc import Collection

from .model import CHECK, NOTHING, STOP, Report, Signal, Step
from .rules import NOTE, PROOF, RULES, SERIOUS

# A step that would run and that nobody could read or recognise.
RUNNING = ("script", "program", "archive", "unknown", "package", "hidden_script")


def unverified(step: Step) -> bool:
    """True when this step runs and nothing could be said about its content."""
    if step.elsewhere or step.kind not in RUNNING or "store" in step.flags or known_copy(step):
        return False
    if step.kind in ("program", "archive"):
        return not step.verified
    return bool(step.reason) or step.kind in ("unknown", "package")


def missing_variant(step: Step, report: Report) -> bool:
    """An address that does not exist, in a choice where another one does."""
    return step.reason == "http_404" and "maybe" in step.flags and any(
        other.parent == step.parent and "maybe" in other.flags and not other.elsewhere and (
            other.reason in ("", "too_big", "too_slow"))
        for other in report.steps
    )  # fmt: skip


def known_copy(step: Step) -> bool:
    """A file of a project that many people follow, copied from there: like one of its programs."""
    return "clone" in step.flags and step.project is not None and step.project.established


def decide(report: Report, explained: Collection[int] = ()) -> None:
    """Fill in the answer and the signals that explain it. `explained`: programs reported for a known reason."""
    stopped = report.answer == STOP
    set_aside = [s for s in report.signals if s.step in explained and RULES[s.rule].family == "reputation"]
    by_level: dict[str, list[Signal]] = {PROOF: [], SERIOUS: [], NOTE: []}
    for signal in report.signals:
        if signal in set_aside:
            continue
        by_level[RULES[signal.rule].level].append(signal)
    serious = by_level[SERIOUS]
    copies = {step.number for step in report.steps if known_copy(step)}
    gaps = [gap for gap in report.gaps if gap.step not in copies]
    families = {RULES[signal.rule].family for signal in serious if not signal.elsewhere}
    if by_level[PROOF] or len(families) >= 2:
        report.answer = STOP
    elif (
        serious
        or set_aside
        or gaps
        or any(unverified(step) and not missing_variant(step, report) for step in report.steps)
    ):
        report.answer = CHECK
    else:
        report.answer = NOTHING
    reasons: dict[str, Signal] = {}
    for signal in by_level[PROOF] + serious:
        reasons.setdefault(signal.rule, signal)
    if "runs_from_excluded_folder" in reasons:
        reasons.pop("antivirus_exclusion", None)  # already said by the stronger one
    if stopped and report.answer != STOP:
        report.lifted = [s for s in set_aside if RULES[s.rule].level != NOTE]
    elif report.answer != STOP:
        reasons |= {signal.rule: signal for signal in set_aside if RULES[signal.rule].level != NOTE}
    report.reasons = list(reasons.values())
