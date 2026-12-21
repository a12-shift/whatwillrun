"""What a check found."""

from __future__ import annotations

from dataclasses import dataclass, field

from .github import Project
from .reputation import Reputation

STOP, CHECK, NOTHING = "stop", "check", "nothing_found"


@dataclass(frozen=True)
class Signal:
    rule: str
    step: int
    line: int = 0
    evidence: str = ""
    elsewhere: bool = False  # in code that this command would not reach


@dataclass
class Step:
    number: int
    kind: str  # command, script, hidden_script, program, archive, repository, package, page or unknown
    parent: int = 0
    line: int = 0
    url: str = ""
    member: str = ""  # the file inside the archive
    name: str = ""
    language: str = ""
    file_type: str = ""
    sha256: str = ""
    size: int = 0
    reason: str = ""  # why its content was not read
    flags: frozenset[str] = frozenset()  # admin, hidden, background, installed
    reputation: Reputation | None = None
    project: Project | None = None
    elsewhere: bool = False
    contacts: list[str] = field(default_factory=list)
    depth: int = 0

    @property
    def verified(self) -> bool:
        """A program is not opened. What is known about it comes from others."""
        state = self.reputation.state if self.reputation else ""
        if state == "clean" or (state == "doubt" and self.reputation.engines >= 40):
            return True  # one or two engines out of sixty are wrong every day
        known_source = self.project is not None and self.project.established
        return known_source and bool(self.sha256) and state not in ("malware", "detected", "doubt")


@dataclass(frozen=True)
class Gap:
    reason: str
    step: int
    line: int = 0
    evidence: str = ""


@dataclass
class Report:
    target: str
    steps: list[Step] = field(default_factory=list)
    signals: list[Signal] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)
    answer: str = NOTHING
    reasons: list[Signal] = field(default_factory=list)
