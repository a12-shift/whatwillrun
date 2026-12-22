"""What a check found."""

from __future__ import annotations

from dataclasses import dataclass, field

from .catalog import Listing
from .github import Project
from .reputation import Reputation, Sample

STOP, CHECK, NOTHING = "stop", "check", "nothing_found"
SHARE_MALWARE, SHARE_DETECTED = 40, 20  # engines out of 100, for the register of Team Cymru
SOURCES = 10  # people who sent a file to VirusTotal, for its silence to mean something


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
    sample: Sample | None = None  # what MalwareBazaar says, None when it was not asked
    listing: Listing | None = None  # what the catalogue of winget says, None when it was not asked
    registry: int = 0  # share of engines that report it, according to Team Cymru, when VirusTotal is silent
    project: Project | None = None
    elsewhere: bool = False
    contacts: list[str] = field(default_factory=list)
    depth: int = 0

    @property
    def verified(self) -> bool:
        """A program is not opened. What is known about it comes from others."""
        found = self.reputation
        if self.confirmed:
            return False
        if found and found.state in ("clean", "doubt"):
            # One or two engines out of sixty are wrong every day. And no detection at all proves
            # nothing on a new file, sent once or twice, or on an archive that no engine could open.
            seen = found.sources >= SOURCES and not found.closed
            return self.vouched or (found.engines >= 40 and seen)
        reported = self.registry >= SHARE_DETECTED or (found and found.state in ("malware", "detected"))
        return self.vouched and not reported

    @property
    def confirmed(self) -> bool:
        """A malware that somebody analysed and gave to MalwareBazaar."""
        return self.sample is not None and self.sample.state == "malware"

    @property
    def vouched(self) -> bool:
        """It comes from an established project, or from where the catalogue of winget takes it."""
        listed = self.listing.state if self.listing else ""
        doubt = self.reputation is not None and self.reputation.state == "doubt"
        # The right site explains why a file is new, not why an engine reports it.
        return self.known_source or listed == "file" or (listed == "site" and not doubt)

    @property
    def known_source(self) -> bool:
        return self.project is not None and self.project.established and bool(self.sha256)


@dataclass(frozen=True)
class Gap:
    reason: str
    step: int
    line: int = 0
    evidence: str = ""


@dataclass(frozen=True)
class Finding:
    """What the closer look concludes about a reported program."""

    step: int
    conclusion: str  # malicious, dangerous_tool, false_alarm or undecided
    facts: tuple[str, ...] = ()


@dataclass
class Report:
    target: str
    steps: list[Step] = field(default_factory=list)
    signals: list[Signal] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)
    answer: str = NOTHING
    reasons: list[Signal] = field(default_factory=list)
    findings: list[Finding] | None = None  # None without a closer look
    lifted: list[Signal] = field(default_factory=list)  # reasons of a STOP that the closer look explained
