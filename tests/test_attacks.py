"""Every harmless copy of an attack must be followed to its last step, and never be called fine."""

import sys
from pathlib import Path

import pytest

from test_chain import Engines
from web import FakeWeb
from whatwillrun.chain import Chain
from whatwillrun.github import GitHub
from whatwillrun.target import parse

sys.path.append(str(Path(__file__).parent.parent / "bench"))

from attacks import ATTACKS


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda attack: attack.name)
def test_attack(attack):
    web = FakeWeb(attack.pages)
    # Even when every program is known and clean, the way it arrives must be enough to say something
    report = Chain(web, Engines("clean"), GitHub(web)).follow(parse(attack.command))
    seen = {step.name for step in report.steps} | {signal.rule for signal in report.signals}
    assert attack.expected - seen == set()
    assert report.answer != "nothing_found"
