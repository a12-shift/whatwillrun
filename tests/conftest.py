import pytest

from route import system
from server import Site


@pytest.fixture(autouse=True)
def no_question_to_windows(monkeypatch):
    """A test does not depend on the antivirus of the computer that runs it."""
    monkeypatch.setattr(system, "watches", lambda: False)


@pytest.fixture
def site():
    opened = []

    def build(pages):
        opened.append(Site(pages))
        return opened[-1]

    yield build
    for one in opened:
        one.close()
