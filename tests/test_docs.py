"""What the documentation shows must be what the tool says."""

import json
import re
import sys
from pathlib import Path

import pytest

from whatwillrun import __version__
from whatwillrun.cli import check
from whatwillrun.github import readme_commands
from whatwillrun.model import STOP
from whatwillrun.target import Target

ROOT = Path(__file__).parent.parent
sys.path.append(str(ROOT / "docs"))

import build  # noqa: E402


@pytest.mark.parametrize("name", [*build.pages()])
def test_the_pages_are_up_to_date(name):
    assert (ROOT / "docs" / name).read_text(encoding="utf-8") == build.pages()[name], "run docs/build.py"


@pytest.mark.parametrize("file", ["README.md", "README.fr.md"])
def test_our_own_readme_is_not_taken_for_an_attack(file):
    commands = readme_commands((ROOT / file).read_text(encoding="utf-8"))
    assert commands
    for command in commands:
        report = check(Target("command", command.text, command.language), offline=True)
        assert report.answer != STOP, command.text


def test_the_version_is_the_same_everywhere():
    plugin = json.loads((ROOT / ".claude-plugin/plugin.json").read_text(encoding="utf-8"))
    project = re.search(r'^version = "(.+)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M)[1]
    assert __version__ == project == plugin["version"]
    assert f"## {__version__}" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


def test_the_links_of_the_pages_lead_somewhere():
    for page in [*ROOT.glob("*.md"), *(ROOT / "docs").glob("*.md")]:
        text = page.read_text(encoding="utf-8")
        for link in re.findall(r"(?:\]\(|src=\"|srcset=\")(?!https?://|#)([^)\"#]+)", text):
            assert (page.parent / link).exists(), f"{page.name}: {link}"
