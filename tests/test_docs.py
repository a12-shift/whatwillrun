"""What the documentation shows must be what the tool says."""

import json
import re
import sys
from pathlib import Path

import pytest

from whatwillrun import __version__

ROOT = Path(__file__).parent.parent
sys.path.append(str(ROOT / "docs"))

import build  # noqa: E402


@pytest.mark.parametrize("name", ["demo.svg", "demo.fr.svg", "signals.md"])
def test_the_pages_are_up_to_date(name):
    assert (ROOT / "docs" / name).read_text(encoding="utf-8") == build.pages()[name], "run docs/build.py"


@pytest.mark.parametrize(("file", "language"), [("README.md", "en"), ("README.fr.md", "fr")])
def test_the_answer_in_the_readme_is_the_real_one(file, language):
    assert build.answer(language).strip() in (ROOT / file).read_text(encoding="utf-8")


def test_the_version_is_the_same_everywhere():
    plugin = json.loads((ROOT / ".claude-plugin/plugin.json").read_text(encoding="utf-8"))
    project = re.search(r'^version = "(.+)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M)[1]
    assert __version__ == project == plugin["version"]
    assert f"## {__version__}" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


def test_the_links_of_the_pages_lead_somewhere():
    for page in [*ROOT.glob("*.md"), *(ROOT / "docs").glob("*.md")]:
        text = page.read_text(encoding="utf-8")
        for link in re.findall(r"(?:\]\(|src=\")(?!https?://|#)([^)\"#]+)", text):
            assert (page.parent / link).exists(), f"{page.name}: {link}"
