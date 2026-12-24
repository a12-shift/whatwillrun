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
import trap  # noqa: E402
from panel import CHECKS  # noqa: E402
from route import rules, traces  # noqa: E402
from route.case import Case  # noqa: E402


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
    assert f"whatwillrun-{__version__}-py3-none-any.whl" in (ROOT / "SECURITY.md").read_text(encoding="utf-8")


def test_every_tool_that_the_plugin_starts_is_named():
    tools = json.loads((ROOT / "skills/whatwillrun/references/tools.json").read_text(encoding="utf-8"))
    names = tools.get("tools", tools)
    for page in ("README.md", "README.fr.md"):
        text = (ROOT / page).read_text(encoding="utf-8")
        for name, told in names.items() if isinstance(names, dict) else ((one["name"], one) for one in names):
            assert (told.get("home") or name) in text, (page, name)


def test_the_links_of_the_pages_lead_somewhere():
    for page in [*ROOT.glob("*.md"), *(ROOT / "docs").glob("*.md")]:
        text = page.read_text(encoding="utf-8")
        for link in re.findall(r"(?:\]\(|src=\"|srcset=\")(?!https?://|#)([^)\"#]+)", text):
            assert (page.parent / link).exists(), f"{page.name}: {link}"


@pytest.mark.parametrize("language", ["en", "fr"])
def test_the_check_of_the_first_picture_still_gives_this_answer(language, tmp_path, monkeypatch):
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path))
    case = Case.open("my-game.zip", "file", "my-game.zip", language)
    step = case.plan("traces", "read", "", "")
    rules.judge_traces(case, step, {"play.js": [vars(one) for one in traces.look([trap.GAME])]})
    assert rules.decide(case, [], []).answer == CHECKS[language]["verdict"]["answer"] == "stop"
    told = [one["text"] for one in CHECKS[language]["findings"]]
    assert {one.text for one in case.findings} <= set(told)


def test_every_site_that_the_scripts_know_is_on_the_page_about_the_network():
    told = (ROOT / "skills/whatwillrun/references/network.md").read_text(encoding="utf-8")
    code = [*(ROOT / "skills/whatwillrun/scripts").rglob("*.py")]
    code += [ROOT / "src/whatwillrun" / name for name in ("catalog.py", "github.py", "reputation.py")]
    known = set()
    for file in code:
        known |= set(re.findall(r"https://([a-z0-9-]+(?:\.[a-z0-9-]+)+)", file.read_text(encoding="utf-8")))
    known = {host for host in known if not host.endswith(".example")}
    assert not {host for host in known if f"`{host}`" not in told}
