"""Getting started: what is ready, what is missing, and nothing installed without a yes."""

import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

import check
from route import setup, system, tools
from route.case import Case

ROOT = Path(__file__).parent.parent


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path))
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "talk")
    for name in ("VT_API_KEY", "ABUSECH_AUTH_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(system, "defender", lambda: None)
    monkeypatch.setattr(setup, "_sources", lambda case, step: setattr(step, "result", "yes"))
    return Case.open("setup", "setup", "setup", "en")


def test_the_missing_tools_are_named_and_nothing_is_installed(case, monkeypatch):
    monkeypatch.setattr(tools, "install", lambda tool: pytest.fail("installed without a yes"))
    monkeypatch.setattr(tools.Tool, "path", lambda self: None)
    setup.follow(case)
    missing = [step for step in case.steps if step.result.startswith("missing")]
    assert missing and all(step.tone == "odd" for step in missing)
    assert case.verdict.answer == "incomplete"
    assert f"{len(missing)} tool" in case.verdict.reason


def test_everything_is_ready_and_the_trap_is_stopped(case, monkeypatch):
    monkeypatch.setattr(tools.Tool, "path", lambda self: Path("tool"))
    setup.follow(case)
    assert case.verdict.answer == "ready"
    assert next(step for step in case.steps if step.id == "try").result == "STOP"


def test_after_a_yes_a_tool_with_a_wrong_fingerprint_is_said(case, monkeypatch):
    monkeypatch.setattr(tools.Tool, "path", lambda self: None)
    monkeypatch.setattr(tools, "install", lambda tool: "fingerprint differs")
    setup.follow(case, install=True)
    assert case.verdict.answer == "incomplete"
    assert "fingerprint differs" in [step.result for step in case.steps]


def test_a_trap_that_gets_through_is_never_ready(case, monkeypatch):
    monkeypatch.setattr(tools.Tool, "path", lambda self: Path("tool"))
    monkeypatch.setattr(setup, "TRAP", "echo hello")
    setup.follow(case)
    assert case.verdict.answer == "incomplete"


def test_the_command_ends_with_1_when_something_is_missing(case, monkeypatch, capsys):
    monkeypatch.setattr(tools.Tool, "path", lambda self: None)
    monkeypatch.setattr("sys.argv", ["check.py", "--lang", "en", "setup"])
    assert check.main() == 1
    assert "INCOMPLETE" in capsys.readouterr().out


@pytest.mark.parametrize("skill", ["whatwillrun", "setup"])
def test_the_skills_ask_for_the_libraries_of_the_lock(skill):
    """--locked also compares the lock with the settings of the computer: a person who asked uv to leave out the versions
    of the week could not start the check at all. Nor could the one whose computer is set to an older Python."""
    text = (ROOT / "skills" / skill / "SKILL.md").read_text(encoding="utf-8")
    script = (ROOT / "skills/whatwillrun/scripts/check.py").read_text(encoding="utf-8")
    python = re.search(r'requires-python = "(.+)"', script)[1]
    assert f'uv run --quiet --frozen --python "{python}" --project' in text and "--locked" not in text


def test_the_lock_is_the_one_of_the_script():
    """--frozen takes the lock as it is, and says nothing when somebody forgot to write it again."""
    script = (ROOT / "skills/whatwillrun/scripts/check.py").read_text(encoding="utf-8")
    head = tomllib.loads(
        "\n".join(line.removeprefix("# ") for line in script.split("# ///")[1].splitlines()[1:])
    )
    lock = tomllib.loads((ROOT / "skills/whatwillrun/scripts/check.py.lock").read_text(encoding="utf-8"))
    wanted = {re.match(r"[\w.-]+", one)[0].lower().replace("_", "-"): one for one in head["dependencies"]}
    told = {one["name"]: one["name"] + one["specifier"] for one in lock["manifest"]["requirements"]}
    assert {name: one.lower() for name, one in wanted.items()} == told
    assert head["requires-python"] == lock["requires-python"]


@pytest.mark.skipif(not shutil.which("uv"), reason="needs uv")
@pytest.mark.parametrize("settings", [{"UV_EXCLUDE_NEWER": "7 days"}, {"UV_PYTHON": "3.11"}])
def test_the_check_starts_whatever_uv_was_told_on_this_computer(tmp_path, settings):
    home = ROOT / "skills/whatwillrun"
    told = re.search(r"`(uv run [^`]+)`", (home / "SKILL.md").read_text(encoding="utf-8"))[1]
    words = [one.replace('"', "").replace("${CLAUDE_SKILL_DIR}", str(home)) for one in told.split()]
    ran = subprocess.run([*words, "--help"], env=os.environ | settings | {"UV_OFFLINE": "1"},
                         cwd=tmp_path, capture_output=True, text=True)  # fmt: skip
    if "network" in ran.stderr.lower() or "offline" in ran.stderr.lower():
        pytest.skip("the libraries are not on this computer yet")
    assert ran.returncode == 0 and "usage: check.py" in ran.stdout, ran.stderr


def test_every_library_of_the_script_has_a_fingerprint():
    lock = (ROOT / "skills/whatwillrun/scripts/check.py.lock").read_text(encoding="utf-8")
    packages = [part for part in lock.split("[[package]]")[1:] if 'registry = "' in part]
    assert packages and all(re.search(r'hash = "sha256:[0-9a-f]{64}"', part) for part in packages)
