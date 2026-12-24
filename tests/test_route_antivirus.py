"""One antivirus alone is never a proof. impacket and oletools, two official packages, got STOP because of it.

Every answer of an antivirus is made up here: no test asks the one of the computer, and none makes it ring.
"""

import pytest

from route import behaviour, commands, files, projects, registries, rules, sources, system, unpack
from route import run as runner
from route.case import SERIOUS, Case
from web import FakeWeb

LUMMA = "Trojan:Win32/LummaStealer.A"


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "")
    monkeypatch.setattr(sources, "key", lambda name: "")
    monkeypatch.setattr(sources, "token", lambda: "")
    monkeypatch.setattr(files, "key", lambda name: "")
    monkeypatch.setattr(files, "second_opinion", lambda web, print_: (0, 16, "2026-01-01"))
    monkeypatch.setattr(files, "registry_share", lambda web, print_: 0)
    monkeypatch.setattr(system, "signatures", lambda paths, folder: {})
    monkeypatch.setattr(rules, "yara", lambda tool, items: (1, [], []))
    monkeypatch.setattr(registries, "post", lambda address, question: ({"results": []}, ""))
    return Case.open("x", "file", "x", "en")


def says(monkeypatch, *names):
    monkeypatch.setattr(system, "scan", lambda path: ("found", list(names), runner.Ran(2)))


def look(case, path):
    route = files.FileRoute(case, quick=True, web=FakeWeb())
    route.follow(path)
    route.close()
    return case


@pytest.mark.parametrize("by", ["Microsoft Defender", "ClamAV"])
@pytest.mark.parametrize("name", [LUMMA, "Win.Malware.Aotera-10060486-0", "HackTool:Python/Impacket.A"])
def test_one_antivirus_alone_is_told_and_proves_nothing(case, tmp_path, monkeypatch, by, name):
    monkeypatch.setattr(system, "defender", lambda: tmp_path / "MpCmdRun.exe" if "Defender" in by else None)
    monkeypatch.setattr(system, "guard", lambda: None)
    says(monkeypatch, name)
    (tmp_path / "a.py").write_text("print('hello')")
    look(case, tmp_path / "a.py")
    assert case.verdict.answer == "check"
    step = case.step("antivirus")
    assert name in step.result and step.by == by  # what it says is shown
    told = behaviour.judge(case)
    assert (told["state"], told["kind"]) == ("unsettled", "") and "no proof" in told["said"]
    assert not any(
        "Lumma Stealer" in one["text"] for one in case.happens
    )  # it does not give its name to the malware
    assert not any(one["state"] == "maybe" for one in told["harms"])


def test_the_same_for_a_project(case, tmp_path, monkeypatch):
    says(monkeypatch, LUMMA)
    folder = tmp_path / "p"
    folder.mkdir()
    (folder / "a.py").write_text("print('hello')")
    route = projects.ProjectRoute(case, quick=True, web=FakeWeb())
    route.follow_project(commands.Target("folder", str(folder), "p"))
    route.finish()
    assert case.verdict.answer == "check" and "one antivirus alone is no proof" in case.verdict.reason


def test_a_name_that_somebody_else_gives_too_is_said(case, tmp_path, monkeypatch):
    says(monkeypatch, LUMMA)
    (tmp_path / "a.py").write_text("print('hello')")
    monkeypatch.setattr(rules, "yara", lambda tool, items: (1, [(items[0], "MALPEDIA_Win_Lumma_Auto", 75, "Lumma", "")], []))  # fmt: skip
    look(case, tmp_path / "a.py")
    assert any("Lumma Stealer" in one["text"] for one in case.happens)
    assert case.verdict.answer == "stop"  # the antivirus, and a rule that rings on the same file


@pytest.mark.parametrize("count", [1, 40])
def test_a_file_that_the_antivirus_takes_away_was_read_by_nobody(case, tmp_path, monkeypatch, count):
    """What Windows answers when it refuses to open a file: the number 225."""
    real, taken = unpack.describe, [f"examples/tool-{n}.py" for n in range(count)]

    def describe(number, path, name, *more):
        if name in taken:
            error = OSError("the file contains a virus")
            error.winerror = 225
            raise error
        return real(number, path, name, *more)

    monkeypatch.setattr(system, "scan", lambda path: ("clean", [], runner.Ran(0)))
    monkeypatch.setattr(unpack, "describe", describe)
    route = files.FileRoute(case, quick=True, web=FakeWeb())
    (tmp_path / "a.txt").write_text("a")
    route.items = [real(1, tmp_path / "a.txt", "a.tar")]
    drafts = []
    for n, name in enumerate([*taken, "README.md"]):
        (tmp_path / f"{n}.part").write_text("x")
        drafts.append((tmp_path / f"{n}.part", name))
    route._adopt(route.items[0], drafts)
    route.close()
    assert case.verdict.answer == "check"
    gaps = [one for one in case.gaps if one.unread]
    assert len(gaps) == 1 and ("tool-0.py" in gaps[0].text) and (str(count) in gaps[0].text or count == 1)
    assert len(case.findings) == 1 and "README.md" in [one.name for one in route.items]


# With something else, it counts. On a big archive, it accuses none of its files in particular


def weighed(tmp_path, monkeypatch, kind, beside, opinion, place="Vagrantfile"):
    """An archive or an installer (1), one of its files (2), and `beside` others."""
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path))
    case = Case.open("given", "file", "given", "en")
    names = ["given", place, *(f"part-{number}.py" for number in range(beside))]
    case.items = [{"number": n, "name": name, "kind": kind if n == 1 else "script", "parent": int(n > 1)} for n, name in enumerate(names, 1)]  # fmt: skip
    case.find(SERIOUS, "reputation", "3 of 55 engines distrust it, without saying what it would do", None, opinion, counted=True)  # fmt: skip
    case.find(SERIOUS, "brings", "Brings other code: web script run at once", None, place)
    return rules.decide(case, [], []).answer


@pytest.mark.parametrize(("kind", "beside", "opinion", "answer"), [
    ("gzip", 300, "given", "check"),  # pyinstaller: 3 engines distrust the archive, and a file for its authors brings a script
    ("gzip", 300, "Vagrantfile", "stop"),  # they distrust the very file that brings it
    ("gzip", 300, "part-1.py", "check"),  # they distrust another one of the three hundred
    ("zip", 3, "given", "stop"),  # a trap is sent in a few files
    ("windows_program", 300, "given", "stop"),  # an installer starts what it carries
    ("folder", 300, "given", "check"),
])  # fmt: skip
def test_a_number_covers_what_goes_with_it(tmp_path, monkeypatch, kind, beside, opinion, answer):
    assert weighed(tmp_path, monkeypatch, kind, beside, opinion) == answer


def test_a_small_archive_inside_a_big_one_is_a_small_thing(tmp_path, monkeypatch):
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path))
    case = Case.open("all.zip", "zip", "all.zip", "en")
    rows = [("all.zip", "zip", 0), ("trap.zip", "zip", 1), ("run.bat", "script", 2), *((f"part-{n}.py", "script", 1) for n in range(60))]  # fmt: skip
    case.items = [{"number": n, "name": name, "kind": kind, "parent": parent} for n, (name, kind, parent) in enumerate(rows, 1)]  # fmt: skip
    case.find(SERIOUS, "brings", "Brings other code: hidden PowerShell", None, "run.bat")
    case.find(SERIOUS, "reputation", "30 of 60 engines distrust it", None, "trap.zip", counted=True)
    assert rules.decide(case, [], []).answer == "stop"
    case.findings[1].item = "all.zip"
    assert rules.decide(case, [], []).answer == "check"
