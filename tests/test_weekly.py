"""The weekly measure: what it draws, what it refuses to download, and what it calls a mistake."""

import hashlib
import json
import random
from urllib.parse import parse_qs

import pytest
import weekly

from route import keys
from route.case import PROOF, SERIOUS, Case, Verdict

SHA = "a" * 64


def row(side="honest", answer="check", alone="check", **more):
    return {"side": side, "about": "Some.Tool 1.0", "type": "exe", "name": "tool.exe", "sha256": SHA, "answer": answer,
            "alone": alone, "reason": "", "signs": [], "worries": False, "failed": []} | more  # fmt: skip


def manifest(url):
    return f"""PackageIdentifier: Some.Tool
Installers:
- Architecture: x86
  InstallerUrl: https://tool.example/tool-x86.exe
  InstallerSha256: {"B" * 64}
- Architecture: x64
  InstallerType: inno
  InstallerUrl: {url}
  InstallerSha256: {SHA.upper()}
"""


def test_the_honest_list_takes_new_versions_only_and_one_program_for_each_publisher(site, monkeypatch):
    titles = ["New version: Some.Tool version 1.0 (#1)", "New version: Some.Other version 2.0 (#2)",
              "New package: Fresh.Thing version 1.0 (#3)", "Remove: Old.Thing version 1.0 (#4)"]  # fmt: skip
    commits = json.dumps([{"commit": {"message": title}} for title in titles])
    web = site(
        {"/s/Some/Tool/1.0/Some.Tool.installer.yaml": manifest("https://tool.example/dl/tool%20x64.exe")}
    )
    monkeypatch.setattr(weekly, "PAGES", web.url)
    real = weekly.ask
    monkeypatch.setattr(
        weekly, "ask", lambda url, **more: commits if url.startswith(weekly.GITHUB) else real(url)
    )
    assert weekly.draw_honest(5, random.Random(1)) == [
        {"side": "honest", "about": "Some.Tool 1.0", "type": "inno", "name": "tool x64.exe",
         "url": "https://tool.example/dl/tool%20x64.exe", "sha256": SHA}
    ]  # fmt: skip


def test_the_malicious_list_has_one_file_for_each_family(site, monkeypatch):
    seen = f"{weekly.date.today()} 10:00:00"
    told = [{"sha256_hash": letter * 64, "first_seen": seen, "file_size": 10, "file_name": "a/b.js", "signature": "Same"}
            for letter in "abc"]  # fmt: skip
    told.append(told[0] | {"sha256_hash": "d" * 64, "signature": None, "first_seen": "2020-01-01 10:00:00"})
    web = site({"/": json.dumps({"data": told})})
    monkeypatch.setattr(weekly, "BAZAAR", web.url + "/")
    monkeypatch.setattr(weekly, "KINDS", {"js": 5})
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "key")
    rows = weekly.draw_malicious(5, random.Random(1))
    assert [(one["about"], one["name"]) for one in rows] == [("Same", "a_b.js")]
    assert parse_qs(web.forms[0])["file_type"] == ["js"]


def test_malware_is_never_downloaded_on_the_computer_of_a_person(site, tmp_path, monkeypatch):
    web = site({"/": b"anything"})
    monkeypatch.setattr(weekly, "BAZAAR", web.url + "/")
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "key")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    with pytest.raises(SystemExit):
        weekly.fetch(row("malicious"), tmp_path / "one")
    with pytest.raises(SystemExit):
        weekly.check([row("malicious")], tmp_path / "work", 1, 1)
    assert not web.forms and not (tmp_path / "work").exists()


def test_a_file_that_changed_since_the_list_is_left_out(site, tmp_path):
    web = site({"/tool.exe": b"another file"})
    told = weekly.check_one(row(url=f"{web.url}/tool.exe"), 1, tmp_path)
    assert told["answer"] == "" and "no longer" in told["left_out"]
    assert not (tmp_path / "files" / "1").exists()


def test_a_whole_check(site, tmp_path):
    """The real script, on a harmless file. It is erased afterwards."""
    body = b"Write-Host 'hello'\n"
    web = site({"/hello.ps1": body})
    asked = row(url=f"{web.url}/hello.ps1", name="hello.ps1", sha256=hashlib.sha256(body).hexdigest())
    told = weekly.check_one(asked, 1, tmp_path)
    assert told["answer"] in weekly.NAMES, told
    assert told["alone"] in weekly.NAMES and told["kind"] == "script" and told["size"] == len(body)
    assert not (tmp_path / "files" / "1").exists()


def test_what_was_answered_is_kept_when_the_computer_is_stopped(tmp_path, monkeypatch):
    """GitHub stops a computer after 50 minutes: the answers of the others must not be lost with the last one."""
    to = tmp_path / "results.json"

    def check_one(row, number, work, quick):
        if number == 2:
            raise KeyboardInterrupt
        return row | {"answer": "check", "alone": "check"}

    monkeypatch.setattr(weekly, "check_one", check_one)
    monkeypatch.setattr(weekly.tools, "catalogue", dict)
    with pytest.raises(KeyboardInterrupt):
        weekly.check([row(), row(), row()], tmp_path / "work", 1, 1, to=to)
    assert [one["answer"] for one in json.loads(to.read_text("utf-8"))] == ["check", "check", ""]


def test_a_script_that_stops_early_is_a_broken_check_and_not_an_answer(site, tmp_path, monkeypatch):
    """Python ends with 1 when it breaks, and argparse with 2: the codes of CHECK FIRST and STOP."""
    web = site({"/tool.exe": b"x"})
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "check.py").write_text("raise SystemExit(2)")
    monkeypatch.setattr(weekly, "SCRIPTS", tmp_path / "scripts")
    asked = row(url=f"{web.url}/tool.exe", sha256=hashlib.sha256(b"x").hexdigest())
    assert weekly.check_one(asked, 1, tmp_path)["answer"] == "broken"


def judged(tmp_path, monkeypatch, *findings, kind="pdf"):
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path))
    case = Case.open("a", "file", "a", "en")
    case.items = [{"number": 1, "name": "a", "kind": kind, "sha256": SHA, "size": 1}]
    for weight, family, step in findings:
        case.find(weight, family, f"{family} said by {step}", case.plan(step, "known", "?", step))
    case.verdict = Verdict("stop", "known")
    return weekly.read(case)


def test_alone_forgets_what_others_know(tmp_path, monkeypatch):
    told = judged(tmp_path, monkeypatch, (PROOF, "reputation", "cymru"))
    assert (told["answer"], told["alone"], told["signs"]) == ("stop", "nothing_found", [])
    told = judged(tmp_path, monkeypatch, (PROOF, "reputation", "cymru"), kind="windows_program")
    assert told["alone"] == "check"  # nobody guarantees it
    told = judged(tmp_path, monkeypatch, (SERIOUS, "secrets", "traces"), (SERIOUS, "drops", "traces"))
    assert told["alone"] == "stop" and told["worries"]


def test_the_mistakes_come_with_the_worst_first():
    rows = [row(), row(answer="broken"), row(answer="stop"), row("malicious"), row("malicious", "stop", "nothing_found"),
            row("malicious", "nothing_found", "nothing_found"), row(answer="", left_out="too big")]  # fmt: skip
    titles = [title for title, _ in weekly.mistakes(rows)]
    assert titles == ["Malware, NOTHING FOUND", "Malware, NOTHING FOUND if nobody else had known it",
                      "Honest file, STOP", "The check broke"]  # fmt: skip
    text = weekly.report(rows)
    assert "| honest | 2 | 1 | 1 | 0 |" in text and "| malicious | 3 | 1 | 1 | 1 |" in text
    assert "Files left out: 1" in text and "## 4 to correct" in text


def test_the_names_chosen_by_strangers_are_not_links_in_the_report():
    text = weekly.report(
        [row("malicious", "nothing_found", name="`@someone` [x](https://trap.example)\n# title")]
    )
    assert "`'@someone'" not in text and "`tool" not in text
    line = next(line for line in text.splitlines() if "trap.example" in line)
    assert line.count("`") == 4 and "\n# title" not in text


def test_an_empty_variable_switches_a_source_off(monkeypatch):
    monkeypatch.setattr(keys, "_registry", lambda name: "kept by Windows")
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    assert keys.key("abusech") == "kept by Windows"
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "")
    assert keys.key("abusech") == ""


def test_two_checks_in_the_same_second_have_their_own_folder(tmp_path, monkeypatch):
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path))
    assert len({Case.open("a", "file", "same.exe", "en").folder for _ in range(4)}) == 4


def test_an_archive_of_malwarebazaar_is_opened(site, tmp_path, monkeypatch):
    """The archive holds a harmless text, locked with the password of MalwareBazaar."""
    seven = weekly.tools.catalogue()["7z"].path()
    if not seven:
        pytest.skip("7-Zip is not installed here")
    body = b"harmless"
    (tmp_path / "inside.txt").write_bytes(body)
    weekly.run([str(seven), "a", "-tzip", "-pinfected", "-mem=AES256", str(tmp_path / "a.zip"), str(tmp_path / "inside.txt")], 30)  # fmt: skip
    web = site({"/": (tmp_path / "a.zip").read_bytes()})
    monkeypatch.setattr(weekly, "BAZAAR", web.url + "/")
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "key")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    asked = row("malicious", name="Rechnung.pdf.js", sha256=hashlib.sha256(body).hexdigest())
    place = weekly.fetch(asked, tmp_path / "one")
    assert place.name == "Rechnung.pdf.js" and place.read_bytes() == body
    assert not (tmp_path / "one" / "locked.zip").exists()


def test_the_archive_of_an_hour_is_brought_once(site, tmp_path, monkeypatch):
    seven = weekly.tools.catalogue()["7z"].path()
    if not seven:
        pytest.skip("7-Zip is not installed here")
    names = []
    for body in (b"harmless", b"harmless too"):
        names.append(hashlib.sha256(body).hexdigest())
        (tmp_path / f"{names[-1]}.js").write_bytes(body)
    weekly.run([str(seven), "a", "-tzip", "-pinfected", "-mem=AES256", str(tmp_path / "a.zip"), *(str(tmp_path / f"{one}.js") for one in names)], 30)  # fmt: skip
    web = site({"/2026-12-23-17.zip": (tmp_path / "a.zip").read_bytes()})
    monkeypatch.setattr(weekly, "HOURLY", web.url + "/")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    for number, name in enumerate(names):
        asked = row("malicious", name="a.js", sha256=name, batch="2026-12-23-17")
        place = weekly.fetch(asked, tmp_path / "work" / "files" / str(number))
        assert hashlib.sha256(place.read_bytes()).hexdigest() == name
    monkeypatch.setattr(weekly, "HOURLY", "http://127.0.0.1:9/")  # it is already there
    weekly.fetch(
        row("malicious", name="a.js", sha256=names[0], batch="2026-12-23-17"),
        tmp_path / "work" / "files" / "9",
    )


def test_the_hour_of_a_file():
    assert weekly._hour({"first_seen": "2026-12-23 17:04:11"}) == "2026-12-23-17"


def test_a_wrong_call_or_a_crash_is_not_an_answer(tmp_path):
    """0, 1 and 2 are answers. Everything else is 3."""
    script, env = str(weekly.SCRIPTS / "check.py"), {"WHATWILLRUN_HOME": str(tmp_path), "PYTHONUTF8": "1"}
    assert weekly.run([weekly.sys.executable, script, "run", "--unknown"], 60, None, env).code == 3
    assert (
        weekly.run([weekly.sys.executable, script, "show"], 60, None, env).code == 3
    )  # no check yet: it crashes
    hello = tmp_path / "hello.txt"
    hello.write_text("hello")
    ran = weekly.run(
        [weekly.sys.executable, script, "run", "--quick", "--lang", "en", str(hello)], 60, None, env
    )
    assert ran.code in (0, 1, 2) and b"hello.txt" in ran.out
