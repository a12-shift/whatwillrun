"""The check itself: what is written at each step, the page, and the answer that nobody can soften."""

import argparse
import io
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

import check
from route import rules, tools
from route.case import NOTE, PROOF, SERIOUS, Case, Gap, Verdict, tidy
from route.report import page, summary


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path))
    monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", "talk")
    return Case.open("C:/x/setup.exe", "file", "setup.exe", "fr")


@pytest.mark.parametrize(("text", "said"), [
    ("1 fichier(s)", "1 fichier"), ("3 commande(s) et script(s), 0 programme(s)", "3 commandes et scripts, 0 programme"),
    ("1 antivirus sur 16 le signale(nt)", "1 antivirus sur 16 le signale"), ("4 antivirus sur 16 le signale(nt)", "4 antivirus sur 16 le signalent"),
])  # fmt: skip
def test_plurals(text, said):
    assert tidy(text, "fr") == said
    assert tidy("0 file(s), 1 file(s)", "en") == "0 files, 1 file"


def test_a_check_is_written_at_every_step_and_read_again(case, tmp_path):
    step = case.plan("type", "identify", "Quel fichier ?", "Detect It Easy")
    with case.working(step):
        live = json.loads((tmp_path / "live" / "talk.json").read_text("utf-8"))
        assert live["steps"][0]["state"] == "running"
        step.result = "programme"
        case.find(PROOF, "reputation", "Signalé", step, "a.exe")
    again = Case.load(case.folder)
    assert (again.steps[0].state, again.steps[0].tone, again.findings[0].item) == ("done", "bad", "a.exe")
    assert json.loads((tmp_path / "live" / "talk.json").read_text("utf-8"))["found"] == [
        {"weight": "proof", "text": "a.exe : Signalé"}
    ]


def test_a_step_that_crashes_is_a_gap_not_a_good_answer(case):
    step = case.plan("yara", "known", "?", "YARA")
    with case.working(step):
        raise ValueError("no")
    assert step.state == "failed"
    assert rules.decide(case, [], []).answer == "check"


def test_steps_follow_the_order_of_the_route(case):
    for id, stage in (("c", "judge"), ("a", "identify"), ("b", "known")):
        case.plan(id, stage, id, "")
    assert [step.id for step in case.steps] == ["a", "b", "c"]


@pytest.mark.parametrize(("findings", "unknown", "answer"), [
    ([], [], "nothing_found"),
    ([(NOTE, "a"), (NOTE, "b"), (NOTE, "c")], [], "nothing_found"),
    ([], ["x.exe"], "check"),
    ([(SERIOUS, "a"), (SERIOUS, "a")], [], "check"),
    ([(SERIOUS, "a"), (SERIOUS, "b")], [], "stop"),
    ([(PROOF, "a")], [], "stop"),
])  # fmt: skip
def test_the_answer_of_the_rules(case, findings, unknown, answer):
    for number, (weight, family) in enumerate(findings):
        case.find(weight, family, f"finding {number}")
    assert rules.decide(case, unknown, []).answer == answer


def test_a_locked_program_cannot_be_nothing_found(case):
    assert rules.decide(case, [], ["setup.exe"]).answer == "check"


# What Claude writes


def given(case, *words, **more):
    return argparse.Namespace(
        words=list(words), case=case.folder, link="", weight=None, nature=None, family="reading", **more
    )


def test_the_answer_waits_for_every_step_and_is_never_softer(case, capsys):
    case.plan("claims", "judge", "?", "Claude").state = "yours"
    case.find(SERIOUS, "guards", "Coupe l'antivirus")
    case.save()
    assert check._verdict(given(case, "stop", "why", "what")) == 3
    assert check._did(given(case, "claims", "no")) == 0
    assert check._verdict(given(case, "nothing_found", "it is famous", "go")) == 3
    assert "never softer" in capsys.readouterr().err
    assert check._verdict(given(case, "stop", "why", "what")) == 0
    assert Case.load(case.folder).verdict.by == "claude"


def test_a_finding_can_be_explained_but_not_a_proof_nor_an_antivirus(case):
    case.find(SERIOUS, "guards", "one")
    case.find(PROOF, "guards", "two")
    case.find(SERIOUS, "reputation", "three")
    case.gaps.append(Gap("four"))
    case.save()
    assert check._explain(given(case, "1", "it", "is", "a", "test")) == 0
    assert check._explain(given(case, "2", "no")) == 3
    assert check._explain(given(case, "3", "no")) == 3
    assert check._explain(given(case, "4", "read by hand")) == 0
    assert check._explain(given(case, "1")) == 3
    again = Case.load(case.folder)
    assert again.findings[0].explained == "it is a test"
    assert again.gaps[0].explained == "read by hand"


def test_the_copies_are_removed_with_the_answer(case):
    place = case.folder / "files" / "1"
    place.mkdir(parents=True)
    (place / "virus.part").write_text("x")
    case.save()
    assert check._verdict(given(case, "check", "why", "what")) == 0
    assert not (case.folder / "files").exists()


# The page


def test_the_page_obeys_nothing_that_it_shows(case):
    case.name = "<script>alert(1)</script>\u202egnp.exe"
    step = case.plan("came", "identify", "D'où ?", "Windows")
    step.result, step.link, step.state = "<img src=x onerror=y>", "https://evil.example/a", "done"
    case.find(PROOF, "x", "<b>bold</b>", step, "a", "https://evil.example/rule")
    case.close(Verdict("stop", "<i>why</i>"))
    text = page(case)
    assert "<script>" not in text and "<img" not in text and "<b>bold" not in text and "<i>why" not in text
    assert "evil.example" not in text
    assert "[U+202E]" in text
    assert "default-src 'none'" in text


def test_the_page_follows_the_check_until_its_end(case):
    step = case.plan("type", "identify", "Quel fichier ?", "DIE")
    step.state = "running"
    assert 'http-equiv="refresh"' in page(case) and "En cours" in page(case)
    step.state, step.link = "done", "https://www.virustotal.com/gui/file/0"
    case.close(Verdict("nothing_found", "rien", "claude"))
    text = page(case)
    assert 'http-equiv="refresh"' not in text
    assert "RIEN TROUVÉ" in text and "1 contrôles faits sur 1" not in text
    assert 'href="https://www.virustotal.com/gui/file/0"' in text


def test_the_same_finding_in_many_files_is_one_line(case):
    for name in "abcde":
        case.find(NOTE, "rights", "Demande l'administrateur", None, name)
    assert summary(case).count("Demande l'administrateur") == 1
    assert "(+2)" in summary(case)


@pytest.mark.skipif(sys.platform == "win32", reason="only for the applications of a Mac")
def test_the_links_of_an_archive_stay_inside(tmp_path):
    held = io.BytesIO()
    with zipfile.ZipFile(held, "w") as archive:
        for name, mode, text in (
            ("app/real", 0o100755, "x"),
            ("app/link", 0o120777, "real"),
            ("app/away", 0o120777, "../../out"),
        ):
            one = zipfile.ZipInfo(name)
            one.create_system, one.external_attr = 3, mode << 16
            archive.writestr(one, text)
    tools._unpack(held.getvalue(), "https://example.com/a.zip", tmp_path / "in", "app/real")
    assert (tmp_path / "in/app/link").resolve() == (tmp_path / "in/app/real").resolve()
    assert not (tmp_path / "in/app/away").is_symlink()
    assert (tmp_path / "in/app/real").stat().st_mode & 0o100


def test_a_path_with_an_accent_is_found_and_a_wrong_one_is_said(tmp_path):
    place = tmp_path / "dossier é" / "notes.txt"
    place.parent.mkdir()
    place.write_text("bonjour")
    environment = {**os.environ, "WHATWILLRUN_HOME": str(tmp_path), "CLAUDE_CODE_SESSION_ID": ""}
    environment.pop("PYTHONUTF8", None)

    def show(text):
        return subprocess.run(
            [sys.executable, str(Path(check.__file__)), "run"],
            input=text.encode(),
            env=environment,
            capture_output=True,
        )

    told = show(str(place.with_name("autre.txt")))
    assert told.returncode == 3 and "autre.txt" in told.stderr.decode()
    probe = "import io,sys; sys.argv=['check.py','run']; import runpy; from route import commands; commands.recognise = lambda text: sys.exit(int(text.strip().endswith('notes.txt') and 'é' in text) + 40)"
    path = os.pathsep.join([str(Path(check.__file__).parent), str(Path(check.__file__).parents[3] / "src")])
    code = f"{probe}; runpy.run_path({str(Path(check.__file__))!r}, run_name='__main__')"
    ran = subprocess.run(
        [sys.executable, "-c", code],
        input=str(place).encode(),
        env=environment | {"PYTHONPATH": path},
        capture_output=True,
    )
    assert ran.returncode == 41, ran.stderr.decode()


def test_a_step_that_claude_could_not_settle_has_no_good_sign(case, monkeypatch):
    case.plan("project", "origin", "Qui le publie ?", "Claude").state = "yours"
    case.save()
    monkeypatch.setattr(
        "sys.argv", ["check.py", "--case", str(case.folder), "--weight", "gap", "did", "project", "personne"]
    )
    assert check.main() == 0
    again = Case.load(case.folder)
    assert (again.steps[0].tone, again.gaps[0].text) == ("odd", "personne")


@pytest.mark.parametrize(("language", "first"), [("en", "internet"), ("fr", "internet")])
def test_what_to_do_when_it_was_already_run(language, first, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["check.py", "--lang", language, "infected"])
    assert check.main() == 0
    assert first in capsys.readouterr().out.lower()
