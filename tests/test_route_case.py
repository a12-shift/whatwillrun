"""The check itself: what is written at each step, the page, and the answer that nobody can soften."""

import argparse
import io
import json
import os
import shutil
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
        **({"link": "", "weight": None, "nature": None, "family": "reading"} | more),
        words=list(words),
        case=case.folder,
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


# The colors


def test_green_is_only_for_a_step_that_looked_for_something_and_met_nothing(case):
    steps = [case.plan(id, "known", id, "Tool") for id in ("clean", "note", "gap", "late", "serious")]
    _, note, gap, late, serious = steps
    case.find(NOTE, "x", "one engine alone", note)
    case.gap("one file was not read", gap)
    case.find(SERIOUS, "x", "odd", serious)
    for step in steps:
        case.good(step)
    case.find(NOTE, "x", "found afterwards", late)
    assert [step.tone for step in steps] == ["good", "plain", "odd", "plain", "odd"]
    case.find(PROOF, "x", "a proof", serious)
    case.worsen(serious, "plain")
    assert serious.tone == "bad"


def test_a_source_that_only_informs_does_not_ring_when_it_is_silent(case):
    quiet, loud = case.plan("seen", "open", "?", "urlscan.io"), case.plan("cymru", "known", "?", "Team Cymru")
    case.fail(quiet, "no answer", matters=False)
    case.fail(loud, "no answer")
    assert (quiet.tone, loud.tone) == ("plain", "odd")


def test_the_panel_gets_the_reasons_of_each_step_without_what_was_explained(case, tmp_path):
    step = case.plan("traces", "read", "?", "My list")
    for place, weight in enumerate((SERIOUS, SERIOUS, SERIOUS, PROOF)):
        case.find(weight, f"f{place}", f"reason {place}", step, case.name)
    other = case.plan("script", "read", "?", "GuardDog")
    case.find(SERIOUS, "starts", "a normal update", other)
    case.find(SERIOUS, "antivirus", "removed when it was taken out", None, "a.exe")
    case.findings[4].explained = "read by hand"
    case.save()
    live = json.loads((tmp_path / "live" / "talk.json").read_text("utf-8"))
    told = {one["id"]: one for one in live["steps"]}
    assert told["traces"]["why"][0] == "reason 3" and len(told["traces"]["why"]) == 3
    assert (told["script"]["tone"], told["script"]["why"]) == ("plain", [])
    assert len(live["apart"]) == 1 and "a.exe" in live["apart"][0]
    case.gap("three files had no answer", other)
    assert case.color(other) == "odd" and case.reasons(other) == ["three files had no answer"]


def test_claude_can_say_that_a_step_is_good_but_not_against_a_finding(case):
    for id in ("project", "claims"):
        case.for_claude(id, "judge", "?").state = "yours"
    case.find(SERIOUS, "reading", "odd", case.step("claims"))
    case.save()
    assert check._did(given(case, "project", "the official site", weight="good")) == 0
    assert check._did(given(case, "claims", "fine", weight="good")) == 0
    again = Case.load(case.folder)
    assert [one.tone for one in again.steps] == ["good", "odd"]
    assert check._did(given(case, "project", "not so sure")) == 0
    assert Case.load(case.folder).steps[0].tone == "plain"


# The page


def test_the_page_says_the_sources_and_what_claude_still_has_to_check(case):
    step = case.plan("yara", "known", "?", "YARA Forge")
    step.result, step.state = "aucune famille connue", "done"
    case.good(step)
    case.for_claude("project", "origin", "Qui le publie ?").state = "yours"
    case.verdict = Verdict("nothing_found", "rien")
    text = page(case).replace("\u00a0", " ")
    assert 'class="step good"' in text and "Source : YARA Forge" in text
    assert "Vérification par Claude : en attente" in text
    assert "answer nothing_found over" not in text
    case.step("project").state, case.step("project").result = "done", "le vrai"
    case.close(Verdict("nothing_found", "rien", "claude"))
    text = page(case).replace("\u00a0", " ")
    assert (
        "answer nothing_found over" in text and "Vérifié par Claude" in text and "Source : Claude" not in text
    )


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


def test_claude_reads_before_it_says_what_will_happen(tmp_path):
    case = Case(tmp_path, "a.exe", "windows_program", "en", "a.exe")
    for id in ("project", "claims", "happens", "reading"):
        case.for_claude(id, "judge", id)
    assert [step.id for step in case.steps] == ["project", "reading", "claims", "happens"]


def old_copies(tmp_path, count):
    for number in range(count):
        folder = tmp_path / "cases" / f"old-{number}" / "files"
        folder.mkdir(parents=True)
        (folder / "a.txt").write_text("a", "utf-8")
        os.utime(folder, (1, 1))


def test_two_checks_can_clean_the_same_old_copies_at_once(tmp_path, monkeypatch):
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path))
    old_copies(tmp_path, 2)
    unlink = os.unlink

    def too_late(
        path, **more
    ):  # Windows says this while the other check erases it, and then the file is gone
        unlink(path, **more)
        raise PermissionError(path)

    monkeypatch.setattr(os, "unlink", too_late)
    check._forget_old_copies()
    assert not list(tmp_path.glob("cases/*/files"))


def test_old_copies_that_another_check_has_erased_are_left_alone(tmp_path, monkeypatch):
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path))
    old_copies(tmp_path, 3)
    listed = list(tmp_path.glob("cases/*/files"))
    monkeypatch.setattr(Path, "glob", lambda place, shape: iter(listed))
    monkeypatch.setattr(check, "_remove", lambda place: shutil.rmtree(tmp_path / "cases"))
    check._forget_old_copies()
    assert not (tmp_path / "cases").exists()
