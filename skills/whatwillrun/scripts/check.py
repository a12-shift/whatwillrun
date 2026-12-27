# /// script
# requires-python = ">=3.12"
# dependencies = [
#   "pefile==2024.8.26",
#   "yara-x==1.25.0",
#   "oletools==0.60.2",
#   "LnkParse3==1.7.0",
#   "capstone==5.0.9",
#   "tldextract==5.4.0",
#   "tree-sitter>=0.25,<0.28",
#   "tree-sitter-bash>=0.25,<0.26",
#   "tree-sitter-powershell>=0.26,<0.27",
# ]
# ///
"""Check a file, a link, a command, a project or a package, one step after the other. Nothing of it is ever run.

check.py setup [install]                            what is ready on this computer, then what is missing
check.py run [--password X] [--quick] < target     follow the whole route
check.py ask ID "question"                          add a step that Claude does by hand
check.py did ID "result" [--weight W --family F]    write what this step found
check.py did ID "result" --weight good              it speaks for the thing: shown in green, changes no answer
check.py did ID "result" --nature NATURE            it is risky by nature: licence, accounts, connection, driver, identity, game
check.py did ID "result" --weight W --type KIND     the harm that it shows: steals, phishes, controls, destroys, spies, mines, brings, tricks, hides, disarms, stays
check.py happens "sentence" "how I know it" ...     what will happen to the person who runs it, two words by two
check.py reverse FILE "word" ...                    the code of the program that uses this text or this function of Windows
check.py explain N "why it is normal here"          after reading the place of the finding number N
check.py words N "why they are there"               the finding N is only words: another label, the same answer
check.py verdict ANSWER "reason" "what to do"       close the check. STOP needs a harm that a finding shows
check.py publish [--no-name] [--open]               the version of this report that can be shared. --open shows it to the person, who posts it
check.py further [--open]                           a part stays closed: what can still be done elsewhere, and what it costs
check.py show                                       the state of the check, as JSON
check.py learn [--sample FILE] < rule               keep a YARA rule that recognises what this check taught
check.py wrong ANSWER "why"                         the person says what the answer should have been
check.py lessons                                    what the earlier checks taught, and the learned rules
check.py same N M                                   the lessons N and M are one trap, in other words
check.py share N ["its title"] [--no-name] [--open] a ticket already written. --open shows it on GitHub, after a yes
check.py forget N | RULE | all                      drop a lesson, a rule, or everything
check.py tools [install [NAME ...]]                 the analysis tools and the sources
check.py connect virustotal                         1000 free questions a day for this person, after a clear yes
check.py infected                                   what to do when it was already run
"""

from __future__ import annotations

import argparse
import contextlib
import json
import locale
import os
import shutil
import sys
import time
import traceback
import webbrowser
from pathlib import Path
from typing import Any, NoReturn

# Windows looks for programs in the current folder first, which may be the one that is checked.
os.environ["NODEFAULTCURRENTDIRECTORYINEXEPATH"] = "1"
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[2] / "src")]

from route import (  # noqa: E402
    behaviour,
    commands,
    files,
    further,
    learning,
    links,
    nature,
    projects,
    publish,
    reverse,
    rules,
    setup,
    sources,
    tickets,
    tools,
)
from route.case import DONE, GOOD, NOTE, PLAIN, SERIOUS, YOURS, Case, Finding, Gap, Step, Verdict, home  # noqa: E402
from route.keys import key  # noqa: E402
from route.report import page, summary  # noqa: E402
from whatwillrun import target as reader  # noqa: E402
from whatwillrun.messages import INFECTED, Speaker  # noqa: E402

MARKS = {"good": "+", "plain": " ", "odd": "?", "bad": "!"}


class Reader(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        """argparse ends with 2, which is the code of STOP here."""
        self.print_usage(sys.stderr)
        self.exit(3, f"check.py: {message}\n")


def main() -> int:
    parser = Reader(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "action",
        choices=(
            "setup",
            "run",
            "ask",
            "did",
            "happens",
            "reverse",
            "explain",
            "words",
            "verdict",
            "show",
            "learn",
            "wrong",
            "lessons",
            "same",
            "share",
            "publish",
            "further",
            "forget",
            "tools",
            "connect",
            "infected",
        ),
    )
    parser.add_argument("words", nargs="*")
    parser.add_argument(
        "--case", type=Path, help="folder of the check (default: the last one of this conversation)"
    )
    parser.add_argument("--lang", choices=("en", "fr"))
    parser.add_argument("--password", default="", help="password of the archive")
    parser.add_argument(
        "--visit", action="store_true", help="open a link even when it was made for one person"
    )
    parser.add_argument("--quick", action="store_true", help="without the steps that take minutes")
    parser.add_argument("--weight", choices=("proof", "serious", "note", "gap", "good"))
    parser.add_argument("--family", default="reading")
    parser.add_argument(
        "--nature", choices=("licence", "accounts", "connection", "driver", "identity", "game")
    )
    parser.add_argument("--type", choices=tuple(behaviour.HARMS), default="", help="the harm that it does")
    parser.add_argument(
        "--no-name",
        action="store_true",
        help="share without the name of what was checked (for a ticket, without its fingerprint either). The choice is kept, --name takes it back",
    )
    parser.add_argument("--link", default="")
    parser.add_argument("--sample", type=Path, help="the file that a new rule must recognise")
    parser.add_argument(
        "--name", action="store_true", help="say in the ticket what was checked, even a document"
    )
    parser.add_argument("--open", action="store_true", help="open the ticket in the browser of the person")
    options = parser.parse_intermixed_args()  # the file may come after the options
    return globals()[f"_{options.action}"](options)


def _setup(options: argparse.Namespace) -> int:
    language = options.lang or _language()
    case = Case.open("setup", "setup", "Mise en route" if language == "fr" else "Getting started", language)
    case.listen, case.draw = _line, page
    case.save()
    setup.follow(case, install=options.words[:1] == ["install"])
    assert case.verdict
    print(
        f"{case.verdict.answer.upper()}: {case.verdict.reason}. {case.verdict.advice}\n{case.folder / 'report.html'}"
    )
    return 0 if case.verdict.answer == "ready" else 1


def _run(options: argparse.Namespace) -> int:
    given = " ".join(options.words) or sys.stdin.read()
    if reader.missing(given):
        print(f"There is no file {given.strip()}. Nothing was checked: look at the path.", file=sys.stderr)
        return 3
    if reader.one_word(given):
        name = given.strip()
        print(f"I do not know what {name} is: npm:{name}, pypi:{name}, owner/repo, a path or an address? Nothing was checked.", file=sys.stderr)  # fmt: skip
        return 3
    target = commands.recognise(given)
    if not target.value:
        print(
            "Nothing to check: give a file, an address, a command, owner/repo or a fingerprint.",
            file=sys.stderr,
        )
        return 3
    _forget_old_copies()
    case = Case.open(target.value, target.kind, target.name, options.lang or _language())
    print(f"{case.say('Check of', 'Vérification de')} {case.name}  [{case.folder}]", flush=True)
    case.listen, case.draw = _line, page
    case.save()
    print(f"{case.say('Live report', 'Rapport en direct')}: {case.folder / 'report.html'}", flush=True)
    try:
        {"file": _file, "folder": _project, "repository": _project, "package": _project, "url": _link}.get(
            target.kind, _command)(case, target, options)  # fmt: skip
    except KeyboardInterrupt:
        case.save()
        return 3
    (case.folder / "report.html").write_text(page(case), "utf-8", errors="replace")
    case.save()
    print(summary(case))
    return {"nothing_found": 0, "check": 1, "stop": 2}[case.verdict.answer if case.verdict else "check"]


def _file(case: Case, target: commands.Target, options: argparse.Namespace) -> None:
    route = files.FileRoute(case, options.password, options.quick)
    route.follow(Path(target.value))
    route.close()


def _link(case: Case, target: commands.Target, options: argparse.Namespace) -> None:
    route = links.LinkRoute(case, options.password, options.quick, options.visit)
    route.follow(target.value)
    route.close()


def _project(case: Case, target: commands.Target, options: argparse.Namespace) -> None:
    route = projects.ProjectRoute(case, options.quick)
    route.follow_project(target)
    route.finish()


def _command(case: Case, target: commands.Target, options: argparse.Namespace) -> None:
    if target.kind == "hash" and len(target.value) == 64:
        route = files.FileRoute(case)
        route.follow_fingerprint(target.value.lower())
        route.close()
        return
    commands.follow(case, target)


def _line(step: Step) -> None:
    mark = {"skipped": "-", "unable": "~", "failed": "x"}.get(step.state, MARKS[step.tone])
    print(f" {mark} {step.title} {step.result} ({step.by}, {step.seconds:g} s)", flush=True)


def _case(options: argparse.Namespace) -> Case:
    folder = options.case
    if not folder:
        live = home() / "live" / f"{os.environ.get('CLAUDE_CODE_SESSION_ID', '')}.json"
        if live.is_file():
            folder = Path(json.loads(live.read_text("utf-8"))["folder"])
        else:
            folder = max((home() / "cases").iterdir(), key=lambda place: place.stat().st_mtime)
    case = Case.load(folder)
    case.draw = page
    return case


def _ask(options: argparse.Namespace) -> int:
    case = _case(options)
    id, question = options.words
    case.for_claude(id, "judge", question).state = YOURS
    case.save()
    return 0


def _happens(options: argparse.Namespace) -> int:
    """The part of the report that people read first. A sentence, then how it is known, and so on."""
    case, words = _case(options), [word.strip() for word in options.words]
    if len(words) < 2 or len(words) % 2 or not all(words):
        print('Give each sentence with how you know it: check.py happens "It starts again with the PC" "Run key, line 12 of setup.bat"',
              file=sys.stderr)  # fmt: skip
        return 3
    case.happens = [
        one for one in case.happens if one.get("by") != "claude"
    ]  # said again: the last words count
    known = case.happens
    case.happens = []
    for text, how in zip(words[::2], words[1::2], strict=True):
        case.expect(text, how, "claude")
    case.happens += [one for one in known if one["text"] not in [row["text"] for row in case.happens]]
    step = case.step("happens")
    if step:
        step.result, step.state = words[0], DONE
    case.save()
    return 0


def _reverse(options: argparse.Namespace) -> int:
    """For Claude: the places of a program that use a text or a function, when the route could not read all of it."""
    case, (name, *words) = _case(options), options.words or [""]
    given = Path(case.target)
    kept = {Path(one["name"]).name: case.folder / "files" for one in case.items}
    place = given if name in (case.name, given.name) and given.is_file() else Path(name)
    if not place.is_file() and name in kept:  # a file that came out of the target
        number = next(one["number"] for one in case.items if Path(one["name"]).name == name)
        sizes = {one["number"]: (one["size"], one["sha256"]) for one in case.items}
        place = next((one for one in kept[name].rglob("*.part") if one.stat().st_size == sizes[number][0]
                      and learning.fingerprint(one) == sizes[number][1]), Path(name))  # fmt: skip
    if not place.is_file() or not words:
        print(f"Give the name of a file of this check, then what to look for. Files: {', '.join(list(kept)[:12])}", file=sys.stderr)  # fmt: skip
        return 3
    try:
        found, text = reverse.read(place.read_bytes(), words)
    except (ValueError, AttributeError) as error:  # pefile says it with a ValueError of its own
        print(f"This is not a Windows program that I can read ({type(error).__name__}).", file=sys.stderr)
        return 3
    if not found:
        print(
            "No code of this program points at that. It may be built as the program runs, or its real code may be locked."
        )
        return 0
    path = case.folder / case.keep(f"reverse-{'-'.join(words)[:60]}.txt", text)
    print(f"{len(found)} place(s), in {path}\n\n{text[:12_000]}")
    return 0


def _did(options: argparse.Namespace) -> int:
    case = _case(options)
    id, result = options.words
    step = case.step(id)
    if not step:
        print(
            f"No step {id}. Steps to do: {', '.join(s.id for s in case.steps if s.state in (YOURS, 'running'))}",
            file=sys.stderr,
        )
        return 3
    step.result, step.link = result, options.link
    if step.tone == GOOD:  # said again: the last word counts
        step.tone = PLAIN
    if options.weight == "gap":
        case.gap(result, step)
    elif options.weight == "good":
        case.good(step)
    elif options.weight:
        case.find(options.weight, options.family, result, step, kind=getattr(options, "type", ""))
    if options.nature:
        family = {"driver": "mapper"}.get(options.nature, options.nature)
        case.find(SERIOUS, family, result, step, nature=options.nature)
    step.state = DONE
    case.save()
    return 0


def _explain(options: argparse.Namespace) -> int:
    """A proof or the opinion of the antivirus engines is never explained away. The reason is shown in the report."""
    case = _case(options)
    number, why = int(options.words[0]), " ".join(options.words[1:]).strip()
    rows: list[Finding | Gap] = [*case.findings, *case.gaps]
    if not 1 <= number <= len(rows) or not why:
        print(f"Give the number of a finding (1 to {len(rows)}) and a reason.", file=sys.stderr)
        return 3
    row = rows[number - 1]
    if isinstance(row, Finding) and (row.weight == "proof" or row.family in ("reputation", "antivirus")):
        print("This one stays: it is a proof, or the opinion of an antivirus.", file=sys.stderr)
        return 3
    if nature.kept(case, row):
        print("This one stays: it is what the tool does, or a part that nobody could read. Being normal for such a tool changes nothing."
              + (f" If these words are there for another reason, a filter or a translation for example: check.py words {number}" if getattr(row, "words", False) else ""),
              file=sys.stderr)  # fmt: skip
        return 3
    row.explained = why
    case.save()
    return 0


def _words(options: argparse.Namespace) -> int:
    """The label goes away, the answer stays: whoever writes a cheat could also write "it is only a list"."""
    case = _case(options)
    number, why = int(options.words[0]), " ".join(options.words[1:]).strip()
    rows: list[Finding | Gap] = [*case.findings, *case.gaps]
    if not 1 <= number <= len(rows) or not why:
        print(f"Give the number of a finding (1 to {len(rows)}) and a reason.", file=sys.stderr)
        return 3
    if not nature.only_words(rows[number - 1], why):
        print("This one is not only words: it is an act, what the project says of itself, or something else.", file=sys.stderr)  # fmt: skip
        return 3
    case.save()
    return 0


def _verdict(options: argparse.Namespace) -> int:
    case = _case(options)
    answer, reason, *advice = options.words
    order = ("nothing_found", "check", "stop")
    left = [step.id for step in case.steps if step.state in (YOURS, "running", "waiting")]
    if left:
        print(f"These steps are not finished: {', '.join(left)}", file=sys.stderr)
        return 3
    ruled = rules.decide(case, [], [])
    if order.index(answer) < order.index(ruled.answer):
        print(
            f"The findings give {ruled.answer} ({ruled.reason}). The answer can be stricter, never softer.",
            file=sys.stderr,
        )
        return 3
    shown = [one for one in behaviour.signs(case) if not one.counted]  # the antivirus alone show nothing
    if answer == "stop" and ruled.answer != "stop" and not shown and not any(one.family == "memory" and one.weight != NOTE for one in case.findings):  # fmt: skip
        print("STOP means that it harms the person who runs it: a theft, a remote control, files locked, a false page...\n"
              "Nothing here shows such a harm, and what the antivirus engines call it is an opinion. Write first what shows it, and where: check.py did claims \"what it does, and the place\" --weight serious --type steals\n"
              "A young site, no signature or an unknown publisher are only the context. If you cannot tell what it does, the answer is check, and the report says what could not be read.",
              file=sys.stderr)  # fmt: skip
        return 3
    kind = getattr(options, "type", "") or ruled.kind or behaviour.kind_of(shown) if answer == "stop" else ""
    case.draw = page
    case.close(Verdict(answer, reason, "claude", " ".join(advice), kind))
    _remove(case.folder / "files")  # the copies that were looked at. The evidence stays
    print(case.folder / "report.html")
    if not any(one.get("by") == "claude" for one in case.happens):
        print(
            'The report does not say in your words what will happen to the person: check.py happens "sentence" "how you know it"'
        )
    noted = learning.remember(case)
    ready: dict[str, Path | None] = {}
    for name, work in (("further", further.prepare), ("publish", publish.prepare)):
        try:
            (case.folder / f"{name}.html").unlink(missing_ok=True)  # the one of an earlier answer
            ready[name] = work(case)
        except Exception as error:  # a page that nobody asked for must not break the answer
            print(f"The page {name}.html could not be written ({type(error).__name__}).", file=sys.stderr)
    if any(ready.values()):
        case.save()  # for the buttons of the panel
    if ready.get("further"):
        print("A part of it stays closed. Ask the person, once, whether they want to go further: check.py further says how and at what cost.")  # fmt: skip
    if ready.get("publish"):
        print(
            "The person can post this report on their own account, if they want it: check.py publish shows what others would see."
        )
    if noted:
        print(f"Lessons noted on this computer: {', '.join(map(str, noted))} (check.py lessons)")
    for lesson, near in learning.candidates(case):
        print(
            f"Lesson {lesson['id']}: {lesson['text']}\n  Is it one of these, in other words? Then: check.py same {lesson['id']} M"
        )
        for one in near:
            print(f"  [{one['id']}] x{one['seen']} {one['text'][:120]}")
    _offer(case)
    return 0


def _offer(case: Case) -> None:
    try:
        lesson = tickets.offer(case)
    except Exception as error:  # a ticket that nobody asked for must not break the answer
        print(f"The ticket could not be written ({type(error).__name__}).", file=sys.stderr)
        return
    if lesson:
        print(f"Lesson {lesson['id']} is worth a ticket. Offer it once, in one sentence at the end of your answer.\n"
              f"  Now: check.py share {lesson['id']} \"what happens, in {tickets.SENTENCE} characters at most\". It is the title: say what the thing does, not that it is bad. The panel then has a button.\n"
              f"  After a yes: check.py share {lesson['id']} --open. It is public, and they press Create themselves.")  # fmt: skip


# What the checks teach


def _learn(options: argparse.Namespace) -> int:
    text = " ".join(options.words) or sys.stdin.read()
    name, problem = learning.learn(_case(options), text, options.sample)
    print(problem or f"Learned: {name}. The next checks look for it. check.py forget {name} removes it.",
          file=sys.stderr if problem else sys.stdout)  # fmt: skip
    if not problem and (word := learning.one_name(text)):
        print(f"All its texts hold the same name ({word}): the same trap under another name would pass. If you can, learn a rule on what it does: "
              "the way it hides, the file that it leaves, the words of its message. Then forget this one.")  # fmt: skip
    return 3 if problem else 0


def _wrong(options: argparse.Namespace) -> int:
    answer, *why = options.words or [""]
    if answer not in learning.ORDER:
        print(f"Say what the answer should have been: {', '.join(learning.ORDER)}.", file=sys.stderr)
        return 3
    case = _case(options)
    given = case.verdict.answer if case.verdict else "check"
    if nature.established(case) and learning.ORDER.index(answer) < learning.ORDER.index(given):
        print("A tool that is risky by nature keeps its answer: working well does not make it less risky. Nothing was noted.",
              file=sys.stderr)  # fmt: skip
        return 3
    if case.verdict and answer == given:
        print("This is the answer that was given. Nothing was noted.", file=sys.stderr)
        return 3
    print(f"Noted: lesson {learning.correct(case, answer, ' '.join(why))}.")
    _offer(case)
    return 0


def _same(options: argparse.Namespace) -> int:
    numbers = [int(word) for word in options.words if word.isdigit()]
    kept = learning.merge(*numbers) if len(numbers) == len(options.words) == 2 else None
    if not kept:
        print("Give the numbers of two lessons of the same kind (check.py lessons).", file=sys.stderr)
        return 3
    print(f"One lesson: {kept['id']}, met in {kept['seen']} different things.")
    if options.case or (home() / "live" / f"{os.environ.get('CLAUDE_CODE_SESSION_ID', '')}.json").is_file():
        _offer(_case(options))
    return 0


def _lessons(options: argparse.Namespace) -> int:
    done = learning.checks()
    fixed = sum("corrected" in one for one in done)
    print(f"{len(done)} checks remembered, {fixed} answers corrected by hand.")
    for one in sorted(learning.lessons(), key=lambda one: -one["seen"]):
        why = f" | {one['why']}" if one.get("why") else ""
        print(f"  [{one['id']}] {one['type']} x{one['seen']} {one['about']}: {one['text']}{why}")
    for name, place in learning.rules().items():
        print(f"  rule {name}: {place}")
    return 0


def _share(options: argparse.Namespace) -> int:
    number, *words = options.words or [""]
    sentence = " ".join(words).strip()
    if len(sentence) > tickets.SENTENCE:
        print(f"This is the title of the ticket: {tickets.SENTENCE} characters at most, and yours has {len(sentence)}.", file=sys.stderr)  # fmt: skip
        return 3
    named = True if options.name else False if options.no_name else None
    told = tickets.share(int(number), named, sentence) if number.isdigit() else None
    if not told:
        print("Give the number of a lesson (check.py lessons).", file=sys.stderr)
        return 3
    print(told.text)
    place = tickets.prepare(int(number))
    if options.open and place and _browse(place):
        print("\nIt is open in their browser. Nothing is public before they press Create.")
    elif options.open:
        print(
            f"\nNo browser here. Nothing is public. To send it, they open this address and press Create:\n{told.address}"
        )
    else:
        print(f"\nReady. Nothing is public. Read it: does it say enough for somebody who never saw this file? After a yes: check.py share {number} --open")  # fmt: skip
    return 0


def _publish(options: argparse.Namespace) -> int:
    """Nothing leaves this computer from here: the person reads the page, then posts it themselves, where they want."""
    case = _case(options)
    why = publish.refused(case)
    if why:
        print(f"This report cannot be shared: {why}", file=sys.stderr)
        return 3
    place = publish.prepare(
        case, False if options.no_name else True if getattr(options, "name", False) else None
    )
    assert place
    case.save()
    print(publish.told(case, case.named))
    if options.open and _browse(place):
        print(
            "\nThe page is open in their browser. Nothing is public before they paste it somewhere themselves."
        )
    else:
        print(f"\nNothing is public. The page to read: {place}")
    return 0


def _further(options: argparse.Namespace) -> int:
    """The person reads what it costs, then goes there or not. No file is ever sent from here."""
    case = _case(options)
    print(further.told(case))
    place = further.prepare(case)
    if not place:
        print("\nNo page: this is only for a program whose answer is CHECK FIRST, once the check is over.")
        return 0 if further.subject(case) else 3
    case.save()
    if options.open and _browse(place):
        print("\nThe page is open in their browser.")
    else:
        print(f"\nThe page: {place}")
    return 0


def _browse(place: Path) -> bool:
    """False when there is no screen: a server, a container, a session from afar."""
    if sys.platform.startswith("linux") and not (
        os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    ):
        return False
    if os.environ.get("SSH_CONNECTION"):
        return False
    try:
        return webbrowser.open(place.resolve().as_uri())
    except (OSError, webbrowser.Error):
        return False


def _forget(options: argparse.Namespace) -> int:
    done = bool(options.words) and learning.forget(options.words[0])
    print("Forgotten." if done else "Nothing has this number or this name.")
    return 0 if done else 3


def _forget_old_copies() -> None:
    """Checks that nobody finished leave copies of dangerous files behind."""
    for place in (home() / "cases").glob("*/files"):
        with contextlib.suppress(OSError):  # another check that starts now cleans the same ones
            if time.time() - place.stat().st_mtime > 2 * 86_400:
                _remove(place)


def _remove(folder: Path) -> None:
    def again(work: Any, path: str, _: BaseException) -> None:
        with contextlib.suppress(OSError):
            os.chmod(path, 0o700)  # git writes its objects read-only
            work(path)

    if folder.is_dir():
        if sys.version_info >= (3, 12):
            shutil.rmtree(folder, onexc=again)
        else:
            shutil.rmtree(folder, onerror=lambda work, path, told: again(work, path, told[1]))


def _show(options: argparse.Namespace) -> int:
    print(json.dumps(_case(options).as_dict(), ensure_ascii=False, indent=1))
    return 0


def _infected(options: argparse.Namespace) -> int:
    print(INFECTED[Speaker(options.lang or _language()).place])
    return 0


def _tools(options: argparse.Namespace) -> int:
    known = tools.catalogue()
    if options.words[:1] == ["install"]:
        wanted = options.words[1:] or [id for id, tool in known.items() if tool.asset]
        for id in wanted:
            tool = known[id]
            problem = "" if tool.path() else tools.install(tool)
            print(f"{tool.name} {tool.version}: {problem or tool.path()}", flush=True)
        return 0
    language = options.lang or _language()
    for tool in known.values():
        if not tool.asset:
            print(f"not made for this system: {tool.id} {tool.version}")
            continue
        size = rules.size(tool.asset.get("size", 0), language)
        print(
            f"{'ok     ' if tool.path() else 'missing'} {tool.id} {tool.version} ({size}, {tool.licence}) {tool.does[language]}"
        )
    print(
        "\nSources that need nothing: Team Cymru, Filescan.io, OSV.dev, winget, GitHub, npm, PyPI, the stores, DNS filters, lists of scams."
    )
    state = (
        "connected"
        if sources.token()
        else "connected with a key"
        if key("virustotal")
        else "not connected (check.py connect virustotal)"
    )
    print(f"VirusTotal: {state}")
    print(
        f"MalwareBazaar: {'connected' if key('abusech') else 'not connected (free key: https://auth.abuse.ch, variable ABUSECH_AUTH_KEY)'}"
    )
    return 0


def _connect(options: argparse.Namespace) -> int:
    """VirusTotal gives each person an identity of their own, without an account. One is enough: it is kept and used again."""
    if options.words != ["virustotal"]:
        print("Only VirusTotal can be connected this way.", file=sys.stderr)
        return 3
    if sources.token():
        print(f"Already connected ({sources.place()}).")
        return 0
    problem = sources.register()
    print(
        problem
        or f"Connected. The identity is kept in {sources.place()}: 1000 questions a day, for this person only."
    )
    return 3 if problem else 0


def _language() -> str:
    told = os.environ.get("LC_ALL") or os.environ.get("LANG") or locale.getlocale()[0] or ""
    return "fr" if told.lower().startswith("fr") else "en"


if __name__ == "__main__":
    # Windows reads what is piped in its own old alphabet, and its old PowerShell adds a mark at the start.
    for stream, alphabet in ((sys.stdin, "utf-8-sig"), (sys.stdout, "utf-8"), (sys.stderr, "utf-8")):
        stream.reconfigure(encoding=alphabet, errors="replace")  # type: ignore[union-attr]
    try:
        sys.exit(main())
    except Exception:  # Python would end with 1, which is the code of CHECK FIRST
        traceback.print_exc()
        sys.exit(3)
