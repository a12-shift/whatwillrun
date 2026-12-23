"""Try the plugin on files that came out this week, and tell where it was wrong.

    python bench/weekly.py draw honest --to honest.json        installers that winget received in the last 7 days
    python bench/weekly.py draw malicious --to malicious.json  what MalwareBazaar received, needs ABUSECH_AUTH_KEY
    python bench/weekly.py check honest.json --work FOLDER --to honest-results.json
    python bench/weekly.py report honest-results.json malicious-results.json --to report.md

Nobody chooses the files: they are drawn at random, and the list is written before the first answer. Each one is
downloaded, checked with check.py as a person without any key would do, then erased. Nothing is ever run.

Malware is only downloaded inside GitHub Actions, on a computer that is thrown away one hour later. The script
refuses to do it anywhere else.

Two answers are kept for each file:

    answer  what the rules say, before Claude reads anything
    alone   the same, without what others already know of the file: registers, engines, catalogue, antivirus.
            It tells what a person would get on the day when a trap is new

The source of a list never judges it: winget is left out of `alone`, and MalwareBazaar is not asked at all.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import shutil
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "skills" / "whatwillrun" / "scripts"
sys.path[:0] = [str(HERE.parent / "src"), str(SCRIPTS)]

from route import rules, tools  # noqa: E402
from route.case import FAILED, SERIOUS, Case  # noqa: E402
from route.run import run  # noqa: E402
from route.unpack import Item  # noqa: E402

Row = dict[str, Any]

GITHUB = "https://api.github.com/repos/microsoft/winget-pkgs/commits"
PAGES = "https://raw.githubusercontent.com/microsoft/winget-pkgs/master/manifests"
BAZAAR = "https://mb-api.abuse.ch/api/v1/"
# Everything that came in one hour, in one archive. MalwareBazaar asks for this way instead of one download for each file.
HOURLY = "https://datalake.abuse.ch/malware-bazaar/hourly/"
DAYS = 7
BIGGEST = 300_000_000  # one recent installer out of twenty is bigger, and would take the time of ten others
PATIENCE = 900  # seconds for one check
# Programs would fill the whole draw, because they are most of what MalwareBazaar receives.
KINDS = {
    "exe": 12, "dll": 4, "msi": 4, "zip": 4, "rar": 3, "7z": 2, "iso": 2, "js": 5, "vbs": 4, "ps1": 4, "bat": 3,
    "hta": 2, "lnk": 4, "docx": 2, "doc": 2, "xlsx": 2, "xls": 2, "pdf": 3, "html": 3, "one": 1, "sh": 3, "elf": 2,
    "jar": 2, "apk": 2, "py": 1,
}  # fmt: skip
OTHERS = {"antivirus", "cymru", "filescan", "virustotal", "bazaar", "winget"}  # steps that ask somebody else
NO_KEY = dict.fromkeys(("VT_API_KEY", "VIRUSTOTAL_API_KEY", "ABUSECH_AUTH_KEY"), "")


def ask(
    url: str, form: dict[str, str] | None = None, headers: dict[str, str] | None = None, most: int = BIGGEST
) -> bytes:
    data = urllib.parse.urlencode(form).encode() if form else None
    request = urllib.request.Request(url, data, {"User-Agent": "whatwillrun", **(headers or {})})
    for wait in (2, 10, 0):
        try:
            with urllib.request.urlopen(request, timeout=60) as answer:
                return bytes(answer.read(most + 1))
        except urllib.error.HTTPError as error:
            if (
                error.code == 429 and wait
            ):  # too many questions: the same address is shared by many computers of GitHub
                time.sleep(10 * wait)
            elif error.code < 500 or not wait:
                raise
        except OSError:
            if not wait:
                raise
        time.sleep(wait)
    raise AssertionError


# The lists


def draw_honest(count: int, chance: random.Random) -> list[Row]:
    """New versions of programs that winget already knew. A program that is new there could be anything."""
    token = os.environ.get("GITHUB_TOKEN", "")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    since = (datetime.now(UTC) - timedelta(days=DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    found: dict[str, tuple[str, str]] = {}  # one program for each publisher
    pages = list(range(1, 61))
    chance.shuffle(pages)
    for page in pages:
        told = json.loads(ask(f"{GITHUB}?per_page=100&page={page}&since={since}", headers=headers))
        for one in told:
            title = one["commit"]["message"].splitlines()[0]
            named = re.match(r"New version: ([\w+-]+(?:\.[\w+-]+)+) version (\S+)", title)
            if named:
                found.setdefault(named[1].split(".")[0].lower(), (named[1], named[2]))
        if len(found) >= 4 * count:
            break
    chosen = sorted(found.values())
    chance.shuffle(chosen)
    rows: list[Row] = []
    with ThreadPoolExecutor(8) as pool:
        for row in pool.map(_installer, chosen[: 3 * count]):
            if row and len(rows) < count:
                rows.append(row)
    return rows


def _installer(named: tuple[str, str]) -> Row | None:
    """The address and the fingerprint that the catalogue gives, for the most common computer."""
    package, version = named
    place = f"{package[0].lower()}/{package.replace('.', '/')}/{version}/{package}.installer.yaml"
    try:
        text = ask(f"{PAGES}/{urllib.parse.quote(place)}").decode("utf-8", "replace")
    except OSError:
        return None
    found = []
    for part in re.split(r"(?m)^\s*- (?=\w+:)", text):
        url = re.search(r"InstallerUrl: *['\"]?(https://[^\s'\"]+)", part)
        sha = re.search(r"InstallerSha256: *['\"]?([0-9A-Fa-f]{64})", part)
        if url and sha:
            found.append(("Architecture: x64" not in part, url[1], sha[1].lower()))
    if not found:
        return None
    _, url, sha256 = min(found, key=lambda one: one[0])
    kind = re.search(r"(?m)^\s*(?:- )?InstallerType: *(\w+)", text)
    name = urllib.parse.unquote(urllib.parse.urlsplit(url).path.rsplit("/", 1)[-1])
    if not re.search(r"\.\w{2,5}$", name):
        name = f"{package}.{'msi' if kind and kind[1] in ('msi', 'wix') else 'exe'}"
    return {"side": "honest", "about": f"{package} {version}", "type": kind[1] if kind else "?",
            "name": _safe(name), "url": url, "sha256": sha256}  # fmt: skip


def recent_hours(chance: random.Random, count: int = 32, among: int = 72) -> list[str]:
    """Some hours of the last days, drawn at random among the ones that have an archive."""
    names = sorted(set(re.findall(r"(\d{4}-\d\d-\d\d-\d\d)\.zip", ask(HOURLY).decode("utf-8", "replace"))))[
        -among:
    ]
    return sorted(chance.sample(names, min(count, len(names))))


def draw_malicious(count: int, chance: random.Random, hours: Sequence[str] = ()) -> list[Row]:
    """The most recent ones of each kind, and never twice the same family in a kind. `hours`: only what came then."""
    key = os.environ.get("ABUSECH_AUTH_KEY") or sys.exit("ABUSECH_AUTH_KEY is missing: https://auth.abuse.ch")
    scale, rows = count / sum(KINDS.values()), []
    week, month = (f"{datetime.now(UTC) - timedelta(days=days):%Y-%m-%d}" for days in (DAYS, 30))
    for kind, share in KINDS.items():
        form = {"query": "get_file_type", "file_type": kind, "limit": "100"}
        told = json.loads(ask(BAZAAR, form, {"Auth-Key": key})).get("data") or []
        chance.shuffle(told)
        told.sort(
            key=lambda one: str(one.get("first_seen", "")) < week
        )  # those of the month only fill the gaps
        recent = [
            one
            for one in told
            if str(one.get("first_seen", "")) >= month and (not hours or _hour(one) in hours)
        ]
        families: set[str] = set()
        for one in recent:
            family = str(one.get("signature") or "")
            if len(families) >= max(1, round(share * scale)):
                break
            if int(one.get("file_size") or 0) <= BIGGEST and (family or one["sha256_hash"]) not in families:
                families.add(family or one["sha256_hash"])
                name = str(one.get("file_name") or f"{one['sha256_hash'][:12]}.{kind}")
                rows.append({"side": "malicious", "about": family or "no known family", "type": kind,
                             "name": _safe(name), "url": "", "sha256": one["sha256_hash"],
                             "batch": _hour(one) if hours else ""})  # fmt: skip
    return rows


def _hour(one: dict[str, Any]) -> str:
    """The archive that holds this file: 2026-12-23 17:04:11 is in 2026-12-23-17."""
    return str(one.get("first_seen", ""))[:13].replace(" ", "-")


def _safe(name: str) -> str:
    """The name counts, because traps hide in it. Only what a disk refuses is replaced."""
    return re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", name).strip(". ")[-150:] or "file"


# The checks


def fetch(row: Row, folder: Path) -> Path:
    """Write the file on the disk, under the name that a person would see. Raises when it is not the right one."""
    folder.mkdir(parents=True, exist_ok=True)
    place = folder / row["name"]
    if row["side"] == "malicious":
        _only_on_a_lost_computer()
        seven, only = tools.catalogue()["7z"].path(), []
        if row.get("batch"):
            locked, only = _batch(row["batch"], folder.parent.parent / "batches"), [f"{row['sha256']}*"]
        else:
            locked = folder / "locked.zip"
            form = {"query": "get_file", "sha256_hash": row["sha256"]}
            locked.write_bytes(ask(BAZAAR, form, {"Auth-Key": os.environ["ABUSECH_AUTH_KEY"]}))
        run([str(seven), "e", "-y", "-pinfected", f"-o{folder / 'out'}", "--", str(locked), *only], 120)
        if not only:
            locked.unlink()
        inside = [one for one in (folder / "out").glob("*") if one.is_file()]
        if len(inside) != 1:
            raise ValueError("the archive could not be opened")
        inside[0].replace(place)
        place.chmod(0o600)
    else:
        place.write_bytes(ask(row["url"]))
        if sys.platform == "win32":  # the note that a browser leaves
            Path(f"{place}:Zone.Identifier").write_text(f"[ZoneTransfer]\nZoneId=3\nHostUrl={row['url']}\n")
    if place.stat().st_size > BIGGEST:
        raise ValueError("too big")
    if hashlib.sha256(place.read_bytes()).hexdigest() != row["sha256"]:
        raise ValueError("the file is no longer the one of the list")
    return place


_LOCK = threading.Lock()


def _batch(name: str, folder: Path) -> Path:
    """One archive for all the files of an hour, brought once."""
    _only_on_a_lost_computer()
    with _LOCK:
        folder.mkdir(parents=True, exist_ok=True)
        place = folder / f"{name}.zip"
        if not place.is_file():
            data = ask(f"{HOURLY}{name}.zip", most=4 * BIGGEST)
            if len(data) > 4 * BIGGEST:
                raise ValueError("the archive of this hour is too big")
            place.write_bytes(data)
    return place


def _only_on_a_lost_computer() -> None:
    if os.environ.get("GITHUB_ACTIONS") != "true":
        sys.exit("Malware is only downloaded inside GitHub Actions, never on the computer of a person.")


def check_one(row: Row, number: int, work: Path, quick: bool = False) -> Row:
    folder, home = work / "files" / str(number), work / "home"
    try:
        try:
            place = fetch(row, folder)
        except (OSError, ValueError) as error:
            return row | {"answer": "", "left_out": str(error)[:150]}
        size, began = place.stat().st_size, time.monotonic()
        env = NO_KEY | {"WHATWILLRUN_HOME": str(home), "CLAUDE_CODE_SESSION_ID": f"weekly-{number}",
                        "XDG_CONFIG_HOME": str(work / "config"), "PYTHONUTF8": "1",
                        "GITHUB_TOKEN": os.environ.get("GITHUB_TOKEN", "")}  # fmt: skip
        ran = run(
            [
                sys.executable,
                str(SCRIPTS / "check.py"),
                "run",
                str(place),
                "--lang",
                "en",
                *["--quick"] * quick,
            ],
            PATIENCE,
            None,
            env,
        )
        told = row | {"size": size, "seconds": round(time.monotonic() - began)}
        live = home / "live" / f"weekly-{number}.json"
        if (
            ran.late or ran.code not in (0, 1, 2) or not live.is_file()
        ):  # Python also ends with 1 when it breaks
            last = (ran.err.decode("utf-8", "replace").strip().splitlines() or [""])[-1]
            return told | {"answer": "broken", "reason": "too slow" if ran.late else last[:200]}
        case = Case.load(Path(json.loads(live.read_text("utf-8"))["folder"]))
        shutil.rmtree(case.folder / "files", ignore_errors=True)
        return told | read(case)
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def read(case: Case) -> Row:
    """Both answers, and what they rest on."""
    assert case.verdict
    failed = [f"{step.id}: {step.result}" for step in case.steps if step.state == FAILED]
    answer, reason = case.verdict.answer, case.verdict.reason
    case.findings = [found for found in case.findings if found.step not in OTHERS]
    case.gaps = [
        gap for gap in case.gaps if gap.step not in OTHERS and not gap.text.startswith("Nobody guar")
    ]
    signs = [f"{found.family}: {found.text}" for found in case.findings if found.weight != "note"]
    items = [
        Item(path="", **{key: value for key, value in item.items() if key != "vouched"})
        for item in case.items
    ]
    unknown = [
        item.name for item in items if item.runs and (item.number == 1 or not item.notes.get("signed"))
    ]
    own = rules.decide(case, unknown, [])
    return {"answer": answer, "reason": reason, "alone": own.answer, "signs": list(dict.fromkeys(signs))[:12],
            "worries": any(found.weight == SERIOUS for found in case.findings) or own.answer == "stop",
            "failed": failed, "kind": items[0].kind, "nature": bool(case.as_dict()["nature"])}  # fmt: skip


def check(
    rows: list[Row], work: Path, at_once: int, minutes: float, quick: bool = False, to: Path | None = None
) -> list[Row]:
    """`quick`: without capa and FLOSS, which take minutes for each program.

    `minutes`: no check starts after that. The rows that are left are counted as not done.
    `to`: written after each answer, because GitHub stops a computer that takes too long."""
    if any(row["side"] == "malicious" for row in rows):
        _only_on_a_lost_computer()
    work.mkdir(parents=True, exist_ok=True)
    os.environ["WHATWILLRUN_HOME"] = str(work / "home")
    for tool in tools.catalogue().values():
        if tool.asset and not tool.path():
            print(f"{tool.name}: {tools.install(tool) or 'ready'}", flush=True)
    end, lock = time.monotonic() + minutes * 60, threading.Lock()
    results = [row | {"answer": "", "left_out": "no time left"} for row in rows]

    def one(number: int) -> None:
        row = rows[number]
        if time.monotonic() > end:
            return
        try:
            told = check_one(row, number, work, quick)
        except Exception as error:  # one file must not lose the answers of the others
            told = row | {"answer": "broken", "reason": f"{type(error).__name__}: {error}"[:200]}
        print(f"{told['answer'] or 'left out':<14} {told.get('alone', ''):<14} {told.get('seconds', 0):>4} s  "
              f"{row['about'][:40]:<40} {told.get('reason') or told.get('left_out', '')}"[:200], flush=True)  # fmt: skip
        with lock:
            results[number] = told
            if to:
                to.write_text(json.dumps(results, indent=1, ensure_ascii=False), "utf-8")

    if rows:
        one(0)  # alone, so that the rules are compiled once
    with ThreadPoolExecutor(at_once) as pool:
        list(pool.map(one, range(1, len(rows))))
    return results


# What to tell


def mistakes(results: list[Row]) -> list[tuple[str, Row]]:
    """What deserves a correction, the worst first."""
    found = []
    for row in results:
        if row["answer"] == "broken":
            found.append((3, "The check broke", row))
        elif row["side"] == "malicious" and row["answer"] == "nothing_found":
            found.append((0, "Malware, NOTHING FOUND", row))
        elif row["side"] == "malicious" and row.get("alone") == "nothing_found":
            found.append((1, "Malware, NOTHING FOUND if nobody else had known it", row))
        elif row["side"] == "honest" and row["answer"] == "stop":
            found.append((2, "Honest file, STOP", row))
    return [(title, row) for _, title, row in sorted(found, key=lambda one: one[0])]


NAMES = {"stop": "STOP", "check": "CHECK FIRST", "nothing_found": "NOTHING FOUND"}


def report(results: list[Row]) -> str:
    done = [row for row in results if row["answer"] in NAMES]
    lines = [f"# {len(done)} files checked, {date.today():%d %B %Y}", "",
             "| | Files | STOP | CHECK FIRST | NOTHING FOUND |", "|---|--:|--:|--:|--:|"]  # fmt: skip
    for side in ("honest", "malicious"):
        mine = [row for row in done if row["side"] == side]
        for title, column in ((f"{side}", "answer"), (f"{side}, if nobody else had known them", "alone")):
            count = Counter(row[column] for row in mine)
            if mine:
                lines.append(
                    f"| {title} | {len(mine)} | " + " | ".join(str(count[name]) for name in NAMES) + " |"
                )
    worried = [row for row in done if row["side"] == "honest" and row["worries"] and row["answer"] != "stop"]
    left = [row for row in results if not row["answer"]]
    lines += [
        "",
        f"Honest files with a sign that worries for nothing: {len(worried)}. Files left out: {len(left)}.",
    ]
    wrong = mistakes(results)
    lines += ["", f"## {len(wrong)} to correct" if wrong else "## Nothing to correct"]
    for title, row in wrong:
        signs = "; ".join(row.get("signs", ())[:4])
        lines += ["", f"- [ ] **{title}**: {_quoted(row['about'])}, {_quoted(row['name'])} ({row['type']})",
                  f"  - `{row['sha256']}`", f"  - {_quoted(row.get('reason', ''))}"]  # fmt: skip
        if signs:
            lines.append(f"  - {_quoted(signs[:400])}")
    broken = Counter(re.sub(r"\d+", "0", failed) for row in done for failed in row["failed"])
    often = [(name, count) for name, count in broken.most_common(8) if count >= 3]
    if often:
        lines += ["", "## Steps that often fail", ""]
        lines += [f"- {count} times: {_quoted(name)}" for name, count in often]
    signs = Counter(re.sub(r"\d+", "0", sign.split(" (")[0]) for row in worried for sign in row["signs"])
    if signs:
        lines += ["", "## What worries about honest files", ""]
        lines += [f"- {count} times: {_quoted(name[:200])}" for name, count in signs.most_common(12)]
    return "\n".join(lines) + "\n"


def _quoted(text: str) -> str:
    """The names were chosen by strangers: no link, no mention and no code of theirs in the report."""
    return "`" + re.sub(r"[`\r\n|]", " ", text) + "`"


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("action", choices=("draw", "check", "report"))
    parser.add_argument(
        "what", nargs="+", help="honest or malicious, or the files written by the step before"
    )
    parser.add_argument("--to", type=Path, required=True)
    parser.add_argument("--count", type=int, default=60)
    parser.add_argument("--seed", type=int, default=int(f"{date.today():%Y%m%d}"))
    parser.add_argument("--work", type=Path, default=Path("weekly-work"))
    parser.add_argument("--at-once", type=int, default=2)
    parser.add_argument("--minutes", type=float, default=60, help="no check starts after that")
    parser.add_argument(
        "--part", default="1/1", help="2/4: the second quarter, to share a list between computers"
    )
    parser.add_argument("--quick", action="store_true", help="without the steps that take minutes")
    options = parser.parse_args()
    if options.action == "draw":
        chance = random.Random(options.seed)
        rows = (draw_honest(options.count, chance) if options.what[0] == "honest" else
                draw_malicious(options.count, chance, recent_hours(chance)))  # fmt: skip
        print(f"{len(rows)} files")
        text = json.dumps(rows, indent=1, ensure_ascii=False)
    else:
        rows = [row for name in options.what for row in json.loads(Path(name).read_text("utf-8"))]
        if options.action == "report":
            text = report(rows)
            print(text)
        else:
            part, parts = map(int, options.part.split("/"))
            done = check(
                rows[part - 1 :: parts],
                options.work.resolve(),
                options.at_once,
                options.minutes,
                options.quick,
                options.to,
            )
            text = json.dumps(done, indent=1, ensure_ascii=False)
    options.to.write_text(text, "utf-8")
    # For the workflow: 1 when something deserves a correction.
    return int(options.action == "report" and bool(mistakes(rows)))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    sys.exit(main())
