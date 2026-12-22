"""Measure the tool: real installers must pass, harmless copies of real attacks must not.

    python bench/run.py installers    asks the real sites, about a minute
    python bench/run.py fresh         the same on 30 scripts that I first ran without having seen them
    python bench/run.py later         the same on 32 scripts first run when the tool was finished
    python bench/run.py attacks       no network at all
    python bench/run.py files         170 fingerprints of programs, with VirusTotal and MalwareBazaar
    python bench/run.py archives      the same on 80 archives, drawn after the rule on closed archives
    python bench/run.py windows       100 installers and 100 recent malware, without any key, about a minute
    python bench/run.py keys          the first three lists together, with VirusTotal and MalwareBazaar

With --cache FOLDER, the answers of the sites are kept there and used again the next time. For `files`,
`archives` and `keys` it is required, and `windows` then uses the keys too: a free key gives 4 answers a
minute, so the first time takes up to 50 minutes. No file is downloaded, except by `keys`, which reads the
programs in memory to know their fingerprint, as the tool does.

VirusTotal is not asked by the others: programs are counted as reached, and their fingerprint as known, so
that the result does not depend on a key. Set GITHUB_TOKEN to avoid the limit of 60 questions an hour.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path

HERE = Path(__file__).parent
sys.path[:0] = [str(HERE.parent / "src"), str(HERE.parent / "tests"), str(HERE)]

from whatwillrun.catalog import Winget  # noqa: E402
from whatwillrun.chain import Chain  # noqa: E402
from whatwillrun.deep import study  # noqa: E402
from whatwillrun.fetch import Fetched, Fetcher  # noqa: E402
from whatwillrun.github import GitHub  # noqa: E402
from whatwillrun.model import Report  # noqa: E402
from whatwillrun.reputation import MalwareBazaar, Reputation, VirusTotal  # noqa: E402
from whatwillrun.target import parse  # noqa: E402
from whatwillrun.values import show  # noqa: E402
from whatwillrun.verdict import decide, missing_variant  # noqa: E402

REACHED = {"", "too_big", "too_slow"}  # a program found but not downloaded to the end


class Known:
    """Answers that every fingerprint is known and that no engine reports it."""

    def look_up(self, fingerprint):
        return Reputation("clean", 0, 70, sources=100)


class Remembered:
    """Keep the answers of the sites on the disk, to measure twice the same thing."""

    def __init__(self, web, folder):
        self.web, self.folder = web, folder
        folder.mkdir(parents=True, exist_ok=True)

    def get(self, url, agent="", headers=None, form=None):
        if form:
            return self.web.get(url, agent, headers, form)
        place = (
            self.folder
            / hashlib.sha256(
                f"{agent} {url} {sorted((headers or {}).keys() - {'Authorization'})}".encode()
            ).hexdigest()[:32]
        )
        if place.exists():
            kept = json.loads(place.read_text(encoding="utf-8"))
            return Fetched(**kept | {"data": base64.b64decode(kept["data"])})
        page = self.web.get(url, agent, headers)
        if page.error in ("", "too_big", "http_404"):
            kept = asdict(page) | {"data": base64.b64encode(page.data).decode()}
            place.write_text(json.dumps(kept), encoding="utf-8")
        return page


class Light(Fetcher):
    """Pages are read whole, but only the beginning of the programs."""

    def _body(self, answer, page, deadline):
        self.max_bytes = 20_000_000 if re.search(r"text|json|xml|script", page.content_type) else 1_500_000
        super()._body(answer, page, deadline)


def follow(command, web):
    started = time.monotonic()
    report = Chain(web, Known(), GitHub(web, os.environ.get("GITHUB_TOKEN", ""))).follow(parse(command))
    return report, time.monotonic() - started


def fresh(cache=None):
    return installers(cache, "fresh.txt")


def later(cache=None):
    return installers(cache, "later.txt")


def commands(file):
    return [row.split(" | ", 1) for row in (HERE / file).read_text(encoding="utf-8").splitlines()
            if row and not row.startswith("#")]  # fmt: skip


def describe(name, report, seconds):
    steps = [s for s in report.steps if not s.elsewhere and not missing_variant(s, report)]
    missed = [f"{show(step.name)}: {step.reason}" for step in steps if step.reason not in REACHED]
    return {
        "name": name,
        "answer": report.answer,
        "steps": len(steps),
        "followed": len(steps) - len(missed),
        "missed": missed + [f"line {gap.line}: {gap.reason}" for gap in report.gaps],
        "signals": sorted({signal.rule for signal in report.reasons}),
        "seconds": round(seconds, 1),
    }


def installers(cache=None, file="installers.txt"):
    def one(row):
        web = Light(timeout=8, max_seconds=10)
        report, seconds = follow(row[1], Remembered(web, cache) if cache else web)
        result = describe(row[0], report, seconds)
        if report.answer == "check" and not result["missed"] and not report.reasons:
            result["answer"] = "nothing_found"  # only the size of a program was in the way
        return result

    with ThreadPoolExecutor(12) as pool:
        return list(pool.map(one, commands(file)))


def keys(cache=None):
    """The 103 install commands as somebody who has the two free keys sees them."""
    if cache is None:
        sys.exit("--cache is required: a free key of VirusTotal only gives 4 answers a minute")
    saved = Saved(cache)

    def one(row):
        started = time.monotonic()
        web = Fetcher()
        github = GitHub(web, os.environ.get("GITHUB_TOKEN", ""))
        engines = VirusTotal(saved, os.environ.get("VT_API_KEY", "saved"))
        bazaar = MalwareBazaar(saved, os.environ.get("ABUSECH_AUTH_KEY", "saved"))
        report = Chain(web, engines, github, bazaar, Winget(web, github)).follow(parse(row[1]))
        return describe(row[0], report, time.monotonic() - started) | {
            "programs": [
                {"name": show(step.name), "sha256": step.sha256, "reason": step.reason,
                 "winget": step.listing.state if step.listing else "",
                 **({"state": step.reputation.state, "malicious": step.reputation.malicious,
                     "sources": step.reputation.sources} if step.reputation else {})}
                for step in report.steps if step.kind in ("program", "archive")
            ]
        }  # fmt: skip

    rows = [row for file in ("installers.txt", "fresh.txt", "later.txt") for row in commands(file)]
    with ThreadPoolExecutor(6) as pool:
        return list(pool.map(one, rows))


def attacks(cache=None):
    from attacks import ATTACKS

    from web import FakeWeb

    results = []
    for attack in ATTACKS:
        report, seconds = follow(attack.command, FakeWeb(attack.pages))
        names = {step.name for step in report.steps} | {signal.rule for signal in report.signals}
        results.append({
            "name": attack.name, "answer": report.answer, "steps": len(report.steps),
            "missed": sorted(attack.expected - names), "signals": sorted({s.rule for s in report.reasons}),
            "seconds": round(seconds, 2),
        })  # fmt: skip
    return results


COLUMNS = ("both", "no_winget", "both_deep", "virustotal", "virustotal_deep", "malwarebazaar", "no_key")
PROGRAMS = {"peexe", "pedll", "msi", "zip", "7zip", "rar"}


class Saved:
    """The answers of VirusTotal and MalwareBazaar, one file for each fingerprint, asked when they are missing."""

    def __init__(self, folder):
        self.folder, self.web = folder, Fetcher()
        folder.mkdir(parents=True, exist_ok=True)

    def get(self, url, agent="", headers=None, form=None):
        if form:
            place = self.folder / f"mb-{form['hash']}.json"
            if not place.exists():
                page = self.web.get(url, agent, headers, form)
                if page.error:
                    return page
                place.write_bytes(page.data)
            data = place.read_bytes()
            return Fetched(url, url, 200, data, "", len(data), True)
        place = self.folder / f"{url.rsplit('/', 1)[1]}.json"
        if not place.exists():
            time.sleep(15.3)
            page = self.web.get(url, agent, headers)
            if page.error not in ("", "http_404"):
                return page
            place.write_bytes(page.data or b"{}")
        data = place.read_bytes()
        missing = b'"attributes"' not in data
        return Fetched(url, url, 404 if missing else 200, data, "", len(data), True, "http_404" * missing)


def archives(cache=None):
    return files(cache, "archives.txt")


def windows(cache=None):
    """Without a key, an official installer can only be recognised by its project or by the catalogue of winget."""
    if cache:
        return files(cache, "windows.txt")
    web = Fetcher()
    github = GitHub(web, os.environ.get("GITHUB_TOKEN", ""))
    catalog = Winget(web, github)
    catalog.look_up("https://www.7-zip.org/7z.exe", "", "0" * 64)  # reads the index once, before the threads

    def answer(row, winget):
        chain = Chain(web, VirusTotal(web), github, None, winget)
        chain.report = Report(row[3])
        step = chain._step("program", name=row[2], sha256=row[3], url=row[2] if row[0] == "honest" else "")
        chain._github(step, step.url)
        chain._reputation(step)
        decide(chain.report)
        return chain.report.answer, step.listing

    def one(row):
        found, listing = answer(row, catalog)
        return {
            "name": f"{row[0]} {row[1]} {row[2]}", "kind": row[0], "sha256": row[3], "file_type": "unknown",
            "no_key": found, "no_key_no_winget": answer(row, None)[0],
            "winget": listing.state if listing else "", "package": listing.package if listing else "",
        }  # fmt: skip

    rows = [row.split(" | ") for row in (HERE / "windows.txt").read_text(encoding="utf-8").splitlines()
            if row and not row.startswith("#")]  # fmt: skip
    with ThreadPoolExecutor(8) as pool:
        return list(pool.map(one, rows))


def files(cache=None, file="files.txt"):
    """What the tool answers for a program that it only knows by its fingerprint and its address."""
    if cache is None:
        sys.exit("--cache is required: a free key of VirusTotal only gives 4 answers a minute")
    web = Fetcher()
    github = GitHub(web, os.environ.get("GITHUB_TOKEN", ""))
    saved = Saved(cache)
    rows = [row.split(" | ") for row in (HERE / file).read_text(encoding="utf-8").splitlines()
            if row and not row.startswith("#")]  # fmt: skip

    catalog = Winget(web, github)
    catalog.look_up("https://www.7-zip.org/7z.exe", "", "0" * 64)  # reads the index once, before the threads

    def answers(row, virustotal, bazaar, winget=catalog):
        kind, _, name, fingerprint = row
        engines = VirusTotal(saved, virustotal)
        chain = Chain(web, engines, github, MalwareBazaar(saved, bazaar), winget)
        chain.report = Report(fingerprint)
        step = chain._step("program", name=name, sha256=fingerprint, url=name if kind == "honest" else "")
        chain._github(step, step.url)
        chain._reputation(step)
        decide(chain.report)
        quick = chain.report.answer
        study(chain.report, github)
        return quick, chain.report.answer, step

    def one(row):
        first, second = os.environ.get("VT_API_KEY", "saved"), os.environ.get("ABUSECH_AUTH_KEY", "saved")
        both, deep, step = answers(row, first, second)
        found = step.reputation
        page = json.loads((cache / f"{row[3]}.json").read_bytes()) if found.state != "limited" else {}
        file_type = page.get("data", {}).get("attributes", {}).get("type_tag", "unknown")
        virustotal, virustotal_deep, _ = answers(row, first, "")
        bazaar, _, alone = answers(row, "", second)
        return {
            "name": f"{row[0]} {row[1]} {row[2]}", "kind": row[0], "sha256": row[3], "file_type": file_type,
            "both": both, "both_deep": deep, "no_winget": answers(row, first, second, None)[0],
            "virustotal": virustotal, "virustotal_deep": virustotal_deep,
            "malwarebazaar": bazaar, "no_key": answers(row, "", "")[0], "state": found.state,
            "malicious": found.malicious, "engines": found.engines, "major": found.major,
            "sources": found.sources, "family": found.family,
            "sample": alone.sample.state, "sample_family": alone.sample.family,
            "winget": step.listing.state if step.listing else "",
            "package": step.listing.package if step.listing else "",
            "established": bool(step.project and step.project.established),
        }  # fmt: skip

    with ThreadPoolExecutor(8 if all((cache / f"{r[3]}.json").exists() for r in rows) else 1) as pool:
        return list(pool.map(one, rows))


def show_files(results):
    for kind in ("honest", "malicious"):
        for title, kept in (
            ("programs and archives", [r for r in results if r["kind"] == kind and r["file_type"] in PROGRAMS]),
            ("other files", [r for r in results if r["kind"] == kind and r["file_type"] not in
                             PROGRAMS | {"unknown"}]),
            ("unknown, or not asked", [r for r in results if r["kind"] == kind and r["file_type"] == "unknown"]),
        ):  # fmt: skip
            for column in [column for column in (*COLUMNS, "no_key_no_winget") if kept and column in kept[0]]:
                count = Counter(r[column] for r in kept)
                print(f"{kind:<10} {title:<22} {column:<16} {len(kept):>3} files: {count['stop']} stop, "
                      f"{count['check']} check, {count['nothing_found']} nothing found")  # fmt: skip


LISTS = {"installers": installers, "fresh": fresh, "later": later, "attacks": attacks, "files": files,
         "archives": archives, "windows": windows, "keys": keys}  # fmt: skip


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("what", choices=[*LISTS])
    parser.add_argument("--json", type=Path, help="also write the results here")
    parser.add_argument("--cache", type=Path, help="keep the pages of the sites in this folder")
    options = parser.parse_args()
    results = LISTS[options.what](options.cache)
    if options.json:
        options.json.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if options.what in ("files", "archives", "windows"):
        show_files(results)
        return
    for row in results:
        details = "; ".join([*row["signals"], *row["missed"]])
        print(
            f"{row['answer']:<14} {row['name']:<28} {row['steps']:>2} steps {row['seconds']:>5}s  {details[:150]}"
        )
    count = {
        answer: sum(row["answer"] == answer for row in results)
        for answer in ("stop", "check", "nothing_found")
    }
    print(f"\n{len(results)} {options.what}: {count['stop']} stop, {count['check']} check, "
          f"{count['nothing_found']} nothing found")  # fmt: skip
    if options.what != "attacks":
        followed, total = sum(r["followed"] for r in results), sum(r["steps"] for r in results)
        print(f"steps followed: {followed}/{total} ({100 * followed // max(1, total)} %)")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
