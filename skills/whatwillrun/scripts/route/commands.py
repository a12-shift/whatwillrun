"""Tell what was given, and follow an install command with the whatwillrun program."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from whatwillrun import target as reader
from whatwillrun.batch import SCRIPT
from whatwillrun.catalog import Winget
from whatwillrun.chain import Chain
from whatwillrun.fetch import Fetcher
from whatwillrun.messages import REASONS
from whatwillrun.messages import RULES as SAID
from whatwillrun.model import Report
from whatwillrun.render import to_json
from whatwillrun.reputation import MalwareBazaar
from whatwillrun.rules import RULES as LEVELS

from . import learning, sites, traces
from .case import CONTEXT, DONE, PROOF, SERIOUS, YOURS, Case, Step, Verdict, ago
from .keys import key
from .rules import decide, judge_traces
from .sources import engines, github_of

# What a command does to the computer, and which is not a sign of theft by itself (nature.py)
_NATURE = {"antivirus_off": "antivirus", "antivirus_exclusion": "antivirus", "protection_off": "protections"}


@dataclass
class Target:
    kind: str  # file, folder, url, repository, package, extension, hash or command
    value: str
    name: str
    language: str = ""
    more: dict[str, str] = field(default_factory=dict)


def recognise(given: str) -> Target:
    text = given.strip()
    bare = text.strip("\"'")
    if "\n" not in bare and len(bare) < 1_000 and not reader.elsewhere(bare):
        try:
            path = Path(bare).expanduser()
            if path.is_file():
                return Target("file", str(path.resolve()), path.name)
            if path.is_dir():
                return Target("folder", str(path.resolve()), path.name)
        except (OSError, ValueError):
            pass
    package = re.fullmatch(r"(npm|pypi|pip|vscode|openvsx|chrome):(\S+)", bare)
    if package:
        return Target("package", bare, package[2], more={"registry": package[1].replace("pip", "pypi")})
    page = re.match(r"https?://(?:www\.)?(npmjs\.com/package|pypi\.org/project|chromewebstore\.google\.com/detail|"
                    r"marketplace\.visualstudio\.com/items\?itemName=)/?([^?#\s]+)", bare)  # fmt: skip
    if page:
        registry = {"npmjs": "npm", "pypi": "pypi", "chrom": "chrome", "marke": "vscode"}[page[1][:5]]
        name = page[2].strip("/")
        name = (
            name.split("/")[-1] if registry == "chrome" else name if registry == "npm" else name.split("/")[0]
        )
        return Target("package", f"{registry}:{name}", name, more={"registry": registry})
    found = reader.parse(text)
    if found.kind == "url":
        return Target("url", _refang(found.value), urlsplit(_refang(found.value)).hostname or found.value)
    if found.kind in ("repository", "hash"):
        return Target(found.kind, found.value, found.value)
    defanged = _refang(bare)
    if defanged != bare and re.match(r"https?://", defanged) and not re.search(r"\s", defanged):
        return Target("url", defanged, urlsplit(defanged).hostname or defanged)
    first = found.value.strip().splitlines()[0][:60] if found.value.strip() else ""
    return Target("command", found.value, first, found.language)


def _refang(text: str) -> str:
    """People write hxxp and [.] so that nobody clicks."""
    return re.sub(r"\[\.\]|\(\.\)", ".", re.sub(r"(?i)^hxxp", "http", text))


def chain(web: Fetcher) -> Chain:
    github = github_of(web)
    return Chain(web, engines(web), github, MalwareBazaar(web, key("abusech")), Winget(web, github))


def follow(case: Case, target: Target) -> None:
    say, plan = case.say, case.plan
    read = plan(
        "follow",
        "open",
        say("What will this command run, step by step?", "Que va lancer cette commande, étape par étape ?"),
        "whatwillrun",
    )
    known = plan("programs", "known", say("Who knows the programs that it brings?", "Qui connaît les programmes qu'elle ramène ?"),
                 "VirusTotal, Team Cymru, winget")  # fmt: skip
    by_hand = [
        case.for_claude(
            "project",
            "origin",
            say("Is it the address of the real project?", "Est-ce l'adresse du vrai projet ?"),
        ),
        case.for_claude(
            "claims",
            "judge",
            say(
                "Does each step fit what is announced?", "Chaque étape colle-t-elle avec ce qui est annoncé ?"
            ),
        ),
        case.for_claude(
            "happens",
            "judge",
            say("What will happen if you paste it?", "Que se passera-t-il si vous la collez ?"),
        ),
    ]
    report = Report("")
    with case.working(read):
        web = Fetcher()
        report = chain(web).follow(reader.parse(target.value, target.language))
        case.contacted(web)
        case.keep("whatwillrun.json", to_json(report))
        weigh(case, read, report)
    with case.working(known):
        programs = [
            step for step in report.steps if step.kind in ("program", "archive") and not step.elsewhere
        ]
        reported = [step for step in programs if step.reputation and step.reputation.malicious]
        good = sum(step.verified for step in programs)
        known.result = say(f"{good} of the {len(programs)} program(s) recognised as official", f"{good} programme(s) sur {len(programs)} reconnu(s) comme officiel(s)") if programs else say(
            "it brings no program that I could see", "elle ne ramène aucun programme que j'aie pu voir")  # fmt: skip
        if reported:
            known.result += " · " + ", ".join(
                f"{s.name} : {s.reputation.malicious}/{s.reputation.engines}"
                for s in reported[:3]
                if s.reputation
            )
        elif programs and good == len(programs):
            case.good(known)
    _hosts(case, report)
    _keep_scripts(case, report)
    for step in by_hand:
        step.state = YOURS
    learning.recall(case)
    if read.state == DONE:
        order = ("nothing_found", "check", "stop")
        ruled = decide(case, [], [])
        if order.index(ruled.answer) < order.index(report.answer):  # kept, so that nobody softens it later
            if report.answer == "stop":
                case.find(PROOF, "command", _reason(case, report), read)
            else:
                case.gap(_reason(case, report), read)
        case.verdict = (
            ruled
            if order.index(ruled.answer) > order.index(report.answer)
            else Verdict(report.answer, _reason(case, report))
        )
    else:
        case.verdict = Verdict("check", read.result)
    case.save()


def _hosts(case: Case, report: Report) -> None:
    """The sites that the command contacts go through the same filters as a link."""
    from .links import LinkRoute  # which needs this module too

    say, plan = case.say, case.plan
    links = [one.url for one in report.steps if one.url.startswith("http") and not one.elsewhere]
    met = {address.host: address for address in map(sites.read, links)}
    if not met:
        return
    chosen = list(met.values())[:8]
    route = LinkRoute(case)
    filters = plan(
        "filters",
        "known",
        say(
            "Do the filters of the internet refuse its sites?",
            "Les filtres d'internet refusent-ils ses sites ?",
        ),
        ", ".join(sites.FILTERS),
    )
    with case.working(filters):
        route._filters(filters, [one.host for one in chosen])
    lists = plan(
        "lists",
        "known",
        say("Are its sites on a list of scams?", "Ses sites sont-ils sur une liste d'arnaques ?"),
        ", ".join(one.name for one in sites.LISTS),
    )
    with case.working(lists):
        route._lists(lists, chosen)
    age = plan(
        "age",
        "origin",
        say("Since when do its sites exist?", "Depuis quand ses sites existent-ils ?"),
        "RDAP",
    )
    with case.working(age):
        lines, old = [], True
        for one in {one.site: one for one in chosen}.values():
            if one.platform:
                continue
            day, _ = sites.created(route.web, one.site)
            days = (datetime.now(UTC).date() - day).days if day else None
            shown = say(f"{day:%Y-%m-%d}", f"{day:%d/%m/%Y}") if day else say("unknown", "inconnu")
            lines.append(f"{one.site} : {shown}")
            old = old and (days or 0) >= 365
            if days is not None and days < 32:
                case.find(
                    SERIOUS,
                    CONTEXT,
                    say(
                        f"{one.site} opened {ago(days, 'en')}: nobody has had time to complain about it",
                        f"{one.site} a ouvert {ago(days, 'fr')} : personne n'a encore eu le temps de s'en plaindre",
                    ),
                    age,
                    one.host,
                )
        age.result = " · ".join(lines) or say("shared platforms only", "seulement des plateformes partagées")
        if lines and old:
            case.good(age)


def _keep_scripts(case: Case, report: Report) -> None:
    """Claude reads the scripts that the command brings. They are fetched again, as a text."""
    kept, texts = [], {"": case.target}
    web = Fetcher()
    for one in report.steps:
        if one.kind == "script" and one.url.startswith("http") and not one.elsewhere and len(kept) < 8:
            text = web.get(one.url, agent=one.language if one.language in ("powershell",) else "curl").text
            if text:
                texts[one.url] = text
                kept.append(f"{case.folder / case.keep(f'script-{one.number}.txt', text)}\n  {one.url}")
    # A command can bring a tool that is risky by nature: what it does to the computer is said apart.
    seen = {
        name: [asdict(one) for one in traces.look(text.splitlines()) if one.group in traces.OF_NATURE]
        for name, text in texts.items()
    }
    if any(seen.values()):
        step = case.plan("nature", "read", case.say("What does it do to the computer?", "Que fait-elle au PC ?"), case.say("The list of traces of whatwillrun", "La liste de traces de whatwillrun"))  # fmt: skip
        with case.working(step):
            told = judge_traces(case, step, {name: found for name, found in seen.items() if found})
            step.result = " · ".join(told.values()) or case.say(
                "its words point to a risky tool", "ses mots désignent un outil risqué"
            )
    if kept:
        case.keep("to-read.txt", "\n".join(kept))
        case.for_claude(
            "reading", "judge", case.say("Read the scripts that it brings", "Lire les scripts qu'elle ramène")
        ).state = YOURS


def weigh(case: Case, step: Step, report: Report, item: str = "", source: str = "") -> None:
    """Bring the steps and the signals of whatwillrun into the case. `source`: the text that was read."""
    french = case.lang == "fr"
    first = Path(item).name if item else case.say("the command", "la commande")
    names = {
        one.number: one.name.splitlines()[0][:80] if one.name else first if one.depth == 0 else one.kind
        for one in report.steps
    }
    known = traces.secrets("\n".join([source, case.target, *(one.url for one in report.steps), *(one.evidence for one in report.signals)]))  # fmt: skip
    # A step takes the name of the last part of its address, which can be the secret of a stolen channel.
    names |= {
        one.number: shown for one in report.steps if one.url and (shown := traces.mask(one.url)) != one.url
    }
    if not item:
        case.items = [
            {"number": one.number, "name": names[one.number], "kind": one.kind, "size": one.size, "sha256": one.sha256,
             "parent": one.parent, "depth": one.depth, "disguises": [], "notes": {"from": traces.mask(one.url)}, "vouched": "yes" if one.verified else ""}
            for one in report.steps if not one.elsewhere
        ]  # fmt: skip
    for signal in report.signals:
        if signal.elsewhere:
            continue
        rule = LEVELS[signal.rule]
        text = SAID[signal.rule][french]
        said = f"{names.get(signal.step, '')} {text}".strip()
        evidence = traces.mask(signal.evidence, known)
        if evidence:
            said += f" : {evidence[:120]}" if french else f": {evidence[:120]}"
        case.find(
            rule.level,
            rule.family,
            said,
            step,
            item or names.get(signal.step, ""),
            nature=_NATURE.get(signal.rule, ""),
            counted=signal.rule == "detected",
        )
    for gap in report.gaps:
        place = traces.mask(gap.evidence, known)[:100].replace(SCRIPT, case.say("this script itself", "ce script lui-même"))  # fmt: skip
        why = REASONS.get(gap.reason, (gap.reason, gap.reason))[french]
        name = names.get(gap.step, "") or first
        case.gap(case.say(f"One place was not followed: {name} {why}", f"Un passage n'a pas été suivi : {name} {why}")
                 + (case.say(f" ({place})", f" ({place})") if place else ""), step, item or names.get(gap.step, ""))  # fmt: skip
    if not item:
        for one in report.steps:  # what it brings, in its order. The first one is the command itself
            if one.depth and not one.elsewhere and one.url.startswith("http"):
                host, name = sites.read(one.url).host, names[one.number][:70]
                own = one.parent <= 1  # written in the command itself, or in a script that it brings
                who = case.say("It", "Elle") if own else case.say("That script then", "Ce script")
                if one.kind in ("script", "hidden_script"):
                    text = case.say(f"{who} downloads a script from {host} and runs it at once" if own else f"{who} downloads another script from {host} and runs it",
                                    f"{who} télécharge un script depuis {host} et le lance aussitôt" if own else f"{who} télécharge ensuite un autre script depuis {host} et le lance")  # fmt: skip
                else:
                    what = "" if name in (host, one.url) else f" {name}"
                    text = case.say(f"{who} downloads{what or ' a file'} from {host}", f"{who} télécharge{'' if own else ' ensuite'}{what or ' un fichier'} depuis {host}")  # fmt: skip
                case.expect(text, case.say("written in the command", "écrit dans la commande") if own else
                            case.say(f"written in {names.get(one.parent, '?')[:60]}", f"écrit dans {names.get(one.parent, '?')[:60]}"))  # fmt: skip
        lines = [one for one in report.steps if not one.elsewhere]
        step.result = (
            case.say(f"{len(lines)} step(s)", f"{len(lines)} étape(s)")
            + " : "
            + " > ".join(dict.fromkeys(names[one.number][:40] for one in lines[:5]))
        )


def _reason(case: Case, report: Report) -> str:
    if report.reasons:
        signal = report.reasons[0]
        return f"{SAID[signal.rule][case.lang == 'fr']}{': ' + traces.mask(signal.evidence)[:120] if signal.evidence else ''}"
    if report.answer == "check":
        return case.say(
            "One step could not be followed or recognised", "Une étape n'a pas pu être suivie ou reconnue"
        )
    return case.say(
        "Every step was followed and nothing came out",
        "Toutes les étapes ont été suivies et rien n'est ressorti",
    )


def _covered(told: Any, known: set[str]) -> Any:
    """The same answer, without the secret part of an address in any of its texts."""
    if isinstance(told, dict):
        return {name: _covered(one, known) for name, one in told.items()}
    if isinstance(told, list):
        return [_covered(one, known) for one in told]
    return traces.mask(told, known) if isinstance(told, str) else told


def read_script(case: Case, step: Step, text: str, language: str, name: str) -> Report:
    """A script that is already here: what it would fetch and run."""
    web = Fetcher()
    report = chain(web).follow(reader.Target("command", text, language, pasted=False))
    case.contacted(web)
    case.keep(
        f"script-{re.sub(r'[^A-Za-z0-9]+', '-', name)[-60:]}.json",
        json.dumps(_covered(json.loads(to_json(report)), traces.secrets(text)), ensure_ascii=False),
    )
    weigh(case, step, report, name, text)
    return report
