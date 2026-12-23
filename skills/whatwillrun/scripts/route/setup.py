"""The first route: what this computer has, what is missing, and a try on a harmless trap. Nothing is installed without `install`."""

from __future__ import annotations

import hashlib
import platform
import sys
from concurrent.futures import ThreadPoolExecutor

from whatwillrun.fetch import Fetcher
from whatwillrun.reputation import registry_share
from whatwillrun.target import parse

from . import rules, sites, sources, system, tools
from .case import DONE, GOOD, ODD, Case, Step, Verdict
from .commands import chain
from .keys import key
from .run import find

# A copy of the fake pages that ask to prove that one is human. The address cannot exist, and nothing is contacted.
# The name of the program is cut in two, so that an antivirus leaves this file alone.
TRAP = "msh" + "ta https://setup.example/captcha.hta # I am not a robot"


def follow(case: Case, install: bool = False) -> None:
    say, plan = case.say, case.plan
    here = plan("system", "computer", say("Which computer is it?", "Quel est cet ordinateur ?"), "Python")
    guard = plan(
        "guard",
        "computer",
        say("Which antivirus can I ask?", "Quel antivirus puis-je interroger ?"),
        "Microsoft Defender, ClamAV",
    )
    known = {id: tool for id, tool in tools.catalogue().items() if tool.asset}
    steps = {
        id: plan(
            f"tool-{id}",
            "install",
            tool.does[case.lang].split(". ")[0].rstrip("."),
            f"{tool.name} {tool.version}",
        )
        for id, tool in known.items()
    }
    free = plan(
        "free", "sources", say("Do the free sources answer?", "Les sources gratuites répondent-elles ?"), ""
    )
    many = plan(
        "engines70",
        "sources",
        say("70 antivirus engines, optional", "70 antivirus, facultatif"),
        "VirusTotal",
    )
    bazaar = plan(
        "collection",
        "sources",
        say("A collection of malware, optional", "Une collection de malwares, facultatif"),
        "MalwareBazaar",
    )
    trial = plan(
        "try",
        "ready",
        say("Does it stop a harmless trap?", "Arrête-t-elle un piège inoffensif ?"),
        "whatwillrun",
    )

    with case.working(here):
        name = {"win32": f"Windows {platform.release()}", "darwin": f"macOS {platform.mac_ver()[0]}"}.get(
            sys.platform, "Linux"
        )
        here.result = f"{name}, {platform.machine()}, Python {platform.python_version()}"
    with case.working(guard):
        found = "Microsoft Defender" if system.defender() else "ClamAV" if find("clamscan") else ""
        watch = system.guard() if found == "Microsoft Defender" else None
        if watch and not watch.on:
            guard.tone = ODD
            found += say(", but the real-time protection is off: nothing stops a program when it is opened",
                         ", mais la protection en temps réel est coupée : rien n'arrête un programme à l'ouverture")  # fmt: skip
        guard.result = found or say("none, the other steps do the work", "aucun, les autres étapes font le travail")  # fmt: skip
        if found:
            case.good(guard)
    missing = [tool for id, tool in known.items() if not _tool(case, steps[id], tool, install)]
    with case.working(free):
        _sources(case, free)
    _optional(case, many, bool(sources.token() or key("virustotal")), say(
        "not connected: Claude can ask for a free identity, for you alone",
        "pas connecté : Claude peut demander une identité gratuite, pour vous seul"))  # fmt: skip
    _optional(case, bazaar, bool(key("abusech")), say(
        "not connected: free key at auth.abuse.ch, variable ABUSECH_AUTH_KEY",
        "pas connecté : clé gratuite sur auth.abuse.ch, variable ABUSECH_AUTH_KEY"))  # fmt: skip
    with case.working(trial):
        answer = chain(Fetcher(offline=True)).follow(parse(TRAP)).answer
        trial.result = "STOP" if answer == "stop" else say("no, something is wrong", "non, quelque chose ne va pas")  # fmt: skip
        trial.tone = GOOD if answer == "stop" else ODD
    if trial.tone == ODD or trial.state != DONE:
        case.close(Verdict("incomplete", say("The trial did not give STOP", "L'essai n'a pas donné STOP")))
    elif missing:
        size = rules.size(sum(tool.asset.get("size", 0) for tool in missing), case.lang)
        case.close(Verdict("incomplete", say(
            f"{len(missing)} tool(s) missing, {size}. The checks work without them, and see less",
            f"{len(missing)} outil(s) manquant(s), {size}. Les vérifications marchent sans eux, et voient moins"),
            advice=say("Tell Claude to install them", "Dites à Claude de les installer")))  # fmt: skip
    else:
        case.close(Verdict("ready", say("Everything is in place", "Tout est en place"), advice=say(
            "Give Claude a file, a link, a command or a project",
            "Donnez à Claude un fichier, un lien, une commande ou un projet")))  # fmt: skip


def _tool(case: Case, step: Step, tool: tools.Tool, install: bool) -> bool:
    say = case.say
    size = rules.size(tool.asset.get("size", 0), case.lang)
    with case.working(step):
        if tool.path():
            step.result, step.tone = say("ready", "prêt"), GOOD
        elif not install:
            step.result, step.tone = say(f"missing, {size}", f"manquant, {size}"), ODD
        else:
            problem = tools.install(tool)
            step.result = problem or say(f"installed, {size}", f"installé, {size}")
            step.tone = ODD if problem else GOOD
    return bool(tool.path())


def _sources(case: Case, step: Step) -> None:
    """Asked about an empty file and a site of the documentation, which say nothing of this person."""
    empty, web = hashlib.sha256(b"").hexdigest(), Fetcher()
    asked = {
        "Team Cymru": lambda: registry_share(web, empty) is not None,
        "Filescan.io": lambda: sources.second_opinion(web, empty) is not None,
        "DNS": lambda: any(answer is not None for answer in sites.filtered(web, "example.com").values()),
    }
    with ThreadPoolExecutor(3) as pool:
        answers = dict(zip(asked, pool.map(lambda ask: ask(), asked.values()), strict=True))
    silent = ", ".join(name for name, answered in answers.items() if not answered)
    step.by = ", ".join(asked)
    step.result = case.say(f"no answer from {silent}", f"pas de réponse de {silent}") if silent else case.say("yes", "oui")  # fmt: skip
    step.tone = ODD if silent else GOOD


def _optional(case: Case, step: Step, connected: bool, otherwise: str) -> None:
    if not connected:
        case.skip(step, otherwise)
        return
    with case.working(step):
        step.result, step.tone = case.say("connected", "connecté"), GOOD
