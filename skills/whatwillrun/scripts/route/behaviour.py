"""Is it malware, and of which kind? What would it do to the person who runs it?

A list of odd signs answers nothing. So each finding is put under the harm that it points to: a theft, a remote
control, a ransom... Each harm then gets its own answer: a proof, a clue, nothing in what was read, or not readable.
A finding that shows no harm, such as a site of a few days, is only the context: it is told apart, and proves nothing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from whatwillrun.opinions import called

from .case import CONTEXT, DONE, FAILED, GOOD, NOTE, PROOF, SERIOUS, SKIPPED, UNABLE

if TYPE_CHECKING:
    from .case import Case, Finding, Gap


@dataclass(frozen=True)
class Harm:
    question: tuple[str, str]
    name: tuple[str, str]  # what a thing that does it is called
    risk: tuple[str, str]  # what it means for the person
    honest: tuple[str, str] = ("", "")  # who does the same without any harm: a clue is never told without it


# The order matters: when several are proven, the first one names the malware.
HARMS: dict[str, Harm] = {
    "steals": Harm(("Does it steal passwords, accounts or wallets?", "Vole-t-il des mots de passe, des comptes ou des cryptomonnaies ?"),
                   ("a stealer of passwords and accounts", "un voleur de mots de passe et de comptes"),
                   ("Your saved passwords, your open sessions and your wallets can leave for a stranger",
                    "Vos mots de passe enregistrés, vos sessions ouvertes et vos portefeuilles peuvent partir chez un inconnu"),
                   ("A browser, a backup or a password manager also looks there", "Un navigateur, une sauvegarde ou un gestionnaire de mots de passe y regarde aussi")),
    "phishes": Harm(("Does it try to make you type a password or a card number?", "Cherche-t-il à vous faire taper un mot de passe ou une carte bancaire ?"),
                    ("a false page that steals what is typed (phishing)", "une fausse page qui vole ce qu'on y tape (hameçonnage)"),
                    ("What you type there goes to a stranger", "Ce que vous y tapez part chez un inconnu")),
    "controls": Harm(("Can a stranger drive the PC from afar?", "Un inconnu peut-il piloter le PC à distance ?"),
                     ("a remote control for a stranger", "une prise de contrôle à distance"),
                     ("A stranger can look at the PC, copy your files and start what they want", "Un inconnu peut regarder le PC, copier vos fichiers et lancer ce qu'il veut"),
                     ("Remote help and tools for developers also run commands", "Le dépannage à distance et les outils de développeur lancent aussi des commandes")),
    "destroys": Harm(("Does it lock or erase files?", "Verrouille-t-il ou efface-t-il des fichiers ?"),
                     ("a program that locks or destroys files (ransomware)", "un programme qui verrouille ou détruit les fichiers (rançongiciel)"),
                     ("Your files can be locked against a ransom, or lost", "Vos fichiers peuvent être verrouillés contre une rançon, ou perdus"),
                     ("A backup or a cleaning tool also erases things", "Un outil de sauvegarde ou de nettoyage efface aussi des choses")),
    "spies": Harm(("Does it watch the keyboard, the screen, the microphone or the webcam?", "Surveille-t-il le clavier, l'écran, le micro ou la webcam ?"),
                  ("a spy", "un logiciel espion"),
                  ("What you type, say or show can be recorded", "Ce que vous tapez, dites ou montrez peut être enregistré"),
                  ("Games, shortcuts and video calls do it too", "Les jeux, les raccourcis clavier et la visioconférence le font aussi")),
    "mines": Harm(("Does it use the PC to make cryptocurrency?", "Se sert-il du PC pour fabriquer de la cryptomonnaie ?"),
                  ("a miner of cryptocurrency", "un mineur de cryptomonnaie"),
                  ("The PC slows down, heats up and works for a stranger", "Le PC ralentit, chauffe et travaille pour un inconnu"),
                  ("A miner that says what it is belongs to the one who starts it", "Un mineur qui dit ce qu'il est sert celui qui le lance")),
    "brings": Harm(("Does it bring and start something else without saying it?", "Va-t-il chercher et lancer autre chose sans le dire ?"),
                   ("a door through which other malware comes in", "une porte d'entrée pour d'autres malwares"),
                   ("It fetches something else and starts it: nobody can say what, and it can change every day",
                    "Il va chercher autre chose et le lance : personne ne peut dire quoi, et cela peut changer chaque jour"),
                   ("Online installers and updates do it too", "Les installateurs en ligne et les mises à jour le font aussi")),
    "tricks": Harm(("Does it pass itself off as something else?", "Se fait-il passer pour autre chose ?"),
                   ("a trap that passes itself off as something else", "un piège qui se fait passer pour autre chose"),
                   ("It is not what it says it is", "Il n'est pas ce qu'il dit être")),
    "hides": Harm(("Does it hide what it does?", "Cache-t-il ce qu'il fait ?"),
                  ("a code that hides on purpose", "un code qui se cache exprès"),
                  ("It hides from the antivirus or from whoever examines it", "Il se cache de l'antivirus ou de celui qui l'examine"),
                  ("Some publishers also lock their code against copies", "Des éditeurs verrouillent aussi leur code contre la copie")),
    "disarms": Harm(("Does it cut the antivirus or other protections?", "Coupe-t-il l'antivirus ou d'autres protections ?"),
                    ("a program that disarms the PC", "un programme qui désarme le PC"),
                    ("The PC is less protected, even against other malware", "Le PC est moins protégé, même contre d'autres malwares"),
                    ("Some installers also ask the antivirus to ignore their folder", "Des installateurs demandent aussi à l'antivirus d'ignorer leur dossier")),
    "stays": Harm(("Does it start again with the PC?", "Se relance-t-il avec le PC ?"),
                  ("a program that settles in the PC", "un programme qui s'installe pour rester"),
                  ("It runs again each time the PC starts", "Il se relance à chaque démarrage du PC"),
                  ("Many honest programs do it: Discord, Steam, updates", "Beaucoup de programmes honnêtes le font : Discord, Steam, les mises à jour")),
}  # fmt: skip
_OF_FAMILY = {
    "secrets": "steals", "theft": "steals", "phishing": "phishes", "control": "controls", "damage": "destroys", "spy": "spies",
    "mines": "mines", "abuse": "mines", "brings": "brings", "starts": "brings", "macro": "brings", "command": "brings", "object": "brings",
    "remote": "brings", "smuggling": "brings", "active": "brings", "disguise": "tricks", "deceives": "tricks", "lure": "tricks", "sender": "tricks",
    "hidden": "hides", "hides": "hides", "guards": "disarms", "evasion": "disarms", "stays": "stays", "persistence": "stays",
}  # fmt: skip
_SPEAK = ("reputation", "yara", "learned")  # their text holds a name that somebody gave

SAID = {
    "found": ("yes: {name}", "oui : {name}"),  # said of a proof only
    "known": ("yes: a known malware, and nobody says of which kind", "oui : un malware connu, sans que personne dise de quel type"),
    "proven": ("yes, and the proof is below", "oui, et la preuve est ci-dessous"),
    "many": ("probably: {count} clues point to {name}", "probablement : {count} indices vont vers {name}"),
    "loose": ("maybe: {count} clues point to {name}, and none confirms another", "peut-être : {count} indices vont vers {name}, sans se confirmer l'un l'autre"),
    "one": ("maybe: one clue points to {name}, which is not enough to be sure", "peut-être : un indice va vers {name}, ce qui ne suffit pas pour l'affirmer"),
    "some": ("maybe: serious clues, which do not tell of which kind", "peut-être : des indices sérieux, qui ne disent pas de quel type"),
    "unread": ("nobody can say yet: a part could not be read", "impossible à dire pour l'instant : une partie n'a pas pu être lue"),
    "distrusted": ("nobody can say yet: antivirus engines distrust it, and none says what it would do. That is no proof",
                   "impossible à dire pour l'instant : des antivirus s'en méfient, sans dire ce qu'il ferait. Ce n'est pas une preuve"),
    "accused": ("nobody can say yet: only the antivirus of this PC accuses it, and nothing that was read confirms it. That is no proof",
                "impossible à dire pour l'instant : seul l'antivirus de ce PC l'accuse, et rien de ce qui a été lu ne le confirme. Ce n'est pas une preuve"),
    "closed": ("nobody can say yet: antivirus engines distrust it without saying why, and a part of it could not be read",
               "impossible à dire pour l'instant : des antivirus s'en méfient sans dire pourquoi, et une partie n'a pas pu être lue"),
    "unsettled": ("nothing points to it, and some points are not checked", "rien ne le montre, mais des points restent à vérifier"),
    "none": ("nothing points to it in what was read", "rien ne le montre dans ce qui a été lu"),
}  # fmt: skip
STATES = {
    "yes": ("yes", "oui"), "maybe": ("maybe", "peut-être"), "able": ("it could, like many honest programs", "il en a les moyens, comme beaucoup de programmes honnêtes"),
    "unread": ("nobody can say: its code could not be read entirely", "impossible à dire : son code n'a pas pu être lu en entier"),
    "partly": ("nothing found in what was read, and a part of what it carries was not", "rien trouvé dans ce qui a été lu, mais une partie de ce qu'il contient ne l'a pas été"),
    "beyond": ("nothing in the document itself, but nobody opened the page to which it leads", "rien dans le document lui-même, mais personne n'a ouvert la page où il mène"),
    "signed": ("not looked for in its code: its maker signed it", "pas cherché dans son code : son éditeur l'a signé"),
    "apart": ("not looked for in its wrapping: the files that it holds were checked apart", "pas cherché dans son enveloppe : les fichiers qu'elle contient ont été contrôlés à part"),
    "usual": ("not looked for in its code: many people already have it, without any alarm", "pas cherché dans son code : beaucoup de gens l'ont déjà, sans aucune alerte"), "no": ("nothing found", "rien trouvé"),
}  # fmt: skip

# The name of a kind of cheat or of a driver loader, given by a register. It tells what it is, not whether it also steals.
_CHEAT = re.compile(
    r"(?:\(|: )(game ?hack\w*|game ?cheat\w*|cheat\w*|hack ?tool\w*|kdmapper|vuln?(erable)?driver\w*|driver(load|map)\w*|\w*spoofer)\)?$",
    re.IGNORECASE,
)
_NAMED = re.compile(r"\([^()]+\)$|under the name of a malware|sous le nom d'un malware")

# Which harms are looked for in each kind of target, and the steps that would see them.
_CODE = ("steals", "controls", "destroys", "spies", "mines", "brings", "tricks", "hides", "disarms", "stays")
_ASKED = {
    "url": ("phishes", "tricks", "brings"),
    "command": ("steals", "controls", "destroys", "mines", "brings", "hides", "disarms", "stays"),
}
_PAPER = ("ole", "ooxml", "rtf", "pdf", "onenote", "mail", "web_page", "svg")
# The steps that read the thing itself, and those that only know it by its name or its fingerprint.
_READ = {
    "traces": ("steals",), "guards": ("disarms",), "habits": ("brings", "stays"), "covert": ("mines", "hides"), "floss": ("steals", "brings"),
    "capa": ("steals", "controls", "destroys", "spies", "brings", "stays"), "document": ("phishes", "brings", "tricks", "hides"), "leads": ("phishes",),
    "script": _CODE, "follow": _CODE, "commands": ("brings",), "page": ("phishes", "tricks"), "address": ("tricks",), "signed": ("tricks",), "type": ("tricks",),
    "starts": ("brings", "stays"), "hidden": ("hides",), "code": _CODE, "observed": _CODE, "obeyed": ("steals", "brings", "stays", "tricks", "hides"), "asked": ("brings",),
}  # fmt: skip
_KNOW = ("yara", "virustotal")
# The steps whose good answer speaks for the thing, the most telling first.
_SPEAKS_FOR = ("project", "winget", "signed", "claims", "reading", "virustotal", "maker", "released", "listed", "bazaar", "yara", "cymru", "filescan", "antivirus",
               "engines", "filters", "lists", "age", "popular", "carried", "traces", "guards", "habits", "sends", "covert")  # fmt: skip


def harm(found: Finding) -> str:
    """The harm that a finding points to. Empty when it tells none, or when the antivirus of the PC is alone to say it."""
    if found.kind or found.family == "antivirus":
        return found.kind
    return called(found.text) if found.family in _SPEAK else _OF_FAMILY.get(found.family, "")


def name(kind: str, lang: str) -> str:
    return HARMS[kind].name[lang == "fr"] if kind in HARMS else ""


def signs(case: Case) -> list[Finding]:
    """What can say that it is malware, the proofs first: neither the context, nor what a risky tool does by nature."""
    from . import nature

    rows = [
        one
        for one in case.findings
        if not one.nature
        and one.weight != NOTE
        and one.family not in ("memory", CONTEXT, nature.ONLY_WORDS)
        and nature.stands(case, one)
    ]
    if _cheat(case):  # the registers that only count say the same thing, without a name
        rows = [one for one in rows if one.family != "reputation" or harm(one) or (_NAMED.search(one.text) and not _CHEAT.search(one.text))]  # fmt: skip
    return sorted((one for one in rows if not vague(one)), key=lambda one: one.weight != PROOF)


def _cheat(case: Case) -> Finding | None:
    from . import nature

    rows = (one for one in case.findings if one.family == "reputation" and one.weight != NOTE)
    return next((one for one in rows if _CHEAT.search(one.text)), None) if nature.established(case) else None


def vague(found: Finding) -> bool:
    """Engines that distrust a file without saying what it does. A tool that is new, locked or risky gets the same."""
    return found.weight != PROOF and found.counted and not harm(found)


def _distrust(case: Case) -> list[Finding]:
    return [one for one in case.findings if one.weight == SERIOUS and vague(one)]


def kind_of(rows: list[Finding]) -> str:
    """The one that names it, among several: the proofs decide first, then the order of the table."""
    heavy = [one for one in rows if one.weight == PROOF] or rows
    seen = {harm(one) for one in heavy} - {""}
    return next((one for one in HARMS if one in seen), "")


def judge(case: Case) -> dict[str, Any] | None:
    """The answer to "is it malware?", with the arguments of both sides and what nobody could see."""
    from . import nature

    if any(step.stage == "install" for step in case.steps):  # the first route, which checks nothing
        return None
    french = case.lang == "fr"
    rows, distrust = signs(case), _distrust(case)
    if not rows and not distrust and (cheat := _cheat(case)):
        distrust = [cheat]
    gaps = [one for one in case.gaps if nature.stands(case, one)]
    gap = min(gaps, key=lambda one: not one.unread, default=None)
    kind, families = kind_of(rows), {one.family for one in rows}
    if any(one.weight == PROOF for one in rows):
        state = "found"
        said = "found" if kind else "known" if families & set(_SPEAK) else "proven"
    elif rows:
        state = "signs"
        loose = (
            case.verdict and case.verdict.answer != "stop"
        )  # the answer and this sentence say the same thing
        said = ("one" if len(families) < 2 else "loose" if loose else "many") if kind else "some"
    elif distrust or gap:
        state, closed = "unsettled", bool(gap and gap.unread)
        alone = distrust and all(one.family == "antivirus" for one in distrust)
        said = "accused" if alone else ("closed" if closed else "distrusted") if distrust else "unread" if closed else "unsettled"  # fmt: skip
    else:
        state = said = "none"
    first: Finding | Gap | None = next(iter([*rows, *distrust]), gap)
    return {
        "state": state, "kind": kind, "said": SAID[said][french].format(name=name(kind, case.lang), count=len(families)),
        "risk": HARMS[kind].risk[french] if kind and rows else "", "why": first.text if first else "",
        "for": _arguments(case, [*rows, *distrust]), "against": _against(case), "context": _context(case),
        "unseen": list(dict.fromkeys([*(one.text for one in gaps), *_blind(case, gaps)]))[:8], "harms": _harms(case),
    }  # fmt: skip


def _blind(case: Case, gaps: list[Gap]) -> list[str]:
    """The steps that could not look, when no gap says it already."""
    told = {one.step for one in gaps}
    return [f"{step.title} {step.result[0].upper()}{step.result[1:]}" for step in case.steps
            if step.state in (UNABLE, FAILED) and step.result and step.id not in told]  # fmt: skip


def _arguments(case: Case, rows: list[Finding]) -> list[dict[str, str]]:
    """The same thing said of ten files is one argument."""
    told: dict[str, dict[str, str]] = {}
    for one in rows:
        step = case.step(one.step)
        item = Path(one.item).name if one.item and one.item != case.name and one.item not in one.text else ""
        told.setdefault(one.text, {"text": one.text, "item": item, "by": step.by if step else "", "weight": one.weight,
                                   "harm": harm(one)})  # fmt: skip
    return list(told.values())[:8]


def _against(case: Case) -> list[dict[str, str]]:
    found, shown = [], {harm(one) for one in signs(case)}
    for id in _SPEAKS_FOR:
        step = case.step(id)
        if shown & set(
            _READ.get(id, ())
        ):  # it looked for this harm and missed it: its "no" speaks for nobody
            continue
        if step and step.state == DONE and case.color(step) == GOOD and step.result:
            found.append({"text": step.result, "ask": step.title, "by": step.by})
    return found[:5]


def _context(case: Case) -> list[str]:
    """What surrounds it: worth knowing, and no proof of anything."""
    from . import nature

    rows = [one for one in case.findings if one.family in (CONTEXT, "origin") and nature.stands(case, one)]  # fmt: skip
    rows = [one for one in rows if one.family != "origin" or one.weight == NOTE]
    return list(dict.fromkeys(one.text for one in rows))[:5]


def _harms(case: Case) -> list[dict[str, Any]]:
    """Each harm, one by one: what was found, or who looked for it and found nothing."""
    from . import nature

    french = case.lang == "fr"
    main = next(iter(case.items), {})
    asked = _ASKED.get(case.kind) or (
        ("phishes", "tricks", "brings", "hides") if main.get("kind") in _PAPER else _CODE
    )
    own = [one for one in case.findings if one.family not in ("memory", CONTEXT, nature.ONLY_WORDS)]
    papers = {
        str(one.get("name"))
        for one in case.items
        if one.get("kind") in (*_PAPER, "help", "font", "image", "text")
    }
    closed = [
        one.item for one in case.gaps if one.unread and one.item not in papers and nature.stands(case, one)
    ]
    # Three libraries of an installer that are too long to read do not make a mystery of the rest.
    locked = any(item in ("", case.name, main.get("name")) for item in closed)
    notes = main.get("notes") or {}
    met = (
        notes.get("virustotal", "unknown") != "unknown"
    )  # who never saw a file did not look for anything in it
    names = [step.by for step in case.steps if step.id in _KNOW and step.state == DONE and (met or step.id != "virustotal")]  # fmt: skip
    told = []
    for id, one in HARMS.items():
        rows = [found for found in own if harm(found) == id and nature.stands(case, found)]
        weights = {found.weight for found in rows}
        readers = [step for step in case.steps if id in _READ.get(step.id, ())]
        done = [step.by for step in readers if step.state == DONE]
        if not rows and (id not in asked or not readers):
            continue
        if PROOF in weights or SERIOUS in weights:
            state = "yes" if PROOF in weights else "maybe"
        elif locked or not (rows or done):
            state = "unread"
            if not locked and any(step.state == SKIPPED for step in readers):  # and why it was not needed
                state = "signed" if notes.get("signed") else "apart" if notes.get("made_with") else "usual" if main.get("vouched") else "unread"  # fmt: skip
        else:
            state = "able" if rows else "partly" if closed else "no"
        if id == "phishes" and state == "no" and any(one.step == "leads" for one in case.gaps):
            state = "beyond"
        rows.sort(key=lambda row: (PROOF, SERIOUS, NOTE).index(row.weight))
        honest = one.honest[french] if state in ("maybe", "able") else ""
        told.append({"id": id, "ask": one.question[french], "state": state, "said": STATES[state][french], "honest": honest,
                     "seen": list(dict.fromkeys(found.text for found in rows))[:4], "by": list(dict.fromkeys([*done, *names]))[:5]})  # fmt: skip
    return told
