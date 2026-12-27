"""What each discovery is worth, and the words that say it. The answer comes from here, not from a mood."""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from functools import cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

from whatwillrun import families
from whatwillrun.opinions import Opinions, called, precise
from whatwillrun.reputation import Reputation

from . import behaviour, nature, unpack
from .case import CONTEXT, FAILED, NOTE, PROOF, SERIOUS, UNABLE, Case, Finding, Step, Verdict
from .program import Program
from .tools import Tool

if TYPE_CHECKING:
    from .unpack import Item

_KINDS = {
    "windows_program": ("Windows program", "programme Windows"), "linux_program": ("Linux program", "programme Linux"),
    "mac_program": ("Mac program", "programme Mac"), "msi": ("Windows installer (MSI)", "installateur Windows (MSI)"),
    "zip": ("ZIP archive", "archive ZIP"), "7z": ("7-Zip archive", "archive 7-Zip"), "rar": ("RAR archive", "archive RAR"),
    "ole": ("Office document (old format)", "document Office (ancien format)"), "ooxml": ("Office document", "document Office"),
    "pdf": ("PDF document", "document PDF"), "rtf": ("RTF document", "document RTF"), "onenote": ("OneNote note", "note OneNote"),
    "shortcut": ("Windows shortcut", "raccourci Windows"), "web_shortcut": ("shortcut to a website", "raccourci vers un site"),
    "script": ("script", "script"), "web_page": ("web page", "page web"), "svg": ("SVG picture", "image SVG"),
    "apk": ("Android application", "application Android"), "jar": ("Java program", "programme Java"),
    "extension": ("browser extension", "extension de navigateur"), "vsix": ("VS Code extension", "extension VS Code"),
    "iso": ("disk image", "image disque"), "disk": ("disk image", "image disque"), "image": ("picture", "image"),
    "video": ("video", "vidéo"), "sound": ("sound", "son"), "text": ("text", "texte"), "mail": ("mail", "mail"),
    "archive": ("archive of an old kind", "archive d'un ancien format"),
    "gzip": ("GZIP archive", "archive GZIP"), "bzip2": ("BZIP2 archive", "archive BZIP2"), "xz": ("XZ archive", "archive XZ"),
    "zstd": ("Zstandard archive", "archive Zstandard"), "tar": ("TAR archive", "archive TAR"), "cab": ("CAB archive", "archive CAB"),
    "deb": ("Debian package", "paquet Debian"), "rpm": ("RPM package", "paquet RPM"), "installer": ("installer", "installateur"),
    "mst": ("change to a Windows installer", "modification d'un installateur Windows"), "appxbundle": ("Windows application", "application Windows"),
    "help": ("Windows help file (CHM)", "fichier d'aide Windows (CHM)"), "font": ("font", "police de caractères"),
    "database": ("database", "base de données"), "wasm": ("WebAssembly program", "programme WebAssembly"),
    "pyinstaller": ("Python program in one file", "programme Python en un seul fichier"), "xhtml": ("web page", "page web"),
    "empty": ("empty file", "fichier vide"), "unknown": ("unknown format", "format inconnu"),
}  # fmt: skip
_TRICKS = {
    "two_endings": ("Its name ends twice, to look like a document", "Son nom a deux extensions, pour passer pour un document"),
    "backwards": ("Its name contains a character that writes it backwards, to hide its real ending",
                  "Son nom contient un caractère qui l'écrit à l'envers, pour cacher sa vraie extension"),
    "invisible": ("Its name contains invisible characters", "Son nom contient des caractères invisibles"),
    "spaces": ("Its name is full of spaces, to push its real ending out of sight",
               "Son nom est rempli d'espaces, pour repousser sa vraie extension hors de vue"),
    "not_what_it_says": ("Its content is not what its name says", "Son contenu n'est pas ce que dit son nom"),
}  # fmt: skip
_ABILITIES = {
    "network": ("talk on the internet", "parler sur internet"), "download": ("download files", "télécharger des fichiers"),
    "inject": ("write into other programs", "écrire dans d'autres programmes"),
    "read_other_programs": ("read the memory of other programs", "lire la mémoire d'autres programmes"),
    "decrypt_browser": ("decrypt what Windows protects (browsers use it for passwords)",
                        "déchiffrer ce que Windows protège (les navigateurs s'en servent pour les mots de passe)"),
    "keyboard": ("read the keys that are pressed (games and shortcuts do it too)", "lire les touches du clavier (les jeux et les raccourcis le font aussi)"), "screenshot": ("copy the screen", "copier l'écran"),
    "clipboard": ("read the clipboard", "lire le presse-papiers"), "service": ("install a service", "installer un service"),
    "driver": ("load a driver", "charger un pilote"), "privileges": ("raise its rights", "augmenter ses droits"),
    "run_programs": ("start other programs", "lancer d'autres programmes"), "encrypt_files": ("encrypt data", "chiffrer des données"),
}  # fmt: skip
_GROUPS = {
    "secrets": ("looks at the secrets of", "regarde les secrets de"), "drops": ("can send to", "peut envoyer vers"),
    "guards": ("touches the protections", "touche aux protections"), "stays": ("can start with the PC", "peut démarrer avec le PC"),
    "brings": ("brings other code", "va chercher un autre code"), "hides": ("looks at who is watching", "regarde qui l'observe"),
    "mines": ("mines cryptocurrency", "mine de la cryptomonnaie"),
    "identity": ("changes what identifies the PC", "change ce qui identifie le PC"),
    "mapper": ("goes through a driver", "passe par un pilote"), "game": ("made to cheat in a game", "fait pour tricher dans un jeu"),
    "boot": ("asks to cut", "demande de couper"), "remote": ("holds a program that drives a PC from afar", "contient un programme qui pilote un PC à distance"),
}  # fmt: skip
# The question that each group answers, when the route asks it apart. The others stay with the passwords and accounts.
ASKED_BY = {
    "guards": "guards", "boot": "guards", "stays": "habits", "brings": "habits", "hides": "covert", "mines": "covert", "remote": "sends", "drops": "sends",
    "identity": "nature", "mapper": "nature", "game": "nature",
}  # fmt: skip
# The same families when only words were seen: a filter or a translation holds them too.
_WORDS = {
    "identity": ("has the words of a tool that changes what identifies the PC", "contient les mots d'un outil qui change ce qui identifie le PC"),
    "mapper": ("has the words of a tool that goes through a driver", "contient les mots d'un outil qui passe par un pilote"),
    "game": ("has the words of a game cheat", "contient les mots d'un outil de triche"),
}  # fmt: skip
_ACT = re.compile(
    r"(?i)\breg(\.exe)?\"?\s+(add|delete)\b|\b(sc|net)(\.exe)?\s+(stop|config|delete)\b|\btaskkill\b"
    r"|\b(set|new|remove)-itemproperty\b|\bamidewin|\bvolumeid"
)
_NAMES_FR = {
    "Discord webhook": "salon Discord (webhook)", "Telegram bot": "robot Telegram", "anonymous file host": "hébergeur anonyme",
    "tunnel": "tunnel", "crypto wallets": "portefeuilles de cryptomonnaie", "password managers": "gestionnaires de mots de passe",
    "SSH keys": "clés SSH", "cloud keys": "clés de services en ligne", "FTP and remote access": "FTP et accès à distance",
    "antivirus exclusion": "exclusion de l'antivirus", "antivirus switched off": "antivirus coupé",
    "memory integrity switched off": "intégrité de la mémoire coupée", "unsigned drivers allowed": "pilotes non signés autorisés",
    "vulnerable drivers allowed": "pilotes à faille connue autorisés", "TPM service switched off": "service du TPM coupé",
    "account control setting": "réglage du contrôle de compte (UAC)", "backups erased": "sauvegardes effacées",
    "event log erased": "journal effacé", "firewall switched off": "pare-feu coupé", "Run key": "clé Run",
    "scheduled task": "tâche planifiée", "startup folder": "dossier Démarrage", "hidden PowerShell": "PowerShell caché",
    "web script run at once": "script du web lancé aussitôt", "system tool used to download": "outil système détourné pour télécharger",
    "address hidden in a paste": "adresse rangée sur un site de textes", "virtual machines": "machines virtuelles",
    "analysis tools": "outils d'analyse", "public address of the computer": "adresse IP publique du PC", "miner": "mineur",
    "serial numbers": "numéros de série", "Windows identifiers": "identifiants de Windows", "network address": "adresse réseau",
    "loader of unsigned drivers": "chargeur de pilotes non signés", "driver known for its hole": "pilote connu pour sa faille",
    "aim help": "aide à la visée", "sight through walls": "vision à travers les murs", "changed weapon": "arme modifiée",
    "anti-cheat stopped or bypassed": "anti-triche arrêté ou contourné", "anti-cheat named": "anti-triche cité",
    "Secure Boot, TPM or memory integrity": "Secure Boot, TPM ou intégrité de la mémoire",
}  # fmt: skip
# Seen in ordinary installers while measuring: they are told, they do not weigh.
_LIGHT = {"account control setting", "tunnel", "SSH keys", "public address of the computer", "network address",
          "driver known for its hole", "anti-cheat named", "Secure Boot, TPM or memory integrity"}  # fmt: skip
# What a trace does to the computer, when it is not a sign of malware by itself (nature.py). Erased backups are one.
_NATURE = {
    "antivirus exclusion": "antivirus", "antivirus switched off": "antivirus", "memory integrity switched off": "protections",
    "unsigned drivers allowed": "protections", "vulnerable drivers allowed": "protections", "TPM service switched off": "protections",
    "account control setting": "protections", "firewall switched off": "protections",
}  # fmt: skip
_NATURE_OF_GROUP = {"identity": "identity", "mapper": "driver", "game": "game", "boot": "boot"}


def kind_name(kind: str, lang: str) -> str:
    return _KINDS.get(kind, (kind, kind))[lang == "fr"]


def trick(name: str, lang: str) -> str:
    return _TRICKS[name][lang == "fr"]


def size(number: float, lang: str) -> str:
    unit = "o" if lang == "fr" else "B"
    for name in ("", "K", "M", "G"):
        if number < 1000 or name == "G":
            shown = f"{number:.0f}" if number >= 10 or not name else f"{number:.1f}"
            return f"{shown.replace('.', ',') if lang == 'fr' else shown} {name}{unit}"
        number /= 1000
    return ""


def decode(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if data[1:80:2].count(0) > 30 and data[:80:2].count(0) < 10:  # the same, without its two first bytes
        return data.decode("utf-16-le", "replace")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


def engines_say(told: Reputation, lang: str) -> tuple[str, str, str]:
    """What the engines of VirusTotal say of a file: the sentence and the harm. Neither their number nor what they call it is a proof."""
    french, them = lang == "fr", told.opinions
    if them.sure:
        name = behaviour.name(them.harm, lang)
        known = f" ({them.known})" if them.known else ""
        text = (f"{them.named} antivirus, chacun de son côté, disent que c'est {name}{known} : sans autre signe, ce n'est pas une preuve" if french else
                f"{them.named} engines, each on its own, say that it is {name}{known}: without another sign, this is no proof")  # fmt: skip
        return SERIOUS, text, them.harm
    many = (
        f"{told.malicious} antivirus sur {told.engines} s'en méfient"
        if french
        else f"{told.malicious} of {told.engines} engines distrust it"
    )
    if not them.harm:
        text = f"{many}, sans dire ce qu'il ferait" if french else f"{many}, without saying what it would do"
        if them.family:
            text += (
                f". Plusieurs l'appellent « {them.family} »"
                if french
                else f". Several call it “{them.family}”"
            )
        return SERIOUS, text, ""
    name = behaviour.name(them.harm, lang)
    if them.known:
        name = f"{them.known}, {name}"
    s = them.named > 1
    if them.named < them.apart:
        text = (f"{many}. Sur environ {them.apart} avis distincts, {them.named} parle{'nt' if s else ''} de : {name}" if french else
                f"{many}. Of about {them.apart} separate opinions, {them.named} speak{'' if s else 's'} of {name}")  # fmt: skip
    else:
        text = (f"{many}, et parlent de : {name}. Ils sont trop peu nombreux pour en être sûr" if french else
                f"{many}, and speak of {name}. They are too few to be sure")  # fmt: skip
    return SERIOUS, text, them.harm


def worth(them: Opinions, lang: str) -> str:
    """Why a number of engines is not what it seems. Empty when there is nothing to add."""
    french, said = lang == "fr", []
    if them.told - them.apart >= 2:
        said.append(f"{them.told} marques, mais environ {them.apart} avis distincts : les autres revendent le même moteur" if french else
                    f"{them.told} brands, but about {them.apart} separate opinions: the others sell the same engine")  # fmt: skip
    if them.locked:
        many = them.locked > 1
        said.append(f"{them.locked} di{'sent' if many else 't'} seulement que son code est verrouillé" if french else
                    f"{them.locked} only say{'' if many else 's'} that its code is locked")  # fmt: skip
    if them.tools > them.locked:
        number = them.tools - them.locked
        many = number > 1
        said.append(f"{number} parle{'nt' if many else ''} d'un genre d'outil, pas d'un malware" if french else
                    f"{number} speak{'' if many else 's'} of a kind of tool, not of malware")  # fmt: skip
    return ". ".join(said)


def vague_threat(name: str) -> bool:
    """Names that an antivirus gives when it only finds a program unusual, or when it warns of a kind of tool."""
    if re.search(r"(?i)^(pua|hacktool|riskware|risktool|not-a-virus|virtool|program|adware)[:.]", name):
        return True
    if families.named(name):
        return False
    if re.search(r"(?i)!(ml|cl|rfn|mtb)\b|wacatac|sabsik", name):
        return True
    return not (called(name) or precise(name))


# Programs


def abilities(told: Program, lang: str) -> list[str]:
    return [words[lang == "fr"] for name, words in _ABILITIES.items() if name in told.abilities]


def judge_program(case: Case, step: Step, item: Item, told: Program, signer: str | None) -> None:
    """`signer`: "" when nobody signed it, None when nobody could check it."""
    say = case.say
    if told.broken:
        case.gap(say(f"{item.name}: damaged program", f"{item.name} : programme abîmé"), step)
        return
    company = " ".join(told.told.get(key, "") for key in ("CompanyName", "LegalCopyright"))
    if re.search(r"(?i)\bmicrosoft corporation\b", company) and signer == "" and told.kind == "exe":
        case.find(SERIOUS, "disguise", say("It says that it is from Microsoft, but Microsoft did not sign it",
                  "Il se dit de Microsoft, mais Microsoft ne l'a pas signé"), step, item.name)  # fmt: skip
    if told.admin in ("requireAdministrator", "highestAvailable") and not signer:
        case.find(
            NOTE,
            "rights",
            say("It asks for administrator rights", "Il demande les droits d'administrateur"),
            step,
            item.name,
        )
    if told.kind == "driver" and signer == "":
        case.find(SERIOUS, "kernel", say("Driver without a signature: Windows refuses it unless its protections are cut",
                  "Pilote sans signature : Windows le refuse, sauf si on coupe ses protections"), step, item.name, nature="driver")  # fmt: skip
    if "driver" in told.abilities and not signer:
        case.find(SERIOUS if signer == "" else NOTE, "kernel", say("It can load a driver, with full rights on the PC",
                  "Il peut charger un pilote, avec tous les droits sur le PC"), step, item.name, nature="driver")  # fmt: skip
    if told.inside:
        case.find(NOTE, "hidden", say(f"{len(told.inside)} file(s) hidden in its resources",
                  f"{len(told.inside)} fichier(s) caché(s) dans ses ressources"), step, item.name)  # fmt: skip


def only_help(seen: Iterable[dict[str, str]]) -> bool:
    """A page that tells how to install, and not one that asks to lower the guard of the PC."""
    names = {
        one["name"]
        for one in seen
        if one["group"] in ("guards", "brings", "boot") and one["name"] not in _LIGHT
    }
    return names <= {"web script run at once"}


def judge_traces(case: Case, step: Step, found: dict[str, list[dict[str, str]]], hidden: bool = False,
                 source: frozenset[str] = frozenset(), before: str = "", big: frozenset[str] = frozenset(),
                 able: frozenset[str] = frozenset()) -> dict[str, str]:  # fmt: skip
    """A group weighs when it goes beyond what I measured in ordinary programs. What it says, for each step.

    `source`: files whose code can be read. There a word only says where to read, unless secrets and a drop go together.
    `before`: the words that come first in each sentence, when these lines are not the ones of the file.
    `big`: programs that hold so many texts that two of them prove nothing together.
    `able`: files of source code that start programs.
    """
    say, french = case.say, case.lang == "fr"
    lines: dict[str, list[str]] = {}
    strong: dict[str, tuple[str, bool]] = {}
    before = before or (say("Hidden in the code: ", "Caché dans le code : ") if hidden else "")

    def of(group: str) -> Step:
        """The questions are asked apart in the route of a file: one never gets the answer of another."""
        return (case.step(ASKED_BY.get(group, "")) or step) if step.id == "traces" else step

    for name, seen in found.items():
        groups: dict[tuple[str, str], list[str]] = {}
        acts = {one["group"] for one in seen if _ACT.search(one.get("text", ""))}
        for one in seen:
            kind = _NATURE_OF_GROUP.get(one["group"]) or _NATURE.get(one["name"], "")
            groups.setdefault((one["group"], kind), []).append(one["name"])
        sends = any(group == "drops" for group, _ in groups)
        for (group, kind), names in groups.items():
            shown = ", ".join(_NAMES_FR.get(one, one) if french else one for one in names)
            only = group in _WORDS and group not in acts
            verb = (_WORDS if only else _GROUPS)[group][french]
            heavy = [one for one in names if one not in _LIGHT]
            if group == "guards" and not heavy:  # to name a setting is not to cut it
                verb = say(
                    "names a protection, without a command that cuts it",
                    "cite une protection, sans commande qui la coupe",
                )
            text = f"{verb} : {shown}" if french else f"{verb}: {shown}"
            weight = NOTE
            if (group in ("secrets", "game") and len(heavy) >= 2) or (
                group in ("drops", "guards", "brings", "mines", "identity", "mapper") and heavy
            ):
                weight = SERIOUS
            if "anti-cheat stopped or bypassed" in names:
                weight = SERIOUS
            if group == "secrets" and len(heavy) >= 2 and sends:
                weight = PROOF
            if name in source:
                if weight == SERIOUS and group in nature.FAMILIES:
                    strong[group] = (name, only)
                weight = SERIOUS if weight == PROOF else NOTE
            if hidden and weight == NOTE and group in ("secrets", "stays"):
                weight = SERIOUS  # nobody hides these words without a reason
            case.find(
                weight,
                group,
                before + (text if before else text[0].upper() + text[1:]),
                of(group),
                name,
                nature=kind,
                words=only,
                talk=name in big,
                acts=name in able,
            )
            # What is written of a file is also the answer of the step: it never says "no" above a finding.
            lines.setdefault(of(group).id, []).append(f"{Path(name).name} {text}" if len(found) > 1 else text)
    # One word in a source code proves nothing, two kinds of them tell what it is made for.
    if len(strong) >= 2:
        for group, (name, only) in strong.items():
            words = (_WORDS if only else _GROUPS)[group][french]
            text = say(f"Its source code {words}", f"Son code source {words}")
            case.find(SERIOUS, group, text, of(group), name, nature=_NATURE_OF_GROUP[group], words=only)
            lines.setdefault(of(group).id, []).append(words)
    return {id: " · ".join(told[:3]) for id, told in lines.items()}


# capa sorts its rules by folder, and a folder holds different things: "communication/c2" also holds "write and execute
# a file", which talks to nobody. So the name of the rule decides first.
_CAPA_NAMED = (
    (r"write and execute a file|launcher", NOTE, "brings", "write a file and start it", "écrire un fichier puis le lancer"),
    (r"download and (write|execute)|downloader", NOTE, "brings", "download a file and keep it", "télécharger un fichier et le garder"),
    (r"reverse shell", SERIOUS, "control", "give the command line of the PC to somebody else", "donner la ligne de commande du PC à quelqu'un d'autre"),
    # Many honest tools start a command and read its answer. Beside a hidden address it is worth a look, and not two signs.
    (r"execute shell command and capture", SERIOUS, "drops", "run a command and read its answer", "lancer une commande et lire sa réponse"),
    (r"cryptocurrency strings", NOTE, "", "name cryptocurrencies", "citer des cryptomonnaies"),
    (r"disable|defender|firewall|tamper", SERIOUS, "guards", "touch the protections of Windows", "toucher aux protections de Windows"),
    (r"shadow cop|backup", SERIOUS, "damage", "erase the backups of Windows", "effacer les sauvegardes de Windows"),
)  # fmt: skip
_CAPA: tuple[tuple[str, str, str, str, str], ...] = (
    ("collection/browser", SERIOUS, "secrets", "read the data of browsers", "lire les données des navigateurs"),
    ("collection/credit", SERIOUS, "secrets", "look for card numbers", "chercher des numéros de carte"),
    ("collection/keylog", NOTE, "spy", "read the keys that are pressed", "lire les touches du clavier"),
    ("collection/screenshot", NOTE, "spy", "copy the screen", "copier l'écran"),
    ("collection/microphone", SERIOUS, "spy", "record the microphone", "enregistrer le micro"),
    ("collection/webcam", SERIOUS, "spy", "film with the webcam", "filmer avec la webcam"),
    ("communication/c2", SERIOUS, "control", "take orders from a server", "recevoir des ordres d'un serveur"),
    ("communication/http", NOTE, "", "talk to a website", "parler à un site"),
    ("communication/socket", NOTE, "", "open a connection", "ouvrir une connexion"),
    ("host-interaction/process/inject", NOTE, "", "write into other programs", "écrire dans d'autres programmes"),
    ("host-interaction/driver", NOTE, "", "talk to a driver", "parler à un pilote"),
    ("host-interaction/process/modify", NOTE, "", "raise its rights", "augmenter ses droits"),
    ("host-interaction/process/list", NOTE, "", "list the programs that run", "lister les programmes lancés"),
    ("host-interaction/process/create", NOTE, "", "start other programs", "lancer d'autres programmes"),
    ("persistence", NOTE, "stays", "start again with the PC", "redémarrer avec le PC"),
    ("impact", SERIOUS, "damage", "damage or lock data", "abîmer ou verrouiller des données"),
    ("load-code/shellcode", NOTE, "", "run code kept in memory", "lancer du code gardé en mémoire"),
    ("anti-analysis/anti-vm", NOTE, "hides", "recognise a test computer", "reconnaître un ordinateur de test"),
    ("anti-analysis/anti-debugging", NOTE, "", "notice that it is studied", "remarquer qu'on l'étudie"),
)  # fmt: skip


# capa sees a webcam in one number sent to a window. The same number means something else for any other window, and
# the uninstaller of some NSIS installers sends it. To film this way, a program needs avicap32.
_WEBCAM = re.compile(
    rb"(?i)avicap32|capcreatecapturewindow|" + b"\0".join(b"[%c]" % one for one in b"avicap32")
)


def judge_capa(case: Case, step: Step, item: Item, told: dict[str, Any]) -> str:
    rules = told.get("rules") or {}
    names: dict[str, list[str]] = {}
    for name, rule in rules.items():
        if not rule["meta"].get("lib"):
            names.setdefault(rule["meta"].get("namespace") or "", []).append(name)
    said = []
    for start, weight, family, english, french in _CAPA:
        matched = [name for space, found in names.items() if space.startswith(start) for name in found]
        if start in ("communication/c2", "impact"):
            for shape, *named in _CAPA_NAMED:
                own = [name for name in matched if re.search(shape, name, re.IGNORECASE)]
                matched = [name for name in matched if name not in own]
                if own:
                    _able(case, step, item, said, own[0], *named)
        if not matched:
            continue
        if start == "collection/webcam" and not _WEBCAM.search(item.data):
            case.find(NOTE, "", case.say(f"capa sees a webcam in its code ({matched[0]}), but the library that this needs is not there",
                      f"capa voit une webcam dans son code ({matched[0]}), mais la bibliothèque qu'il faut pour cela n'y est pas"), step, item.name)  # fmt: skip
            continue
        _able(case, step, item, said, matched[0], weight, family, english, french)
    count = sum(map(len, names.values()))
    head = case.say(f"{count} abilities", f"{count} capacités")
    return f"{head}{' : ' if case.lang == 'fr' else ': '}{', '.join(said[:6])}" if said else head


def _able(
    case: Case,
    step: Step,
    item: Item,
    said: list[str],
    rule: str,
    weight: str,
    family: str,
    english: str,
    french: str,
) -> None:
    said.append(case.say(english, french))
    if family:
        text = case.say(f"Its code is able to {english}", f"Son code sait {french}")
        case.find(weight, family, f"{text} ({rule})", step, item.name)


# YARA

# Rules that recognise a part which honest installers carry too, and nothing of what it is used for. They are told,
# they do not weigh. UAC.dll is the module that lets an installer of NSIS ask for administrator rights.
ORDINARY_PARTS = {"DITEKSHEN_INDICATOR_TOOL_UAC_NSISUAC"}


def yara(
    tool: Tool, items: list[Item]
) -> tuple[int, list[tuple[Item, str, int, str, str]], list[Item]] | None:
    """Compare every file with the public rules. They are compiled once, then kept."""
    source = tool.path()
    if not source:
        return None
    import yara_x

    kept = source.with_suffix(f".{yara_x.__version__ if hasattr(yara_x, '__version__') else 'x'}.yarc")
    text = source.read_text("utf-8")
    rules = None
    if kept.is_file():
        try:
            with open(kept, "rb") as stream:
                rules = yara_x.Rules.deserialize_from(stream)
        except (OSError, ValueError, yara_x.CompileError):
            rules = None
    if rules is None:
        compiler = yara_x.Compiler(relaxed_re_syntax=True)
        compiler.add_source(text)
        rules = compiler.build()
        with open(kept, "wb") as stream:
            rules.serialize_into(stream)
    found: list[tuple[Item, str, int, str, str]] = []
    late: list[Item] = []

    def one(item: Item) -> None:
        data = item.data  # before the scanner, which must end in the thread where it started
        scanner = yara_x.Scanner(rules)
        scanner.set_timeout(60)
        try:
            for rule in scanner.scan(data).matching_rules:
                told = dict(rule.metadata)
                about = f"{str(told.get('description', ''))[:140]} ({told.get('author', '?')})"
                found.append(
                    (
                        item,
                        rule.identifier,
                        int(told.get("score") or 50),
                        about,
                        str(told.get("source_url", "")),
                    )
                )
        except (yara_x.TimeoutError, yara_x.ScanError):
            late.append(item)

    with ThreadPoolExecutor(4) as pool:
        list(
            pool.map(
                one,
                [
                    item
                    for item in items
                    if item.runs
                    or not (
                        item.notes.get("opened")
                        or item.kind in ("image", "sound", "video", "font", "empty", "folder")
                    )
                ],
            )
        )
    found.sort(key=lambda hit: -hit[2])
    return len(re.findall(r"(?m)^(?:private |global )*rule \w", text)), found, late


# What the rules of GuardDog look for: the harm (behaviour.py), then the sentence. Their own words are only in English.
_GUARDDOG = {
    "threat_filesystem_autostart": ("stays", "sets itself to start with the computer", "se règle pour démarrer avec l'ordinateur"),
    "threat_filesystem_destruction": ("destroys", "erases whole folders", "efface des dossiers entiers"),
    "threat_filesystem_read": ("steals", "reads files that hold passwords or keys", "lit des fichiers qui contiennent des mots de passe ou des clés"),
    "threat_network_dns_exfil": ("steals", "sends data out, hidden in questions to the DNS", "fait sortir des données, cachées dans des questions au DNS"),
    "threat_network_exfil_messenger": ("steals", "sends data to a Discord, Telegram or Slack address written in it", "envoie des données vers une adresse Discord, Telegram ou Slack écrite dedans"),
    "threat_network_exfil_sysinfo": ("steals", "sends the name of the computer or of the user to a website", "envoie le nom de l'ordinateur ou de l'utilisateur à un site"),
    "threat_network_exfiltration": ("steals", "names a site often used to receive stolen data", "cite un site souvent utilisé pour recevoir des données volées"),
    "threat_network_outbound_shady_links": ("brings", "goes through a link shortener or an anonymous file host", "passe par un raccourcisseur de liens ou un hébergeur anonyme"),
    "threat_network_reverse_shell": ("controls", "opens a remote control for a stranger", "ouvre une prise de contrôle à distance"),
    "threat_npm_dependency_confusion": ("tricks", "asks for a package under a name that can be confused with another", "demande un paquet sous un nom qui se confond avec un autre"),
    "threat_npm_http_dependency": ("brings", "brings a package from an address, outside of the catalogue", "amène un paquet depuis une adresse, hors du catalogue"),
    "threat_npm_preinstall_script": ("brings", "runs a script before its installation", "lance un script avant son installation"),
    "threat_process_cryptomining": ("mines", "makes cryptocurrency", "fabrique de la cryptomonnaie"),
    "threat_process_download_exec": ("brings", "downloads a file and starts it", "télécharge un fichier puis le lance"),
    "threat_process_hooks": ("brings", "calls tools of the system during the installation", "appelle des outils du système pendant l'installation"),
    "threat_process_injection_dll": ("hides", "writes into other programs", "écrit dans d'autres programmes"),
    "threat_process_memory": ("steals", "reads the memory of other programs", "lit la mémoire d'autres programmes"),
    "threat_process_powershell_encoded": ("hides", "starts a hidden or encoded PowerShell", "lance un PowerShell caché ou encodé"),
    "threat_runtime_dynamic_loader": ("brings", "downloads code and runs it at once", "télécharge du code et l'exécute aussitôt"),
    "threat_runtime_keylogging": ("spies", "follows the keyboard", "suit le clavier"),
    "threat_runtime_screencapture": ("spies", "copies the screen", "copie l'écran"),
    "threat_runtime_self_propagation": ("destroys", "publishes copies of itself to spread", "publie des copies de lui-même pour se répandre"),
    "threat_setup_network_in_install": ("brings", "talks to the internet or reads the name of the PC during the installation", "parle à internet ou lit le nom du PC pendant l'installation"),
    "threat_setup_suspicious_imports": ("brings", "loads network or encryption libraries in its installation script", "charge des bibliothèques de réseau ou de chiffrement dans son script d'installation"),
    "threat_setup_import_aliasing": ("hides", "renames dangerous functions in its installation script", "renomme des fonctions dangereuses dans son script d'installation"),
}  # fmt: skip
_OBFUSCATED = ("hides", "hides its own code", "cache son propre code")


def guarddog_says(rule: str, what: str, lang: str) -> tuple[str, str]:
    """The harm that a rule of GuardDog points to, and what it says in the language of the person."""
    told = _GUARDDOG.get(rule) or (_OBFUSCATED if "obfuscation" in rule else None)
    return (told[0], told[1 + (lang == "fr")]) if told else ("", what)


def guarddog(first: Path, texts: dict[str, str]) -> tuple[list[tuple[str, str, str, bool]], list[str]]:
    """The rules of GuardDog for source code: file, rule, what it means, and whether its authors call it precise."""
    import yara_x

    compiler = yara_x.Compiler(relaxed_re_syntax=True)
    for source in sorted(first.parent.glob("*.meta")) + sorted(first.parent.glob("*.yar")):
        compiler.add_source(re.sub(r'(?m)^[ \t]*include\s+"[^"]+"', "", source.read_text("utf-8")))
    compiled = compiler.build()
    late: list[str] = []

    def one(name: str) -> list[tuple[str, str, str, bool]]:
        data = texts[name].encode("utf-8", "replace")
        scanner = yara_x.Scanner(compiled)
        scanner.set_timeout(20)
        found = []
        try:
            for rule in scanner.scan(data).matching_rules:
                told = dict(rule.metadata)
                only = [shape.strip() for shape in str(told.get("path_include", "*")).split(",")]
                if str(told.get("identifies", "")).startswith("threat") and any(
                    fnmatch.fnmatch(f"/{name}", shape) for shape in only
                ):
                    sure = told.get("severity") == "high" and told.get("specificity") == "high"
                    found.append((name, rule.identifier, str(told.get("description", "")), sure))
        except (yara_x.TimeoutError, yara_x.ScanError):
            late.append(name)
        return found

    with ThreadPoolExecutor(4) as pool:
        return [hit for hits in pool.map(one, texts) for hit in hits], late


# The answer

STOP, CHECK, NOTHING = "stop", "check", "nothing_found"


def decide(case: Case, unknown: list[str], unread: list[str]) -> Verdict:
    """`unknown`: programs that nobody guarantees. `unread`: programs whose code could not be read.

    STOP needs a harm: a proof, or two serious signs that go together. The context asks for care, and never makes one.
    """
    say = case.say
    proofs = [found for found in case.findings if found.weight == PROOF]
    rows = [found for found in case.findings if found.weight == SERIOUS and nature.stands(case, found)]
    places = _Places(case)
    whole = _Sum(rows, places)
    # Two skills of one collection have nothing in common: the signs of one are never added to those of another.
    homes = sorted({found.place for found in rows} - {""})
    sums = [_Sum([found for found in rows if found.place in ("", home)], places) for home in homes] or [whole]
    heavy, serious = next((one for one in sums if one.stop), None), whole.serious
    for name in unread:
        case.gap(say(f"{name}: its real code is locked or compressed, nobody can read it from outside",
                     f"{name} : son vrai code est verrouillé ou compressé, illisible de l'extérieur"), None, name, unread=True)  # fmt: skip
    nobody = ""
    if unknown:  # kept as a gap, so that only a written reason can set it aside later
        names = ", ".join(unknown[:3]) + (f" (+{len(unknown) - 3})" if len(unknown) > 3 else "")
        nobody = say(f"Nobody guarantees {names} yet", f"Personne ne garantit encore {names}")
        case.gap(nobody)
    if proofs:
        proofs.sort(key=lambda found: not behaviour.harm(found))  # the one that says what it does comes first
        kind = behaviour.kind_of(proofs)
        return Verdict(STOP, _named(case, kind, _said(case, proofs[0])), kind=kind)
    if heavy:
        first = {
            family: found
            for family, found in {**heavy.own, **heavy.acts}.items()
            if family not in heavy.apart
        }
        kind = behaviour.kind_of([found for found in heavy.own.values() if not found.nature])
        return Verdict(
            STOP,
            _named(case, kind, " + ".join(_said(case, found) for found in list(first.values())[:2])),
            kind=kind,
        )
    if serious and nature.established(case):
        told = _said(case, next(found for found in serious.values() if found.family in nature.FAMILIES))
        return Verdict(CHECK, say(f"Risky by its nature: {told}", f"Risqué par nature : {told}"))
    if serious:
        return Verdict(CHECK, _said(case, next(iter(serious.values()))))
    if nobody:
        return Verdict(CHECK, nobody)
    missing = [gap for gap in case.gaps if nature.stands(case, gap)]
    if missing:
        return Verdict(CHECK, missing[0].text)
    return Verdict(
        NOTHING,
        _quiet(case),
    )


class _Sum:
    """What the serious signs of one place make together."""

    def __init__(self, rows: list[Finding], places: _Places):
        # The antivirus of the PC is also one of the engines of VirusTotal: together they are one voice, never two signs.
        # In each family, what tells the most speaks: an act before what a risky tool does by nature, and a number last.
        # Whoever answers last changes nothing.
        self.serious: dict[str, Finding] = {}
        beside = places.beside
        for found in sorted(rows, key=lambda one: one.family == "yara" and not _backed(one, rows, beside)):
            family = "reputation" if found.family == "antivirus" else found.family
            best = self.serious.setdefault(family, found)
            if (found.counted, bool(found.nature), found.talk) < (best.counted, bool(best.nature), best.talk):
                self.serious[family] = found
        # A rule that rang on one file of a big application, where nothing else accuses that file, adds up with nothing.
        rule = self.serious.get("yara")
        self.apart = {"yara"} if rule and not _backed(rule, rows, beside) else set()
        # A cheat that also changes serial numbers and loads a driver is one kind of thing, not two signs of malware.
        aside = (*nature.FAMILIES, nature.ONLY_WORDS, CONTEXT)
        self.own = {family: found for family, found in self.serious.items() if family not in aside}
        self.acts = {family: found for family, found in self.serious.items() if family != CONTEXT}
        # A driver loader that the engines distrust is one thing said twice: a number only adds to what something else shows.
        shown = [
            found for family, found in self.own.items() if not found.counted and family not in self.apart
        ]
        malware = [found for found in shown if not found.nature]
        # A rule of YARA that is not sure of itself is an opinion: beside what a risky tool does by nature, it proves nothing.
        alone = [found.family for found in malware] == ["yara"]
        # The word "miner" is also in the tools that look for miners: in a list, far from any other sign, it only says where to read.
        solid = [found for found in shown if not found.talk and (found.family != "mines" or found.acts or not _is_a_list(found.item) or any(
            one.family not in ("mines", *aside) and not one.counted and (beside(found.item, one.item) or one.acts or not _is_a_list(one.item)) for one in rows))]  # fmt: skip
        # What a number of engines can add to: each sign that something else shows, and not only the best of its family.
        signs = [found for found in rows if found.family not in (*aside, *self.apart, "reputation", "antivirus")
                 and not (found.counted or found.nature or found.talk)]  # fmt: skip
        risky = any(found.nature or family == nature.ONLY_WORDS for family, found in self.acts.items())
        self.stop = (
            (len(solid) >= 2 and not alone)
            or (bool(malware) and not alone and risky)
            or any(places.covers(one.item, two.item) for one in rows if one.counted for two in signs)
            or any(_agree(one, two) for one in solid for two in rows if two.talk)
        )


LIBRARY = (".dll", ".sys", ".node", ".pyd")
FEW = 20  # programs and scripts. A trap is sent in a few files, an application holds hundreds that have nothing in common


class _Places:
    """Which files go together: the same one, one inside the other, or two files put side by side among few programs."""

    def __init__(self, case: Case):
        self.above = {one["number"]: one.get("parent", 0) for one in case.items}
        self.numbers: dict[str, set[int]] = {}
        self.level: dict[int, int] = {}
        self.crowd: dict[int, int] = {}  # programs and scripts that each place holds. Libraries hide nobody
        self.boxes: set[str] = set()  # the archives and the folders, whose files are not started together
        self.held: dict[int, int] = {}  # programs and scripts below each place, whatever the level
        for one in case.items:
            number, place = one["number"], one.get("parent", 0)
            self.numbers.setdefault(one["name"], set()).add(number)
            # A copy that was unlocked stands where the locked program is.
            unlocked = (one.get("notes") or {}).get("unlocked")
            self.level[number] = place = self.above.get(place, 0) if unlocked else place
            if one.get("kind") in unpack.RUNNABLE and not one["name"].lower().endswith(LIBRARY):
                self.crowd[place] = self.crowd.get(place, 0) + 1
                for _ in range(unpack.DEEPEST + 1):
                    self.held[place] = self.held.get(place, 0) + 1
                    place = self.above.get(place, 0)
            if one.get("kind") in _BOXES:
                self.boxes.add(one["name"])
        self.small = sum(one.get("kind") in unpack.RUNNABLE for one in case.items) <= FEW
        self.main = next((one["name"] for one in case.items), "")
        self._line = cache(self._ancestors)

    def _ancestors(self, name: str) -> frozenset[int]:
        met: set[int] = set()
        for number in self.numbers[name]:
            while number and number not in met:
                met.add(number)
                number = self.above.get(number, 0)
        return frozenset(met)

    def beside(self, one: str, two: str) -> bool:
        numbers = self.numbers
        if self.small or one == two or one not in numbers or two not in numbers:  # no name: the whole thing
            return True
        if self._line(one) & numbers[two] or self._line(two) & numbers[one]:
            return True
        both = {self.level[number] for number in numbers[one]} & {
            self.level[number] for number in numbers[two]
        }
        return any(self.crowd.get(place, 0) <= FEW for place in both - {0})

    def covers(self, opinion: str, sign: str) -> bool:
        """Whether engines that distrust one thing speak of the file where something was read. Three engines against an
        archive of three hundred files accuse none of them. A program is another matter: it starts what it carries."""
        opinion = opinion if opinion in self.numbers else self.main
        if self.small or opinion not in self.boxes or sign in ("", opinion) or sign not in self.numbers:
            return self.beside(opinion, sign)
        few = any(self.held.get(number, 0) <= FEW for number in self.numbers[opinion])
        return few and self.beside(opinion, sign)


_BOXES = ("folder", "zip", "7z", "rar", "tar", "gzip", "bzip2", "xz", "zstd", "cab", "archive", "iso", "disk", "vsix", "extension")  # fmt: skip


# Written as an order, and not between quotes: a tool that looks for these words holds them too.
STARTS_PROGRAMS = re.compile(
    r"(?m)^[ \t]*(?:import|from)\s[^\n'\"]*\b(?:subprocess|pty)\b|^[^#'\"\n]*\bos\.(?:system|popen|startfile|exec|spawn|posix_spawn)\w*\("
    r"|\b(?:require\s*\(|from|import)\s*['\"](?:node:)?(?:child_process|shelljs)['\"]"
)
_READ_BY_OTHERS = re.compile(
    r"(?i)\.(py|[mc]?js|ts|yara?|md|rst|txt|json|ya?ml|csv)$|(^|/)(METADATA|PKG-INFO|README)$"
)
_RUNS_ALONE = re.compile(
    r"(?i)(^|/)((setup|__init__|__main__|conftest|index|main|go|run|(pre|post)?install)\.\w+|package\.json)$"
)


def _is_a_list(name: str) -> bool:
    """A file of source code or a page that another file must use, and that no installation and no double click starts."""
    return bool(_READ_BY_OTHERS.search(name)) and not _RUNS_ALONE.search(name)


def _backed(rule: Finding, rows: list[Finding], beside: Callable[[str, str], bool]) -> bool:
    """A rule of YARA that is not sure of itself speaks of one file. Something else must accuse that file, or what goes with it.

    The texts of a big archive are the ones of everything that it holds: they accuse none of its files.
    """
    aside = (*nature.FAMILIES, nature.ONLY_WORDS, CONTEXT, "yara")
    return any(one.family not in aside and not one.nature
               and (one.item == rule.item or (beside(rule.item, one.item) and not one.talk)) for one in rows)  # fmt: skip


def _agree(one: Finding, two: Finding) -> bool:
    """A text of a big program only counts beside a sign of another kind, in the same file, that points to the same harm."""
    harm = behaviour.harm(one)
    return bool(harm) and harm == behaviour.harm(two) and one.item == two.item and one.family != two.family


def _quiet(case: Case) -> str:
    blind = sum(step.state in (UNABLE, FAILED) for step in case.steps)
    if not blind:
        return case.say("Every step was followed and nothing came out", "Toutes les étapes ont été suivies et rien n'est ressorti")  # fmt: skip
    return case.say(f"Nothing bad in what could be looked at. {blind} step(s) could not look",
                    f"Rien de mauvais dans ce qui a pu être regardé. {blind} étape(s) n'ont pas pu regarder" if blind > 1 else
                    "Rien de mauvais dans ce qui a pu être regardé. Une étape n'a pas pu regarder")  # fmt: skip


def _named(case: Case, kind: str, why: str) -> str:
    """What it is, then what shows it."""
    told = behaviour.name(kind, case.lang)
    return f"{told[0].upper()}{told[1:]}{' : ' if case.lang == 'fr' else ': '}{why}" if told else why


def _said(case: Case, found: Finding) -> str:
    """A finding with the name of its file, when it is not the thing that was given."""
    known = not found.item or found.item in (case.name, case.target) or Path(found.item).name in found.text
    if known:
        return found.text
    return (
        f"{Path(found.item).name} : {found.text}"
        if case.lang == "fr"
        else f"{Path(found.item).name}: {found.text}"
    )
