"""What each discovery is worth, and the words that say it. The answer comes from here, not from a mood."""

from __future__ import annotations

import fnmatch
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import nature
from .case import NOTE, PROOF, SERIOUS, Case, Finding, Step, Verdict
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
    "keyboard": ("watch the keyboard", "surveiller le clavier"), "screenshot": ("copy the screen", "copier l'écran"),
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
    "boot": ("asks to cut", "demande de couper"),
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
    "account control switched off": "contrôle de compte coupé", "backups erased": "sauvegardes effacées",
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
_LIGHT = {"account control switched off", "tunnel", "SSH keys", "public address of the computer", "network address",
          "driver known for its hole", "anti-cheat named", "Secure Boot, TPM or memory integrity"}  # fmt: skip
# What a trace does to the computer, when it is not a sign of malware by itself (nature.py). Erased backups are one.
_NATURE = {
    "antivirus exclusion": "antivirus", "antivirus switched off": "antivirus", "memory integrity switched off": "protections",
    "unsigned drivers allowed": "protections", "vulnerable drivers allowed": "protections", "TPM service switched off": "protections",
    "account control switched off": "protections", "firewall switched off": "protections",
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
    if data[1:80:2].count(0) > 30:  # the same, without its two first bytes
        return data.decode("utf-16-le", "replace")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


def vague_threat(name: str) -> bool:
    """Names that an antivirus gives when it only finds a new program unusual."""
    return bool(
        re.search(r"(?i)!(ml|cl|rfn|mtb)\b|wacatac|sabsik|^(pua|hacktool|riskware|not-a-virus)[:.]", name)
    )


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


def judge_traces(case: Case, step: Step, found: dict[str, list[dict[str, str]]], hidden: bool = False,
                 source: frozenset[str] = frozenset()) -> str:  # fmt: skip
    """A group weighs when it goes beyond what I measured in ordinary programs.

    `source`: files whose code can be read. There a word only says where to read, unless secrets and a drop go together.
    """
    say, french = case.say, case.lang == "fr"
    lines, strong = [], {}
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
            text = f"{verb} : {shown}" if french else f"{verb}: {shown}"
            heavy = [one for one in names if one not in _LIGHT]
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
                (say("Hidden in the code: ", "Caché dans le code : ") if hidden else "")
                + text[0].upper()
                + text[1:],
                step,
                name,
                nature=kind,
                words=only,
            )
            if weight != NOTE or group in ("secrets", "stays"):
                lines.append(f"{Path(name).name} {text}" if len(found) > 1 else text)
    # One word in a source code proves nothing, two kinds of them tell what it is made for.
    if len(strong) >= 2:
        for group, (name, only) in strong.items():
            words = (_WORDS if only else _GROUPS)[group][french]
            text = say(f"Its source code {words}", f"Son code source {words}")
            case.find(SERIOUS, group, text, step, name, nature=_NATURE_OF_GROUP[group], words=only)
            lines.append(words)
    return " · ".join(lines[:3])


_CAPA: tuple[tuple[str, str, str, str, str], ...] = (
    ("collection/browser", SERIOUS, "secrets", "read the data of browsers", "lire les données des navigateurs"),
    ("collection/credit", SERIOUS, "secrets", "look for card numbers", "chercher des numéros de carte"),
    ("collection/keylog", NOTE, "", "follow the keyboard", "suivre le clavier"),
    ("collection/screenshot", NOTE, "", "copy the screen", "copier l'écran"),
    ("collection/microphone", SERIOUS, "spy", "record the microphone", "enregistrer le micro"),
    ("collection/webcam", SERIOUS, "spy", "film with the webcam", "filmer avec la webcam"),
    ("communication/c2", SERIOUS, "drops", "take orders from a server", "recevoir des ordres d'un serveur"),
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
        if not matched:
            continue
        words = case.say(english, french)
        if start == "collection/webcam" and not _WEBCAM.search(item.data):
            case.find(NOTE, "", case.say(f"capa sees a webcam in its code ({matched[0]}), but the library that this needs is not there",
                      f"capa voit une webcam dans son code ({matched[0]}), mais la bibliothèque qu'il faut pour cela n'y est pas"), step, item.name)  # fmt: skip
            continue
        said.append(words)
        if family:
            text = case.say(f"Its code is able to {english}", f"Son code sait {french}")
            case.find(weight, family, f"{text} ({matched[0]})", step, item.name)
    count = sum(map(len, names.values()))
    head = case.say(f"{count} abilities", f"{count} capacités")
    return f"{head}{' : ' if case.lang == 'fr' else ': '}{', '.join(said[:6])}" if said else head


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
    """`unknown`: programs that nobody guarantees. `unread`: programs whose code could not be read."""
    say = case.say
    proofs = [found for found in case.findings if found.weight == PROOF]
    serious = {
        found.family: found
        for found in case.findings
        if found.weight == SERIOUS and nature.stands(case, found)
    }
    # A cheat that also changes serial numbers and loads a driver is one kind of thing, not two signs of malware.
    aside = (*nature.FAMILIES, nature.ONLY_WORDS)
    own = {family: found for family, found in serious.items() if family not in aside}
    malware = any(not found.nature for found in own.values())
    for name in unread:
        case.gap(say(f"{name}: its real code is locked or compressed, nobody can read it from outside",
                     f"{name} : son vrai code est verrouillé ou compressé, illisible de l'extérieur"), None, name, unread=True)  # fmt: skip
    nobody = ""
    if unknown:  # kept as a gap, so that only a written reason can set it aside later
        names = ", ".join(unknown[:3]) + (f" (+{len(unknown) - 3})" if len(unknown) > 3 else "")
        nobody = say(f"Nobody guarantees {names} yet", f"Personne ne garantit encore {names}")
        case.gap(nobody)
    if proofs:
        return Verdict(STOP, _said(case, proofs[0]))
    if len(own) >= 2 or (malware and len(serious) >= 2):
        first = {**own, **serious}
        return Verdict(STOP, " + ".join(_said(case, found) for found in list(first.values())[:2]))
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
        say(
            "Every step was followed and nothing came out",
            "Toutes les étapes ont été suivies et rien n'est ressorti",
        ),
    )


def _said(case: Case, found: Finding) -> str:
    """A finding with the name of its file, when it is not the thing that was given."""
    if not found.item or found.item == case.name or found.item == case.target or found.item in found.text:
        return found.text
    return (
        f"{Path(found.item).name} : {found.text}"
        if case.lang == "fr"
        else f"{Path(found.item).name}: {found.text}"
    )
