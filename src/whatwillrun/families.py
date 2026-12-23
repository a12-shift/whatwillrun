"""Malware that is met every week, and what it takes, so that a name such as "Lumma" says something to a person.

What each one takes comes from MITRE ATT&CK 20.2 (© 2026 The MITRE Corporation, reproduced with its permission:
https://attack.mitre.org/resources/legal-and-branding/terms-of-use/). The others are named as in Malpedia, and only the
kind of harm is told: nothing is guessed.
"""

from __future__ import annotations

from dataclasses import dataclass

# The word that the engines write -> its name, its harm, where it is described, what it takes.
_KNOWN = {
    "404keylogger": ("404 Keylogger", "steals", "win.404keylogger", ""),
    "agendacrypt": ("Qilin", "destroys", "S1242", ""),
    "agenttesla": ("Agent Tesla", "steals", "S0331", "browsers programs keyboard screen clipboard webcam"),
    "akira": ("Akira", "destroys", "S1129", ""),
    "alphv": ("BlackCat", "destroys", "S1068", ""),
    "amadey": ("Amadey", "brings", "S1025", "files"),
    "amatera": ("Amatera", "steals", "win.amatera", ""),
    "amos": ("AMOS", "steals", "osx.amos", ""),
    "arkei": ("Arkei Stealer", "steals", "win.arkei_stealer", ""),
    "asyncrat": ("AsyncRAT", "controls", "S1087", "keyboard screen webcam"),
    "atomicstealer": ("AMOS", "steals", "osx.amos", ""),
    "aurorastealer": ("Aurora Stealer", "steals", "win.aurora_stealer", ""),
    "avemaria": ("WarzoneRAT", "controls", "S0670", "browsers keyboard webcam files"),
    "azorult": ("Azorult", "steals", "S0344", "browsers programs screen"),
    "banshee": ("Banshee", "steals", "osx.banshee", ""),
    "bashlite": ("Bashlite", "controls", "elf.bashlite", ""),
    "beavertail": ("BeaverTail", "steals", "S1246", "browsers programs files"),
    "blackbasta": ("Black Basta", "destroys", "S1070", ""),
    "blackcat": ("BlackCat", "destroys", "S1068", ""),
    "blackguard": ("BlackGuard", "steals", "win.blackguard", ""),
    "bladabindi": ("njRAT", "controls", "S0385", "browsers keyboard screen webcam files"),
    "blankgrabber": ("BlankGrabber", "steals", "py.blankgrabber", ""),
    "bumblebee": ("Bumblebee", "brings", "S1039", "files"),
    "clop": ("Clop", "destroys", "S0611", ""),
    "cloudeye": ("GuLoader", "brings", "S0561", ""),
    "cobaltstrike": ("Cobalt Strike", "controls", "S0154", "keyboard screen files"),
    "conti": ("Conti", "destroys", "S0575", ""),
    "crealstealer": ("Creal Stealer", "steals", "py.creal_stealer", ""),
    "danabot": ("DanaBot", "steals", "win.danabot", ""),
    "darkcloud": ("DarkCloud Stealer", "steals", "win.darkcloud", ""),
    "darkcomet": ("DarkComet", "controls", "S0334", "keyboard clipboard webcam microphone"),
    "darkcrystal": ("DCRAT", "controls", "S9017", "keyboard"),
    "dcrat": ("DCRAT", "controls", "S9017", "keyboard"),
    "djvu": ("STOP/Djvu", "destroys", "win.stop", ""),
    "doenerium": ("doenerium", "steals", "js.doenerium", ""),
    "dridex": ("Dridex", "steals", "S0384", ""),
    "emotet": ("Emotet", "brings", "S0367", "browsers programs mails"),
    "fakeupdates": ("SocGholish", "brings", "S1124", ""),
    "formbook": ("Formbook (XLoader)", "steals", "S1207", "browsers sessions programs keyboard screen clipboard"),
    "gafgyt": ("Bashlite", "controls", "elf.bashlite", ""),
    "gh0st": ("gh0st RAT", "controls", "S0032", "keyboard screen"),
    "gh0strat": ("gh0st RAT", "controls", "S0032", "keyboard screen"),
    "gootkit": ("Gootloader", "brings", "S1138", ""),
    "gootloader": ("Gootloader", "brings", "S1138", ""),
    "guloader": ("GuLoader", "brings", "S0561", ""),
    "havoc": ("Havoc", "controls", "S1229", "screen files"),
    "hawkeye": ("HawkEye Keylogger", "steals", "win.hawkeye_keylogger", ""),
    "hijackloader": ("HijackLoader", "brings", "win.hijackloader", ""),
    "icedid": ("IcedID", "steals", "S0483", ""),
    "invisibleferret": ("InvisibleFerret", "steals", "S1245", "browsers programs keyboard clipboard files"),
    "katzstealer": ("Katz Stealer", "steals", "win.katz_stealer", ""),
    "latrodectus": ("Latrodectus", "brings", "S1160", "files"),
    "limerat": ("LimeRAT", "controls", "win.limerat", ""),
    "lockbit": ("LockBit", "destroys", "S1202", ""),
    "lokibot": ("Lokibot", "steals", "S0447", "browsers programs keyboard"),
    "lumma": ("Lumma Stealer", "steals", "S1213", "browsers sessions screen"),
    "lummac2": ("Lumma Stealer", "steals", "S1213", "browsers sessions screen"),
    "lummastealer": ("Lumma Stealer", "steals", "S1213", "browsers sessions screen"),
    "marsstealer": ("Mars Stealer", "steals", "win.mars_stealer", ""),
    "masslogger": ("MASS Logger", "steals", "win.masslogger", ""),
    "meduza": ("Meduza Stealer", "steals", "win.meduza", ""),
    "meduzastealer": ("Meduza Stealer", "steals", "win.meduza", ""),
    "meterpreter": ("Meterpreter", "controls", "win.meterpreter", ""),
    "mirai": ("Mirai", "controls", "elf.mirai", ""),
    "mysticstealer": ("Mystic Stealer", "steals", "win.mystic_stealer", ""),
    "nanocore": ("NanoCore", "controls", "S0336", "keyboard webcam microphone"),
    "netwire": ("NETWIRE", "controls", "S0198", "browsers programs keyboard screen"),
    "njrat": ("njRAT", "controls", "S0385", "browsers keyboard screen webcam files"),
    "orcus": ("Orcus RAT", "controls", "win.orcus_rat", ""),
    "orcusrat": ("Orcus RAT", "controls", "win.orcus_rat", ""),
    "phemedrone": ("Phemedrone Stealer", "steals", "win.phemedrone_stealer", ""),
    "phobos": ("Phobos", "destroys", "win.phobos", ""),
    "pikabot": ("Pikabot", "controls", "S1145", ""),
    "poseidonstealer": ("Poseidon Stealer", "steals", "osx.poseidonstealer", ""),
    "privateloader": ("PrivateLoader", "brings", "win.privateloader", ""),
    "pxastealer": ("PXA Stealer", "steals", "py.pxa_stealer", ""),
    "qakbot": ("QakBot", "steals", "S0650", "browsers sessions keyboard mails files"),
    "qbot": ("QakBot", "steals", "S0650", "browsers sessions keyboard mails files"),
    "qilin": ("Qilin", "destroys", "S1242", ""),
    "quasar": ("QuasarRAT", "controls", "S0262", "browsers programs keyboard webcam files"),
    "quasarrat": ("QuasarRAT", "controls", "S0262", "browsers programs keyboard webcam files"),
    "raccoon": ("Raccoon Stealer", "steals", "S1148", "browsers sessions screen files"),
    "raccoonstealer": ("Raccoon Stealer", "steals", "S1148", "browsers sessions screen files"),
    "ramnit": ("Ramnit", "steals", "win.ramnit", ""),
    "redline": ("RedLine Stealer", "steals", "S1240", "browsers sessions programs screen files"),
    "redlinestealer": ("RedLine Stealer", "steals", "S1240", "browsers sessions programs screen files"),
    "remcos": ("Remcos", "controls", "S0332", "keyboard screen clipboard webcam microphone"),
    "remcosrat": ("Remcos", "controls", "S0332", "keyboard screen clipboard webcam microphone"),
    "remus": ("Remus", "steals", "win.remus", ""),
    "remusstealer": ("Remus", "steals", "win.remus", ""),
    "revengerat": ("Revenge RAT", "controls", "S0379", "keyboard screen webcam microphone"),
    "rhadamanthys": ("Rhadamanthys", "steals", "win.rhadamanthys", ""),
    "risepro": ("RisePro", "steals", "win.risepro", ""),
    "ryuk": ("Ryuk", "destroys", "S0446", ""),
    "skuld": ("Skuld", "steals", "win.skuld", ""),
    "sliver": ("Sliver", "controls", "S0633", "screen"),
    "smokeloader": ("Smoke Loader", "brings", "S0226", "browsers programs mails"),
    "snakekeylogger": ("404 Keylogger", "steals", "win.404keylogger", ""),
    "socgholish": ("SocGholish", "brings", "S1124", ""),
    "spynote": ("SpyNote", "controls", "apk.spynote", ""),
    "stealc": ("Stealc", "steals", "win.stealc", ""),
    "stopcrypt": ("STOP/Djvu", "destroys", "win.stop", ""),
    "stormkitty": ("StormKittyRAT", "steals", "win.stormkitty_rat", ""),
    "strelastealer": ("StrelaStealer", "steals", "S1183", "programs"),
    "trickbot": ("TrickBot", "steals", "S0266", "browsers programs files"),
    "valley": ("ValleyRAT", "controls", "win.valley_rat", ""),
    "valleyrat": ("ValleyRAT", "controls", "win.valley_rat", ""),
    "venomrat": ("Venom RAT", "controls", "win.venom", ""),
    "vidar": ("Vidar", "steals", "S9050", "browsers sessions programs files"),
    "vipkeylogger": ("VIP Keylogger", "steals", "win.vipkeylogger", ""),
    "wannacry": ("WannaCry", "destroys", "S0366", ""),
    "wannacryptor": ("WannaCry", "destroys", "S0366", ""),
    "warzone": ("WarzoneRAT", "controls", "S0670", "browsers keyboard webcam files"),
    "warzonerat": ("WarzoneRAT", "controls", "S0670", "browsers keyboard webcam files"),
    "whitesnake": ("WhiteSnake Stealer", "steals", "win.whitesnake", ""),
    "winos": ("Winos", "controls", "win.winos", ""),
    "xloader": ("Formbook (XLoader)", "steals", "S1207", "browsers sessions programs keyboard screen clipboard"),
    "xmrig": ("XMRig", "mines", "win.xmrig", ""),
    "xmrigminer": ("XMRig", "mines", "win.xmrig", ""),
    "xworm": ("XWorm", "controls", "win.xworm", ""),
}  # fmt: skip
_TAKES = {
    "browsers": ("the passwords saved in the browsers", "les mots de passe enregistrés dans les navigateurs"),
    "sessions": ("the open sessions (cookies), which open an account without its password", "les sessions ouvertes (cookies), qui ouvrent un compte sans son mot de passe"),
    "programs": ("the passwords kept by other programs", "les mots de passe gardés par d'autres programmes"),
    "keyboard": ("what is typed on the keyboard", "ce qui est tapé au clavier"),
    "screen": ("pictures of the screen", "des captures de l'écran"),
    "clipboard": ("what is copied", "ce qui est copié"),
    "mails": ("the mails", "les mails"),
    "webcam": ("the webcam", "la webcam"),
    "microphone": ("the microphone", "le micro"),
    "files": ("files of the PC", "des fichiers du PC"),
}  # fmt: skip


@dataclass(frozen=True)
class Family:
    name: str
    harm: str
    link: str
    takes: tuple[str, ...]

    def taken(self, lang: str) -> list[str]:
        return [_TAKES[one][lang == "fr"] for one in self.takes]


def family(word: str) -> Family | None:
    """The malware that has this name, or nothing. `word`: one word, as an engine writes it."""
    told = _KNOWN.get(word.lower())
    if not told:
        return None
    name, harm, id, takes = told
    place = (
        f"https://attack.mitre.org/software/{id}/"
        if id[1:].isdigit()
        else f"https://malpedia.caad.fkie.fraunhofer.de/details/{id}"
    )
    return Family(name, harm, place, tuple(takes.split()))


def named(text: str) -> Family | None:
    """The first known malware that a text names: "SIGNATURE_BASE_Lumma_Stealer", "win.agent_tesla", "Agent Tesla"."""
    import re

    words = re.findall(r"[a-z0-9]+", text.lower())
    for size in (2, 1):  # "agent tesla" before "agent"
        for start in range(len(words) - size + 1):
            found = family("".join(words[start : start + size]))
            if found:
                return found
    return None
