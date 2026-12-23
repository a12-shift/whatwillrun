"""Tools that are risky by nature. "Is it malware?" and "what does it do, even so?" are two answers.

An activator, a driver loader, a cheat or an app that lends the connection can be free of any theft, and still open
the heart of Windows or cost an account. The first answer never hides the second, and nothing sets the second aside:
neither Claude, nor a lesson, nor the person.

Words are not acts. A filter, a translation or a list of rules holds the same words as the tool that it speaks of.
Claude can say so after reading the place (`only_words`): the label goes away, the answer stays the same.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from .case import NOTE

if TYPE_CHECKING:
    from .case import Case, Finding, Gap

# What makes a tool risky by nature. An installer may cut an antivirus: it is none of them.
FAMILIES = ("identity", "mapper", "game", "licence", "accounts", "connection")
ONLY_WORDS = "words"  # the family of the words that Claude read, and that are there for another reason

EFFECTS = {
    "driver": ("It loads a driver, which has every right on Windows", "Il charge un pilote, qui a tous les droits sur Windows"),
    "antivirus": ("It switches the antivirus off, or makes it look away", "Il coupe l'antivirus, ou lui fait détourner les yeux"),
    "protections": ("It cuts protections of Windows", "Il coupe des protections de Windows"),
    "boot": ("It asks to cut Secure Boot, the TPM or the memory integrity", "Il demande de couper Secure Boot, le TPM ou l'intégrité de la mémoire"),
    "identity": ("It changes what identifies the PC (serial numbers, Windows identifiers, network address)",
                 "Il change ce qui identifie le PC (numéros de série, identifiants de Windows, adresse réseau)"),
    "game": ("It cheats in a game, or gets around its anti-cheat", "Il triche dans un jeu, ou contourne son anti-triche"),
    "licence": ("It gets around a licence or an activation", "Il contourne une licence ou une activation"),
    "accounts": ("It uses your accounts in a way that the service forbids", "Il se sert de vos comptes d'une façon que le service interdit"),
    "connection": ("It lends your connection, or the power of the PC, to other people", "Il prête votre connexion, ou la puissance du PC, à d'autres"),
}  # fmt: skip
_TO_CONFIRM = (" (its words say so, to be confirmed)", " (ses mots le disent, à confirmer)")
_PLAYERS = ("Not recommended: unfair to the others, risk of a ban, and a PC that is less stable or less protected",
            "Déconseillé : pas éthique, risque de bannissement, PC instable ou moins protégé")  # fmt: skip
_COMPUTER = ("Not recommended: the PC can become less stable or less protected",
             "Déconseillé : le PC peut devenir instable ou moins protégé")  # fmt: skip
_OTHERS = {
    "accounts": ("Not recommended: the service can close your account", "Déconseillé : le service peut fermer votre compte"),
    "licence": ("Not recommended: malware often hides in such tools, no updates, and often against the law",
                "Déconseillé : cachette fréquente de malwares, pas de mises à jour, souvent illégal"),
    "connection": ("Not recommended: strangers act through your connection, under your name",
                   "Déconseillé : des inconnus passent par votre connexion, en votre nom"),
}  # fmt: skip
# What a project says of itself, in its name, its description and the first lines of its README.
_SAYS = (
    ("identity", "identity", r"\b(hwid|hardware id|serial|smbios|mac)\b.{0,20}\b(spoof|chang|unban)\w*|\b(hwid|pc|perm\w*|temp\w*|woofer)[ -]?spoofer\b|\bspoofer for\b"),
    ("mapper", "driver", r"\bkdmapper\b|\b(driver|manual) mapper\b|\bmaps? (an )?unsigned drivers?\b|\bvulnerable driver (exploit|loader)"),
    ("game", "game", r"\b(aim|trigger)[ -]?bot\b|\bwall[ -]?hacks?\b|\b(external|internal|undetected|game|free|private) (cheat|hack)s?\b"
                     r"|\b(cheat|hack)(s|ing)? (for|menu|loader|client)\b|\b(bypass\w*|emulat\w*) .{0,20}(anti[ -]?cheat|battl?eye|easy ?anti|\beac\b|vanguard)"),
)  # fmt: skip
_AGAINST = re.compile(
    r"(?i)\b(detect|prevent|block|report|catch|stop|fight)(s|ing|ion)?\b.{0,40}\b(cheat|hack|aim|wall|spoof)"
    r"|\bcheat ?sheets?\b|\blife ?hacks?\b|\banti[ -]?cheat (for|plugin|system|engine|solution)"
)


def says(text: str) -> tuple[str, str, str]:
    """What a project calls itself: the family, the effect and the words. Empty when it fights cheats, or is none."""
    for line in text.splitlines():
        line = re.sub(r"[*_`#>\[\]]", " ", line)
        if _AGAINST.search(line):
            continue
        for family, nature, pattern in _SAYS:
            match = re.search(f"(?i){pattern}", line)
            if match:
                return family, nature, re.sub(r"\s+", " ", line).strip()[:140]
    return "", "", ""


def established(case: Case) -> bool:
    return any(one.family in FAMILIES and one.weight != NOTE for one in case.findings)


def kept(case: Case, row: Finding | Gap) -> bool:
    """What no explanation sets aside: "it is normal for a cheat" is true, and changes nothing."""
    if getattr(row, "family", "") == ONLY_WORDS:
        return True
    read = any(one.family == ONLY_WORDS and one.weight != NOTE for one in case.findings)
    return (established(case) or read) and (
        bool(getattr(row, "nature", "")) or bool(getattr(row, "unread", False))
    )


def only_words(row: Finding | Gap, why: str) -> bool:
    """These words are there for another reason. What the thing is called changes, what is answered does not.

    Refused for an act, for what the project says of itself and for what Claude found.
    """
    if not (getattr(row, "words", False) and getattr(row, "nature", "")):
        return False
    row.nature, row.family, row.explained = "", ONLY_WORDS, why  # type: ignore[union-attr]
    return True


def stands(case: Case, row: Finding | Gap) -> bool:
    return not row.explained or kept(case, row)


def look(case: Case) -> dict[str, Any] | None:
    """The two answers, or nothing for an ordinary target."""
    own = [one for one in case.findings if one.nature]
    if not any(one.weight != NOTE for one in own):
        return None
    from . import behaviour

    french, answer = case.lang == "fr", behaviour.judge(case) or {}
    effects = []
    for id, words in EFFECTS.items():
        seen = [one for one in own if one.nature == id]
        if seen:
            text = words[french] + (_TO_CONFIRM[french] if all(one.words for one in seen) else "")
            effects.append(
                {"id": id, "text": text, "seen": list(dict.fromkeys(one.text for one in seen))[:4]}
            )
    heavy = {one.family for one in own if one.weight != NOTE}
    warning = (
        _PLAYERS
        if heavy & {"identity", "game"}
        else next((words for id, words in _OTHERS.items() if id in heavy), _COMPUTER)
    )
    return {
        "malware": answer["state"], "said": answer["said"], "why": answer["why"], "effects": effects, "warning": warning[french],
    }  # fmt: skip
