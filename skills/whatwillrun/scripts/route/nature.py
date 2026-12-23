"""Cheats, spoofers and driver loaders. "Is it malware?" and "what does it do to the computer?" are two answers.

Such a tool can be free of any theft and still open the heart of Windows, or cost an account in a game. The first
answer never hides the second, and nothing sets the second aside: neither Claude, nor a lesson, nor the person.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from .case import NOTE, PROOF, SERIOUS

if TYPE_CHECKING:
    from .case import Case, Finding, Gap

# What only a cheat, a spoofer or a driver loader does. An installer may cut an antivirus: it is none of them.
FAMILIES = ("identity", "mapper", "game")

EFFECTS = {
    "driver": ("It loads a driver, which has every right on Windows", "Il charge un pilote, qui a tous les droits sur Windows"),
    "antivirus": ("It switches the antivirus off, or makes it look away", "Il coupe l'antivirus, ou lui fait détourner les yeux"),
    "protections": ("It cuts protections of Windows", "Il coupe des protections de Windows"),
    "boot": ("It asks to cut Secure Boot, the TPM or the memory integrity", "Il demande de couper Secure Boot, le TPM ou l'intégrité de la mémoire"),
    "identity": ("It changes what identifies the PC (serial numbers, Windows identifiers, network address)",
                 "Il change ce qui identifie le PC (numéros de série, identifiants de Windows, adresse réseau)"),
    "game": ("It cheats in a game, or gets around its anti-cheat", "Il triche dans un jeu, ou contourne son anti-triche"),
}  # fmt: skip
MALWARE = {
    "found": ("yes, there is a proof", "oui, avec une preuve"),
    "signs": ("signs of it, without a proof", "des signes, sans preuve"),
    "unread": ("not settled, a part could not be read", "pas tranché, une partie n'a pas pu être lue"),
    "called": (
        "not settled, the engines report it under the name of a cheat tool",
        "pas tranché, les antivirus le signalent sous un nom d'outil de triche",
    ),
    "unsettled": ("no sign of it so far, but not settled", "aucun signe pour l'instant, mais pas tranché"),
    "none": ("no sign of it in what was read", "aucun signe dans ce qui a été lu"),
}
# Names that engines give to a cheat or to a driver loader. They tell what it is, not whether it also steals.
_CALLED = re.compile(
    r"\((game ?hack\w*|game ?cheat\w*|cheat\w*|hack ?tool\w*|kdmapper|vuln?(erable)?driver\w*|driver(load|map)\w*|\w*spoofer)\)$",
    re.IGNORECASE,
)
_NAMED = re.compile(r"\([^()]+\)$")
_PLAYERS = ("Not recommended: unfair to the others, risk of a ban, and a PC that is less stable or less protected",
            "Déconseillé : pas éthique, risque de bannissement, PC instable ou moins protégé")  # fmt: skip
_COMPUTER = ("Not recommended: the PC can become less stable or less protected",
             "Déconseillé : le PC peut devenir instable ou moins protégé")  # fmt: skip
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
    return established(case) and (bool(getattr(row, "nature", "")) or bool(getattr(row, "unread", False)))


def stands(case: Case, row: Finding | Gap) -> bool:
    return not row.explained or kept(case, row)


def look(case: Case) -> dict[str, Any] | None:
    """The two answers, or nothing for an ordinary target."""
    own = [one for one in case.findings if one.nature]
    if not any(one.weight != NOTE for one in own):
        return None
    french = case.lang == "fr"
    others = [one for one in case.findings if not one.nature and one.family != "memory" and stands(case, one)]
    called = next((one for one in others if one.family == "reputation" and _CALLED.search(one.text)), None)
    if called:  # the engines that only count say the same thing, without a name
        others = [
            one
            for one in others
            if one.family != "reputation" or (_NAMED.search(one.text) and not _CALLED.search(one.text))
        ]
    proof = next((one for one in others if one.weight == PROOF), None)
    sign = next((one for one in others if one.weight == SERIOUS), None)
    gap = min((one for one in case.gaps if stands(case, one)), key=lambda one: not one.unread, default=None)
    state = "found" if proof else "signs" if sign else "unsettled" if called or gap else "none"
    why = proof or sign or called or gap
    said = (
        "unread"
        if state == "unsettled" and gap and gap.unread
        else "called"
        if state == "unsettled" and called
        else state
    )
    effects = []
    for id, words in EFFECTS.items():
        seen = [one for one in own if one.nature == id]
        if seen:
            effects.append(
                {"id": id, "text": words[french], "seen": list(dict.fromkeys(one.text for one in seen))[:4]}
            )
    warning = (
        _PLAYERS
        if any(one.family in ("identity", "game") and one.weight != NOTE for one in own)
        else _COMPUTER
    )
    return {
        "malware": state, "said": MALWARE[said][french], "why": why.text if why else "", "effects": effects, "warning": warning[french],
    }  # fmt: skip
