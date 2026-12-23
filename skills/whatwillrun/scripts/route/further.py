"""When a part of a program stays closed: what can still be done, and what it costs. The person decides.

Nothing is sent from here. A computer made for that can run the program and be erased afterwards, but whoever gives it the
file makes it public. So the page says it first, leads to the search by fingerprint, then to the services.
"""

from __future__ import annotations

import html
import re
from pathlib import Path
from typing import Any

from . import nature, publish
from .case import Case, write

_PROGRAMS = ("windows_program", "msi", "linux_program", "mac_program", "apk", "jar")
# Both are free with an account, and what they receive becomes public. Read on their pages on 2026-12-23.
SERVICES = (
    ("tria.ge", "https://tria.ge/submit", "https://tria.ge/s?q=sha256%3A{}", (
        "It runs the program on a Windows made for that, shows what it does, and takes out the settings of known malware: its family, the server that it obeys. "
        "What you send is public and cannot be removed.",
        "Il lance le programme sur un Windows fait pour ça, montre ce qu’il fait, et en sort les réglages des malwares connus : sa famille, le serveur auquel il obéit. "
        "Ce que vous envoyez est public et ne peut pas être retiré.")),
    ("UnpacMe", "https://www.unpac.me/", "", (
        "It gives back the program once open, which Claude can then read here. Up to 100 MB. What you send is public.",
        "Il rend le programme une fois ouvert, que Claude peut ensuite lire ici. Jusqu’à 100 Mo. Ce que vous envoyez est public.")),
)  # fmt: skip


def subject(case: Case) -> tuple[dict[str, Any], str] | None:
    """The program that stays closed, and what is known of it. None when everything could be read."""
    rows = {str(one.get("name", "")): one for one in case.items}
    numbers = {one.get("number"): one for one in case.items}
    found = []
    for gap in case.gaps:
        one = rows.get(gap.item or case.name) if gap.unread and nature.stands(case, gap) else None
        if one and (one.get("notes") or {}).get(
            "unlocked"
        ):  # what I opened: the file to speak of is the one that was given
            one = numbers.get(one.get("parent"), one) | {"unlocked": True}
        if one and one.get("kind") in _PROGRAMS and one.get("sha256"):
            found.append((one, gap.text))
    # Of a program that was opened, the last thing said is what its lock keeps: the rest is only long to read.
    return min(found, key=lambda told: not re.search(r"\d", told[1]), default=None)


def _useful(one: dict[str, Any]) -> tuple[Any, ...]:
    """UnpacMe gives back an open program: no use when it is already open here."""
    return SERVICES[:1] if one.get("unlocked") else SERVICES


def prepare(case: Case) -> Path | None:
    """Write the page. Only for an answer that is still open: after a STOP, there is nothing more to look for."""
    found = subject(case)
    if not found or publish.refused(case) or not case.verdict or case.verdict.answer != "check":
        return None
    from .report import sheet

    one, why = found
    say, name, print_ = case.say, html.escape(Path(str(one["name"])).name), str(one["sha256"])
    rows = "".join(
        f'<li><h3>{title}</h3><p>{say(*about)}</p><p><a class="go other" href="{site}" rel="noreferrer noopener" target="_blank">{say("Open", "Ouvrir")} {title}</a></p></li>'
        for title, site, _, about in _useful(one))  # fmt: skip
    search = SERVICES[0][2].format(print_)
    body = (
        f'<header class="head"><h1>{say("Go further?", "Aller plus loin ?")}</h1><p>{name}</p></header>'
        f'<section><h2>{say("What stays closed", "Ce qui reste fermé")}</h2><p>{html.escape(why)}.</p>'
        f'<p>{say("What this part does only shows once the program runs. That must not happen on your PC: another computer has to do it, one that is made for that and erased afterwards.", "Ce que fait cette partie ne se voit que quand le programme tourne. Cela ne doit pas arriver sur votre PC : c’est à un autre ordinateur de le faire, un ordinateur prévu pour ça et effacé ensuite.")}</p></section>'
        f'<section><h2>{say("First, look whether somebody already did it", "D’abord, voir si quelqu’un l’a déjà fait")}</h2>'
        f'<p>{say("Only the fingerprint of the file is told, not the file.", "Seule l’empreinte du fichier est donnée, pas le fichier.")}</p>'
        f'<p><a class="go" href="{search}" rel="noreferrer noopener" target="_blank">{say("Search it on tria.ge", "La chercher sur tria.ge")}</a></p></section>'
        f'<section><h2>{say("If nobody did, send it yourself", "Si personne ne l’a fait, l’envoyer vous-même")}</h2>'
        f'<p class="warning">{say("What you send becomes public, for everybody and for good. Never a document, never a personal file, never a program that holds your name or your licence.", "Ce que vous envoyez devient public, pour tout le monde et pour toujours. Jamais un document, jamais un fichier personnel, jamais un programme qui contient votre nom ou votre licence.")}</p>'
        f'<ul class="ways">{rows}</ul></section>'
        f'<section><h2>{say("Then", "Ensuite")}</h2><p>{say("Give Claude the address of the result, or the open program if you got it. The check goes on from there.", "Donnez à Claude l’adresse du résultat, ou le programme ouvert si vous l’avez obtenu. La vérification reprend à partir de là.")}</p>'
        f'<p>{say("If nothing bad shows up, the doubt stays: a malware can notice that it is watched, and stay quiet.", "Si rien de mauvais n’apparaît, le doute reste : un malware peut remarquer qu’on l’observe, et se taire.")}</p></section>'
    )  # fmt: skip
    place = case.folder / "further.html"
    foot = f"<p>{say('Nothing was sent from here.', 'Rien n’a été envoyé d’ici.')}</p>"
    write(place, sheet(case.lang, say("Go further", "Aller plus loin"), body, foot))
    return place


def told(case: Case) -> str:
    """For Claude, who asks the person."""
    found, say = subject(case), case.say
    if not found:
        return say("Nothing of it stays closed.", "Rien n'y reste fermé.")
    one, why = found
    return "\n".join([
        f"{say('What stays closed', 'Ce qui reste fermé')}: {why}",
        f"{say('Search by fingerprint, nothing is sent', 'Recherche par empreinte, rien n’est envoyé')}: {SERVICES[0][2].format(one['sha256'])}",
        *(f"{title}: {say(*about)} {site}" for title, site, _, about in _useful(one)),
        say("The person sends it, or not. You never do.", "C'est la personne qui l'envoie, ou pas. Jamais vous."),
    ])  # fmt: skip
