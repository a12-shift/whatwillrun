"""What people see: a page that follows the route while it advances, and a short text for Claude."""

from __future__ import annotations

import html
import re
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .case import STAGES, Case, tidy

_STAGES = {
    "identify": ("Identify", "Identifier"), "open": ("Open", "Ouvrir"), "known": ("Already known?", "Déjà connu ?"),
    "read": ("Read inside", "Lire dedans"), "origin": ("Where it comes from", "D'où ça vient"), "judge": ("Judge", "Juger"),
    "computer": ("This computer", "Cet ordinateur"), "install": ("Analysis tools", "Outils d'analyse"),
    "sources": ("Sources", "Sources"), "ready": ("First try", "Premier essai"),
}  # fmt: skip
ANSWERS = {
    "stop": ("Do not run it", "Ne le lancez pas", "STOP", "STOP"),
    "check": ("Not proven safe", "Rien ne prouve qu'il est sûr", "CHECK FIRST", "À VÉRIFIER"),
    "nothing_found": ("Nothing was found", "Rien n'a été trouvé", "NOTHING FOUND", "RIEN TROUVÉ"),
    "ready": ("Ready to check", "Prête à vérifier", "READY", "PRÊTE"),
    "incomplete": ("Something is missing", "Il manque quelque chose", "INCOMPLETE", "INCOMPLÈTE"),
}
_WEIGHTS = (
    ("proof", "Proof", "Preuve"),
    ("serious", "Serious", "Sérieux"),
    ("note", "Good to know", "Bon à savoir"),
)
_STATES = {
    "waiting": ("waiting", "en attente"), "running": ("in progress", "en cours"), "skipped": ("not done", "pas fait"),
    "failed": ("no answer", "sans réponse"), "yours": ("waiting", "en attente"), "done": ("done", "fait"),
}  # fmt: skip
# What each step tells to somebody else. An empty name: the sources written in the step.
_PRINTS, _PROGRAM = ("fingerprints", "des empreintes"), ("the name of the program", "le nom du programme")
_PROJECT, _SITE = ("the name of the project", "le nom du projet"), ("the name of the site", "le nom du site")
_VISIT = ("one visit, without cookies", "une visite, sans cookies")
_SENT = {
    "cymru": ("Team Cymru", *_PRINTS), "filescan": ("Filescan.io", *_PRINTS), "virustotal": ("VirusTotal", *_PRINTS),
    "bazaar": ("MalwareBazaar", *_PRINTS), "programs": ("", *_PRINTS), "winget": ("GitHub", *_PROGRAM),
    "maker": ("GitHub", *_PROJECT), "readme": ("GitHub", *_PROJECT), "released": ("GitHub", *_PROJECT),
    "listed": ("OSV.dev", "the name of the package", "le nom du paquet"),
    "carried": ("OSV.dev, npm, PyPI", "the names of its packages", "les noms de ses paquets"),
    "copy": ("", "a normal download", "un téléchargement normal"), "filters": ("", *_SITE),
    "engines": ("VirusTotal", "the address, or only the name of its site when the link is personal",
                "l'adresse, ou seulement le nom du site quand le lien est personnel"),
    "seen": ("urlscan.io", *_SITE), "age": ("RDAP", *_SITE), "certificate": ("crt.sh", *_SITE),
    "invite": ("Discord", "the code of the invitation", "le code de l'invitation"),
    "company": ("recherche-entreprises.api.gouv.fr", "the number of the company", "le numéro de l'entreprise"),
}  # fmt: skip
_SOURCES = re.compile(r"(^|\.)(cloudflare-dns\.com|dns\.google|controld\.com|adguard-dns\.com|filescan\.io|urlscan\.io|virustotal\.com|abuse\.ch|osv\.dev|"
                      r"api\.gouv\.fr|iana\.org|tranco-list\.eu|crt\.sh)$|(^|\.)rdap\.|(^|[.-])rdap[.-]")  # fmt: skip
_TRUSTED = (
    "virustotal.com", "github.com", "osv.dev", "npmjs.com", "pypi.org", "marketplace.visualstudio.com", "open-vsx.org",
    "chromewebstore.google.com", "bazaar.abuse.ch", "filescan.io", "urlscan.io", "annuaire-entreprises.data.gouv.fr", "crt.sh",
    "lookup.icann.org", "web.archive.org", "learn.microsoft.com",
)  # fmt: skip


def _safe(link: str) -> str:
    """Only the pages of the sources can be clicked. Never an address that comes from what is being checked."""
    host = urlsplit(link).hostname or "" if link.startswith("https://") else ""
    return link if any(host == site or host.endswith(f".{site}") for site in _TRUSTED) else ""


def grouped(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The same finding in ten files is one line."""
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for number, row in enumerate(rows, 1):
        one = found.setdefault((row.get("weight", ""), row["text"]), row | {"items": [], "numbers": []})
        one["numbers"].append(number)
        if row["item"] and row["item"] not in one["items"]:
            one["items"].append(row["item"])
    return list(found.values())


# For Claude


def summary(case: Case) -> str:
    say, told = case.say, case.as_dict()
    verdict = case.verdict
    out = [
        "",
        f"{say('Rules', 'Règles')}: {verdict.answer.upper() if verdict else '?'} - {verdict.reason if verdict else ''}",
    ]
    for weight, *_ in _WEIGHTS:
        rows = [row for row in grouped(told["findings"]) if row["weight"] == weight]
        for row in rows[:14]:
            names = ", ".join(row["items"][:3]) + (
                f" (+{len(row['items']) - 3})" if len(row["items"]) > 3 else ""
            )
            out.append(f"  [{row['numbers'][0]}] {weight}/{row['family']} {names}: {row['text'][:260]}")
        if len(rows) > 14:
            out.append(f"  ... {len(rows) - 14} more {weight} in case.json")
    own = told["nature"]
    if own:
        out += ["", f"{say('Is it malware?', 'Est-ce un malware ?')} {own['said']}" + (f" ({own['why'][:200]})" if own["why"] else ""),
                f"{say('What it does to the computer', 'Ce qu’il fait au PC')}: " + " · ".join(one["text"] for one in own["effects"]),
                f"{own['warning']}.", ""]  # fmt: skip
    first = len(told["findings"]) + 1
    out += [f"  [{first + place}] gap: {gap['text'][:260]}" for place, gap in enumerate(told["gaps"][:12])]
    left = [step for step in case.steps if step.state in ("yours", "running", "waiting")]
    if left:
        out += ["", say("Steps for Claude:", "Étapes pour Claude :")]
        out += [f"  {step.id}: {step.title}" for step in left]
    reading = case.folder / "evidence" / "to-read.txt"
    if reading.is_file() and reading.stat().st_size:
        out.append(f"{say('Places to read', 'Passages à lire')}: {reading}")
    out += [
        f"{say('Evidence', 'Preuves')}: {case.folder / 'evidence'}",
        f"{say('Report', 'Rapport')}: {case.folder / 'report.html'}",
    ]
    return "\n".join(out)


# For people


def page(case: Case) -> str:
    told, french = case.as_dict(), case.lang == "fr"

    def say(english: str, french_words: str) -> str:
        return french_words if french else english

    steps = [step | {"tone": case.color(one)} for step, one in zip(told["steps"], case.steps, strict=True)]
    finished = bool(told["finished"])
    machine = [step for step in steps if step["state"] in ("waiting", "running")]
    over = [step for step in steps if step["state"] in ("done", "skipped", "failed")]
    done = sum(step["state"] == "done" for step in steps)
    main = next(iter(told["items"]), {})
    facts = [str(told["kind"] and _kind(told["kind"], case.lang))]
    if main.get("size"):
        facts.append(_size(main["size"], case.lang))
    facts.append(
        datetime.fromtimestamp(told["started"]).strftime("%d/%m/%Y %H:%M" if french else "%Y-%m-%d %H:%M")
    )
    if finished:
        facts.append(_time(told["finished"] - told["started"], french))

    body = [
        f'<header><p class="mark">whatwillrun</p><h1>{_e(told["name"])}</h1><p class="facts">{" · ".join(_e(fact) for fact in facts if fact)}</p>'
    ]
    if main.get("sha256"):
        body.append(f'<p class="print">SHA-256 {_e(main["sha256"])}</p>')
    body.append("</header>")
    body.append(_answer(told, say, bool(machine), len(over), len(steps), done))
    body.append(_nature(told, say))
    body.append(f'<section class="route"><h2>{say("The route", "La route")}</h2><ol>')
    for stage in STAGES:
        rows = [step for step in steps if step["stage"] == stage]
        if rows:
            body.append(
                f'<li class="stage {_stage(rows)}"><h3>{_STAGES[stage][french]}</h3><ul>{"".join(_step(step, french) for step in rows)}</ul></li>'
            )
    body.append("</ol></section>")
    body.append(_findings(told, say, french))
    body.append(_files(told, say))
    if told["kind"] != "setup":
        body.append(_out(steps, _visits(told["visited"]), say, french))
    refresh = "" if finished else '<meta http-equiv="refresh" content="2">'
    return (
        f'<!doctype html>\n<html lang="{case.lang}"><head><meta charset="utf-8">{refresh}'
        '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer">'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>{_e(told['name'])} · whatwillrun</title><style>{_STYLE}</style></head><body><main>{''.join(body)}</main></body></html>\n"
    )


def _answer(told: dict[str, Any], say: Any, moving: bool, over: int, total: int, done: int) -> str:
    share = round(100 * over / total) if total else 0
    bar = f'<div class="bar" role="progressbar" aria-valuenow="{share}" aria-valuemin="0" aria-valuemax="100"><i style="width:{share}%"></i></div>'
    verdict = told["verdict"]
    if moving or not verdict:
        now = [step for step in told["steps"] if step["state"] == "running"]
        doing = now[0]["title"] if now else say("Starting", "Démarrage")
        return (f'<section class="answer moving"><p class="label">{say("In progress", "En cours")} · {over}/{total}</p>'
                f'<p class="phrase">{_e(doing)}</p>{bar}</section>')  # fmt: skip
    english, french, label, etiquette = ANSWERS[verdict["answer"]]
    waiting = (
        ""
        if verdict["by"] == "claude"
        else (
            f'<p class="small">{say("Answer so far: Claude still checks, then concludes.", "Réponse provisoire : Claude vérifie encore, puis conclut.")}</p>{bar}'
        )
    )
    advice = f'<p class="advice">{_e(verdict["advice"])}</p>' if verdict["advice"] else ""
    count = tidy(
        say(f"{done} check(s) done out of {total}", f"{done} contrôle(s) fait(s) sur {total}"), told["lang"]
    )
    # Nothing is green before the end: a first "nothing found" is not an answer yet.
    over = " over" if verdict["by"] == "claude" or verdict["answer"] == "ready" else ""
    return (f'<section class="answer {verdict["answer"]}{over}"><p class="label">{say(label, etiquette)}</p><p class="phrase">{say(english, french)}</p>'
            f'<p class="reason">{_e(verdict["reason"])}</p>{advice}<p class="small">{count}</p>{waiting}</section>')  # fmt: skip


def _nature(told: dict[str, Any], say: Any) -> str:
    """A cheat, a spoofer or a driver loader gets two answers: is it malware, and what does it do to the computer?"""
    own = told["nature"]
    if not own:
        return ""
    why = f'<p class="where">{_e(own["why"])}</p>' if own["why"] else ""
    rows = "".join(
        f'<li><p>{_e(one["text"])}</p><p class="where">{_e(" · ".join(one["seen"]))}</p></li>'
        for one in own["effects"]
    )
    return (f'<section class="nature"><div class="{own["malware"]}"><h2>{say("Is it malware?", "Est-ce un malware ?")}</h2><p class="said">{_e(own["said"][0].upper() + own["said"][1:])}</p>{why}</div>'
            f'<div><h2>{say("What it does to the computer", "Ce qu’il fait au PC")}</h2><ul>{rows}</ul><p class="warning">{_e(own["warning"])}.</p></div></section>')  # fmt: skip


def _stage(rows: list[dict[str, Any]]) -> str:
    if any(row["state"] == "running" for row in rows):
        return "now"
    return "ahead" if all(row["state"] in ("waiting", "yours") for row in rows) else "past"


def _step(step: dict[str, Any], french: bool) -> str:
    state, tone = step["state"], step["tone"]
    look = tone if state == "done" else state
    said = _STATES[state][french]
    claude = step["by"] == "Claude"
    if claude and state != "done":
        said = f"{'Vérification par Claude :' if french else 'Check by Claude:'} {said}"
    result = _e(step["result"]) or (f'<span class="quiet">{said}</span>' if state != "done" else "")
    link = _safe(step["link"])
    who = f"{'Source :' if french else 'Source:'} {step['by']}" if step["by"] else ""
    if claude:
        who = ("Vérifié par Claude" if french else "Checked by Claude") if state == "done" else ""
    tool = (
        f'<a href="{_e(link)}" rel="noreferrer noopener" target="_blank">{_e(who)}</a>' if link else _e(who)
    )
    seconds = _time(step["seconds"], french) if step["seconds"] >= 0.05 else ""
    return (f'<li class="step {look}"><span class="dot" role="img" aria-label="{said}"></span><div><p class="ask">{_e(step["title"])}</p>'
            f'<p class="got">{result}</p></div><p class="by">{tool}<span>{seconds}</span></p></li>')  # fmt: skip


def _findings(told: dict[str, Any], say: Any, french: bool) -> str:
    out = []
    for weight, *names in _WEIGHTS:
        rows = [
            row
            for row in grouped(told["findings"])
            if row["weight"] == weight and not (told["nature"] and row["nature"])
        ]
        if not rows:
            continue
        lines = []
        for row in rows:
            where = ", ".join(row["items"][:4]) + (
                f" +{len(row['items']) - 4}" if len(row["items"]) > 4 else ""
            )
            source = (
                f' <a href="{_e(_safe(row["link"]))}" rel="noreferrer noopener" target="_blank">{say("source", "source")}</a>'
                if _safe(row.get("link", ""))
                else ""
            )
            why = (
                f'<p class="why">{say("Read by Claude: ", "Lu par Claude : ")}{_e(row["explained"])}</p>'
                if row.get("explained")
                else ""
            )
            lines.append(f'<li><p>{_e(row["text"])}{source}</p><p class="where">{_e(where)}</p>{why}</li>')
        block = f"<ul>{''.join(lines)}</ul>"
        title = f"{names[french]} <span>{len(rows)}</span>"
        out.append(
            f'<details class="{weight}"{"" if weight == "note" else " open"}><summary>{title}</summary>{block}</details>'
        )
    if told["gaps"]:
        rows = "".join(f"<li><p>{_e(gap['text'])}</p>" + (f'<p class="why">{say("Read by Claude: ", "Lu par Claude : ")}{_e(gap["explained"])}</p>' if gap.get("explained") else "") + "</li>"
                       for gap in told["gaps"][:40])  # fmt: skip
        out.append(
            f'<details class="gap" open><summary>{say("Could not be checked", "N’a pas pu être vérifié")} <span>{len(told["gaps"])}</span></summary><ul>{rows}</ul></details>'
        )
    return (
        f'<section class="found"><h2>{say("What came out", "Ce qui est ressorti")}</h2>{"".join(out)}</section>'
        if out
        else ""
    )


def _files(told: dict[str, Any], say: Any) -> str:
    items = told["items"]
    if len(items) < 2:
        return ""
    worst: dict[str, str] = {}
    for row in told["findings"]:
        if row["weight"] == "proof" or (row["weight"] == "serious" and worst.get(row["item"]) != "proof"):
            worst[row["item"]] = row["weight"]
    rows = []
    for item in items[:300]:
        flag = worst.get(item["name"], "")
        note = item["vouched"] and say("recognised", "reconnu")
        rows.append(f'<li class="{flag}" style="--d:{min(int(item["depth"]), 6)}"><span class="name">{_e(item["name"])}</span>'
                    f'<span class="kind">{_e(_kind(item["kind"], told["lang"]))}</span><span class="size">{_size(item["size"], told["lang"]) if item["size"] else ""}</span>'
                    f'<span class="ok">{_e(note)}</span></li>')  # fmt: skip
    more = (
        f'<p class="small">{say("and", "et")} {len(items) - 300} {say("more", "de plus")}</p>'
        if len(items) > 300
        else ""
    )
    return (f'<section class="files"><details{"" if len(items) > 25 else " open"}><summary><h2>{say("Files met on the way", "Fichiers rencontrés")}</h2> <span>{len(items)}</span></summary>'
            f'<ul>{"".join(rows)}</ul>{more}</details></section>')  # fmt: skip


def _visits(hosts: list[str]) -> list[str]:
    """The sites of the target. The sources have their own lines, and the lists are the same for everybody."""
    return [host for host in hosts if not _SOURCES.search(host)][:40]


def _out(steps: list[dict[str, Any]], visited: list[str], say: Any, french: bool) -> str:
    told: dict[str, list[str]] = {}
    for step in steps:
        if step["id"] in _SENT and step["state"] in ("done", "failed"):
            name, *what = _SENT[step["id"]]
            who = name or step["by"]
            if what[french] not in told.setdefault(who, []):
                told[who].append(what[french])
    for host in visited:
        told.setdefault(host, []).append(_VISIT[french])
    rows = "".join(f"<li><b>{_e(who)}</b> {_e(', '.join(what))}</li>" for who, what in told.items())
    sent = f"<ul>{rows}</ul>" if rows else f"<p>{say('Nothing.', 'Rien.')}</p>"
    return (f'<section class="sent"><h2>{say("What left this computer", "Ce qui a quitté cet ordinateur")}</h2>{sent}'
            f'<p class="small">{say("No file was sent, and nothing of what was checked was run.", "Aucun fichier n’a été envoyé, et rien de ce qui a été vérifié n’a été lancé.")}</p></section>')  # fmt: skip


def _kind(kind: str, lang: str) -> str:
    from .rules import kind_name

    own = {"setup": ("first route", "route de départ"), "folder": ("folder", "dossier"), "repository": ("GitHub repository", "dépôt GitHub"), "package": ("package", "paquet"),
           "url": ("link", "lien"), "command": ("command", "commande"), "font": ("font", "police"), "database": ("database", "base de données")}  # fmt: skip
    return own[kind][lang == "fr"] if kind in own else kind_name(kind, lang)


def _size(number: float, lang: str) -> str:
    from .rules import size

    return size(number, lang)


def _time(seconds: float, french: bool) -> str:
    if seconds >= 60:
        return f"{int(seconds // 60)} min {int(seconds % 60):02d} s"
    text = f"{seconds:.1f} s" if seconds < 10 else f"{seconds:.0f} s"
    return text.replace(".", ",") if french else text


def _e(text: object) -> str:
    """Characters that turn a text around are shown, not obeyed."""
    shown = re.sub(
        "[\u202a-\u202e\u2066-\u2069\u200e\u200f]", lambda one: f"[U+{ord(one[0]):04X}]", str(text or "")
    )
    return html.escape(shown)


_STYLE = (Path(__file__).resolve().parent / "report.css").read_text("utf-8")
