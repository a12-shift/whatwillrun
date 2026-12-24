"""What people see: a page that follows the route while it advances, and a short text for Claude."""

from __future__ import annotations

import base64
import hashlib
import html
import re
from datetime import datetime
from functools import cache
from pathlib import Path
from typing import Any

from .case import STAGES, Case, tidy

_STAGES = {
    "identify": ("Identify", "Identifier"), "open": ("Open", "Ouvrir"), "known": ("Already known?", "Déjà connu ?"),
    "read": ("Read inside", "Lire dedans"), "origin": ("Where it comes from", "D'où ça vient"), "judge": ("Judge", "Juger"),
    "computer": ("This computer", "Cet ordinateur"), "install": ("Analysis tools", "Outils d'analyse"),
    "sources": ("Sources", "Sources"), "ready": ("First try", "Premier essai"),
}  # fmt: skip
ANSWERS = {
    "stop": ("It harms the person who runs it", "Il fait du mal à celui qui le lance", "STOP", "STOP"),
    "check": (
        "Do not run it yet: something is still open",
        "Ne le lancez pas encore : il reste une question",
        "CHECK FIRST",
        "À VÉRIFIER",
    ),
    "nothing_found": ("Nothing was found", "Rien n'a été trouvé", "NOTHING FOUND", "RIEN TROUVÉ"),
    "ready": ("Ready to check", "Prête à vérifier", "READY", "PRÊTE"),
    "incomplete": ("Something is missing", "Il manque quelque chose", "INCOMPLETE", "INCOMPLÈTE"),
}
_WEIGHTS = (
    ("proof", "Proof", "Preuve"),
    ("serious", "Serious", "Sérieux"),
    ("note", "Good to know, without any weight", "Bon à savoir, sans que cela pèse"),
)
# The sign beside each harm, with its color. It always says the same thing as the words.
_SIGNS = {
    "yes": "bad",
    "maybe": "odd",
    "unread": "unable",
    "able": "plain",
    "partly": "plain",
    "signed": "skipped",
    "apart": "plain",
    "beyond": "odd",
    "usual": "plain",
    "no": "good",
}
_HOW = {
    "sandbox": ("In a sandbox", "Dans un bac à sable"),
    "claude": ("Read by Claude", "Lu par Claude"),
    "code": ("In the file", "Dans le fichier"),
}
_STATES = {
    "waiting": ("waiting", "en attente"), "running": ("in progress", "en cours"), "skipped": ("not done", "pas fait"),
    "failed": ("no answer", "sans réponse"), "yours": ("waiting", "en attente"), "done": ("done", "fait"), "unable": ("could not look", "pas pu regarder"),
}  # fmt: skip
# What each step tells to somebody else. An empty name: the sources written in the step.
_PRINTS, _PROGRAM = ("fingerprints", "des empreintes"), ("the name of the program", "le nom du programme")
_PROJECT, _SITE = ("the name of the project", "le nom du projet"), ("the name of the site", "le nom du site")
_VISIT = ("one visit, without cookies", "une visite, sans cookies")
_SENT = {
    "cymru": ("Team Cymru", *_PRINTS), "filescan": ("Filescan.io", *_PRINTS), "virustotal": ("VirusTotal", *_PRINTS),
    "observed": ("VirusTotal", *_PRINTS), "bazaar": ("MalwareBazaar", *_PRINTS), "programs": ("", *_PRINTS), "winget": ("GitHub", *_PROGRAM),
    "maker": ("GitHub", *_PROJECT), "readme": ("GitHub", *_PROJECT), "released": ("GitHub", *_PROJECT),
    "listed": ("OSV.dev", "the name of the package", "le nom du paquet"),
    "carried": ("OSV.dev, npm, PyPI", "the names of its packages", "les noms de ses paquets"),
    "copy": ("", "a normal download", "un téléchargement normal"), "filters": ("", *_SITE),
    "engines": ("VirusTotal", "the address, or only the name of its site when the link is personal",
                "l'adresse, ou seulement le nom du site quand le lien est personnel"),
    "leads": ("Cloudflare, Control D, AdGuard, RDAP", "the names of the sites to which this document leads", "les noms des sites où mène ce document"),
    "seen": ("urlscan.io", *_SITE), "age": ("RDAP", *_SITE), "certificate": ("crt.sh", *_SITE),
    "invite": ("Discord", "the code of the invitation", "le code de l'invitation"),
    "company": ("recherche-entreprises.api.gouv.fr", "the number of the company", "le numéro de l'entreprise"),
}  # fmt: skip
_SOURCES = re.compile(r"(^|\.)(cloudflare-dns\.com|dns\.google|controld\.com|adguard-dns\.com|filescan\.io|urlscan\.io|virustotal\.com|abuse\.ch|osv\.dev|"
                      r"api\.gouv\.fr|iana\.org|tranco-list\.eu|crt\.sh)$|(^|\.)rdap\.|(^|[.-])rdap[.-]")  # fmt: skip
_TRUSTED = (
    "virustotal.com", "github.com", "osv.dev", "npmjs.com", "pypi.org", "marketplace.visualstudio.com", "open-vsx.org",
    "chromewebstore.google.com", "bazaar.abuse.ch", "filescan.io", "urlscan.io", "annuaire-entreprises.data.gouv.fr", "crt.sh",
    "lookup.icann.org", "web.archive.org", "learn.microsoft.com", "tria.ge", "unpac.me",
)  # fmt: skip


def _safe(link: str) -> str:
    """Only the pages of the sources can be clicked. Never an address that comes from what is being checked."""
    # A browser reads a backslash as a slash, and what stands before an @ as a name: the site would be another one.
    if not re.fullmatch(r"https://[a-z0-9.-]+(/[!-\[\]-~]*)?", link):
        return ""
    host = link.split("/")[2]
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
    own, answer = told["nature"], told["malware"]
    if answer:
        out += ["", f"{say('Is it malware?', 'Est-ce un malware ?')} {answer['said']}" + (f" ({answer['why'][:200]})" if answer["why"] else "")]  # fmt: skip
        out += [f"  {one['ask']} {one['said']}" + (f": {' / '.join(one['seen'])[:200]}" if one["seen"] else "") for one in answer["harms"]]  # fmt: skip
        if answer["context"]:
            out.append(f"  {say('Context, no proof of anything', 'Contexte, sans valeur de preuve')}: {' / '.join(answer['context'])[:300]}")  # fmt: skip
    if own:
        out += [f"{say('What it does to the computer', 'Ce qu’il fait au PC')}: " + " · ".join(one["text"] for one in own["effects"]),
                f"{own['warning']}."]  # fmt: skip
    if told["happens"]:
        out.append(say("If it is run, already known:", "Si on le lance, déjà su :"))
        out += [f"  {one['text']} ({one['how'][:120]})" for one in told["happens"][:8]]
    if answer:
        out.append("")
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


def page(case: Case, public: dict[str, str] | None = None) -> str:
    """The whole report as one page. `public`: the words that a shared one adds (publish.py)."""
    told, french = case.as_dict(), case.lang == "fr"

    def say(english: str, french_words: str) -> str:
        return french_words if french else english

    steps = [step | {"tone": case.color(one)} for step, one in zip(told["steps"], case.steps, strict=True)]
    finished = bool(told["finished"])
    machine = [step for step in steps if step["state"] in ("waiting", "running")]
    over = [step for step in steps if step["state"] in ("done", "skipped", "failed", "unable")]
    main = next(iter(told["items"]), {})
    facts = [str(told["kind"] and kind_of(told["kind"], case.lang))]
    if main.get("size"):
        facts.append(_size(main["size"], case.lang))
    when = datetime.fromtimestamp(told["started"])
    facts.append(say(f"checked on {when:%Y-%m-%d}", f"vérifié le {when:%d/%m/%Y}") + ("" if public else say(f" at {when:%H:%M}", f" à {when:%H:%M}")))  # fmt: skip
    if finished and not public:
        facts.append(say("in ", "en ") + _time(told["finished"] - told["started"], french))

    body = [
        f'<header class="head"><h1>{_e(told["name"])}</h1><p>{_e(", ".join(fact for fact in facts if fact))}</p>'
        + (f'<p class="print">SHA-256 {_e(main["sha256"])}</p>' if main.get("sha256") else "")
        + "</header>",
        _answer(
            told, say, bool(machine), len(over), len(steps), sum(step["state"] == "done" for step in steps)
        ),
    ]
    if told["verdict"] or not machine:
        body += [_malware(told, say), _happens(told, say, french), _nature(told, say), _harms(told, say)]
    body += [_route(steps, say, french), _findings(told, say, french), _files(told, say)]
    if told["kind"] != "setup" and not public:
        body.append(_out(steps, _visits(told["visited"]), say, french))
    foot = (public or {}).get("foot", "") or f'<p>{say("No file was sent, and nothing of what was checked was run.", "Aucun fichier n’a été envoyé, et rien de ce qui a été vérifié n’a été lancé.")}</p>'  # fmt: skip
    more = public or {}
    return sheet(case.lang, told["name"], more.get("first", "") + "".join(body), foot, more.get("script", ""), not finished)  # fmt: skip


def sheet(lang: str, title: str, body: str, foot: str, script: str = "", moving: bool = False) -> str:
    """One page that asks nothing to anybody. `script`: mine only, and the page refuses any other by its fingerprint."""
    allowed = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    rule = f"script-src 'sha256-{allowed}'; " if script else ""
    light, dark = ("Clair", "Sombre") if lang == "fr" else ("Light", "Dark")
    refresh = '<meta http-equiv="refresh" content="2">' if moving else ""
    if lang == "fr":  # these signs never start a line. The text to copy stays as it is
        parts = re.split(r"(<textarea.*?</textarea>)", body, flags=re.DOTALL)
        body = "".join(
            one if number % 2 else re.sub(r" (?=[?!:;»])|(?<=«) ", "\u00a0", one)
            for number, one in enumerate(parts)
        )
    mine = f"<script>{script}</script>" if script else ""
    return (
        f'<!doctype html>\n<html lang="{lang}"><head><meta charset="utf-8">{refresh}'
        '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer">'
        f"<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; {rule}style-src 'unsafe-inline'; font-src data:\">"
        f"<title>{_e(title)} · whatwillrun</title><style>{_style()}</style></head><body>"
        f'<div class="top"><span class="name">whatwillrun</span><label><input type="checkbox" id="light"><span class="dark">{light}</span><span class="lit">{dark}</span></label></div>'
        f"<main>{body}</main><footer>{foot}</footer>{mine}</body></html>\n"
    )


def _title(text: str) -> str:
    return f"<h2>{_e(text)}</h2>"


def _answer(told: dict[str, Any], say: Any, moving: bool, over: int, total: int, done: int) -> str:
    share = round(100 * over / total) if total else 0
    bar = f'<div class="bar" role="progressbar" aria-valuenow="{share}" aria-valuemin="0" aria-valuemax="100"><i style="width:{share}%"></i></div>'
    verdict = told["verdict"]
    if moving or not verdict:
        now = [step for step in told["steps"] if step["state"] == "running"]
        doing = now[0]["title"] if now else say("Starting", "Démarrage")
        return (f'<section class="answer moving"><p class="label">{say("In progress", "En cours")}, {over}/{total}</p>'
                f'<p class="phrase">{_e(doing)}</p>{bar}</section>')  # fmt: skip
    english, french, label, etiquette = ANSWERS[verdict["answer"]]
    phrase = say(english, french)
    if verdict["answer"] == "stop" and verdict.get("kind"):
        from .behaviour import HARMS

        phrase = say(*HARMS[verdict["kind"]].risk) if verdict["kind"] in HARMS else phrase
    elif verdict["answer"] == "stop" and (told["malware"] or {}).get("state") in ("none", "unsettled"):
        # An antivirus switched off and a driver without a signature: no theft is shown, and the PC is open all the same.
        phrase = say("Do not run it: it opens the PC, even if it steals nothing", "Ne le lancez pas : il ouvre le PC, même s'il ne vole rien")  # fmt: skip
    waiting = "" if verdict["by"] == "claude" or verdict["answer"] in ("ready", "incomplete") else (
        f'<p class="small">{say("Answer so far: Claude still checks, then concludes.", "Réponse provisoire : Claude vérifie encore, puis conclut.")}</p>{bar}')  # fmt: skip
    advice = f'<p class="advice">{_e(verdict["advice"])}</p>' if verdict["advice"] else ""
    # Nothing is green before the end: a first "nothing found" is not an answer yet.
    ended = " over" if verdict["by"] == "claude" or verdict["answer"] == "ready" else ""
    return (f'<section class="answer {verdict["answer"]}{ended}"><p class="label">{say(label, etiquette)}</p><p class="phrase">{_e(phrase)}</p>'
            f'<p class="reason">{_e(verdict["reason"])}</p>{advice}{waiting}</section>')  # fmt: skip


def _malware(told: dict[str, Any], say: Any) -> str:
    """The question that people ask, then the arguments of each side, and what nobody could see."""
    own = told["malware"]
    if not own:
        return ""
    risk = f'<p class="risk">{_e(own["risk"])}.</p>' if own["risk"] else ""
    columns = [(say("What points to it", "Ce qui va dans ce sens"), [(one["text"], ", ".join(filter(None, (one["item"], one["by"])))) for one in own["for"]],
                say("Nothing.", "Rien.")),
               (say("What speaks for it", "Ce qui parle pour lui"), [(one["text"], f"{one['ask']} {one['by']}") for one in own["against"]],
                say("Nothing sure.", "Rien de sûr.")),
               (say("What nobody could see", "Ce que personne n’a pu voir"), [(text, "") for text in own["unseen"]],
                say("Nothing: every step could look.", "Rien : chaque étape a pu regarder."))]  # fmt: skip
    shown = "".join(
        f"<div><h3>{title}</h3>" + ("<ul>" + "".join(f'<li><p>{_e(text)}</p>{f"""<p class="where">{_e(by)}</p>""" if by else ""}</li>' for text, by in rows) + "</ul>" if rows else f'<p class="quiet">{none}</p>') + "</div>"
        for title, rows, none in columns
    )  # fmt: skip
    context = (f'<p class="context"><b>{say("The context, which proves nothing", "Le contexte, qui ne prouve rien")}</b> {_e(". ".join(own["context"]))}.</p>'
               if own["context"] else "")  # fmt: skip
    said = own["said"][0].upper() + own["said"][1:]
    return (f'<section class="malware {own["state"]}">{_title(say("Is it malware?", "Est-ce un malware ?"))}<div class="in"><p class="said">{_e(said)}.</p>{risk}'
            f'<div class="sides">{shown}</div>{context}</div></section>')  # fmt: skip


def _happens(told: dict[str, Any], say: Any, french: bool) -> str:
    """What will happen, in the words of Claude first, then what was seen elsewhere or read in the file."""
    if told["kind"] == "setup":
        return ""
    title = {
        "url": say("If you click", "Si vous cliquez"), "command": say("If you paste it", "Si vous la collez"),
        "package": say("If you install it", "Si vous l’installez"), "repository": say("If you install it", "Si vous l’installez"),
        "folder": say("If you use it", "Si vous l’utilisez"),
    }.get(told["kind"], say("If you open it", "Si vous l’ouvrez"))  # fmt: skip
    order = {"claude": 0, "sandbox": 1, "code": 2}
    rows = "".join(f'<li><p>{_e(one["text"])}</p><p class="where"><b>{_HOW.get(one["by"], _HOW["code"])[french]}</b> {_e(one["how"])}</p></li>'
                   for one in sorted(told["happens"], key=lambda one: order.get(one["by"], 3))[:14])  # fmt: skip
    if not rows:
        seen = next((step for step in told["steps"] if step["id"] == "observed" and step["state"] in ("done", "unable")), None)  # fmt: skip
        why = (
            seen["result"] if seen else say("What was read does not tell it", "Ce qui a été lu ne le dit pas")
        )
        over = (told["verdict"] or {}).get("by") == "claude"
        first = (
            say("Nobody can say.", "Personne ne peut le dire.")
            if over
            else say("Claude has not written it yet.", "Claude ne l’a pas encore écrit.")
        )
        rows = f'<li><p>{first}</p><p class="where">{_e(why[0].upper() + why[1:])}.</p></li>'
    return f'<section class="happens">{_title(title)}<ol class="in">{rows}</ol></section>'


def _nature(told: dict[str, Any], say: Any) -> str:
    """A tool that is risky by nature costs something even when it steals nothing."""
    own = told["nature"]
    if not own:
        return ""
    rows = "".join(
        f'<li><p>{_e(one["text"])}</p><p class="where">{_e(", ".join(one["seen"]))}</p></li>'
        for one in own["effects"]
    )
    return (f'<section class="nature">{_title(say("What it does to the computer", "Ce qu’il fait au PC"))}<div class="in"><ul>{rows}</ul>'
            f'<p class="warning">{_e(own["warning"])}.</p></div></section>')  # fmt: skip


def _harms(told: dict[str, Any], say: Any) -> str:
    own = told["malware"]
    if not own or not own["harms"]:
        return ""
    rows = []
    for one in own["harms"]:
        seen = f'<p class="where">{_e(" · ".join(one["seen"]))}</p>' if one["seen"] else ""
        honest = f'<p class="where">{_e(one["honest"])}.</p>' if one.get("honest") else ""
        by = f'<p class="where">{say("Looked for by", "Cherché par")} {_e(", ".join(one["by"]))}</p>' if one["state"] == "no" and one["by"] else ""  # fmt: skip
        rows.append(f'<li class="{_SIGNS[one["state"]]}"><span class="dot"></span><div><p class="ask">{_e(one["ask"])}</p>'
                    f'<p class="got">{_e(one["said"][0].upper() + one["said"][1:])}</p>{seen}{honest}{by}</div></li>')  # fmt: skip
    return f'<section class="harms">{_title(say("What I looked for", "Ce que j’ai cherché"))}<ul class="in pair">{"".join(rows)}</ul></section>'


def _route(steps: list[dict[str, Any]], say: Any, french: bool) -> str:
    body = []
    for stage in STAGES:
        rows = [step for step in steps if step["stage"] == stage and step["state"] != "skipped"]
        if rows:
            body.append(f'<li class="stage {_stage(rows)}"><h3>{_STAGES[stage][french]}</h3><ul>{"".join(_step(step, french) for step in rows)}</ul></li>')  # fmt: skip
    aside = [step for step in steps if step["state"] == "skipped"]
    left = ""
    if aside:
        told = tidy(say(f"{len(aside)} step(s) that this check did not need", f"{len(aside)} étape(s) dont cette vérification n’avait pas besoin"), "fr" if french else "en")  # fmt: skip
        left = f'<details class="aside"><summary>{told}</summary><ul>{"".join(_step(step, french) for step in aside)}</ul></details>'
    return f'<section class="route">{_title(say("The route", "La route"))}<div class="in"><ol>{"".join(body)}</ol>{left}</div></section>'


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
    result = _e(step["result"][:1].upper() + step["result"][1:]) or (f'<span class="quiet">{said}</span>' if state != "done" else "")  # fmt: skip
    link = _safe(step["link"])
    who = f"{'Source :' if french else 'Source:'} {step['by']}" if step["by"] else ""
    if claude:
        who = ("Vérifié par Claude" if french else "Checked by Claude") if state == "done" else ""
    tool = (
        f'<a href="{_e(link)}" rel="noreferrer noopener" target="_blank">{_e(who)}</a>' if link else _e(who)
    )
    return (f'<li class="step {look}"><span class="dot" role="img" aria-label="{said}"></span><div><p class="ask">{_e(step["title"])}</p>'
            f'<p class="got">{result}</p><p class="by">{tool}</p></div></li>')  # fmt: skip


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
        title = f"{names[french]} <span>{len(rows)}</span>"
        out.append(f'<details class="{weight}"{"" if weight == "note" else " open"}><summary>{title}</summary><ul>{"".join(lines)}</ul></details>')  # fmt: skip
    if told["gaps"]:
        rows = "".join(f"<li><p>{_e(gap['text'])}</p>" + (f'<p class="why">{say("Read by Claude: ", "Lu par Claude : ")}{_e(gap["explained"])}</p>' if gap.get("explained") else "") + "</li>"
                       for gap in told["gaps"][:40])  # fmt: skip
        out.append(
            f'<details class="gap" open><summary>{say("Could not be checked", "N’a pas pu être vérifié")} <span>{len(told["gaps"])}</span></summary><ul>{rows}</ul></details>'
        )
    return f'<section class="found">{_title(say("In detail", "En détail"))}<div class="in">{"".join(out)}</div></section>' if out else ""  # fmt: skip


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
                    f'<span class="kind">{_e(kind_of(item["kind"], told["lang"]))}</span><span class="size">{_size(item["size"], told["lang"]) if item["size"] else ""}</span>'
                    f'<span class="ok">{_e(note)}</span></li>')  # fmt: skip
    more = (
        f'<p class="small">{say("and", "et")} {len(items) - 300} {say("more", "de plus")}</p>'
        if len(items) > 300
        else ""
    )
    count = tidy(say(f"{len(items)} file(s) met on the way", f"{len(items)} fichier(s) rencontré(s) en chemin"), told["lang"])  # fmt: skip
    return (f'<section class="files">{_title(say("The files", "Les fichiers"))}<div class="in"><details{"" if len(items) > 25 else " open"}><summary>{count}</summary>'
            f'<ul>{"".join(rows)}</ul>{more}</details></div></section>')  # fmt: skip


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
    return f'<section class="sent">{_title(say("What left this computer", "Ce qui a quitté ce PC"))}<div class="in">{sent}</div></section>'


def kind_of(kind: str, lang: str) -> str:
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
    return html.escape(
        re.sub(r" (?=[?!:;»])|(?<=«) ", "\u00a0", shown)
    )  # these signs never start a line in French


@cache
def _style() -> str:
    """The page holds its own style and its own font (Geist, OFL): it asks nothing to anybody, even without internet."""
    here = Path(__file__).resolve().parent
    font = base64.b64encode((here / "geist.woff2").read_bytes()).decode("ascii")
    return (here / "report.css").read_text("utf-8").replace("geist.woff2", f"data:font/woff2;base64,{font}")
