"""The route of a link: where it leads, who refuses it, how old the site is, what the page asks for. Its scripts are never run."""

from __future__ import annotations

import html
import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from whatwillrun import target as reader
from whatwillrun.fetch import Fetched, Fetcher
from whatwillrun.render import to_json
from whatwillrun.sniff import script_language

from . import kinds, learning, nature, rules, sites, startup
from .case import CONTEXT, GOOD, NOTE, ODD, PLAIN, PROOF, SERIOUS, YOURS, Case, Step, ago, plain
from .commands import chain, weigh
from .files import SHOWN, FileRoute
from .sites import Address
from .sources import engines

YOUNG = 32  # days: one name in eighty of that age is dangerous, one in 1400 among the most visited (Unit 42)


# A link that promises a file: the end of its name, or the word that a site puts in its question.
_FILE = re.compile(
    r"(?i)\.(exe|msi|msix|appx|scr|bat|cmd|ps1|zip|7z|rar|iso|img|dmg|pkg|deb|rpm|apk|jar|appimage|xpi|crx|vsix|gz|xz|tgz)(/|$)"
    r"|/latest/download/?$"
)
_ASKED = re.compile(r"(?i)(^|[=&/])(dl|downloads?|get-?file|t[eé]l[eé]charg\w*)([=&/]|$)")
_WORDS = r"(?:\s+[^\s.!?|]+)"
_LOGIN = re.compile(
    rf"(?i)\b(?:log(?:ged)?|sign(?:ed)?)[\s-]?(?:in|up){_WORDS}{{0,6}}?\s+(?:to|before){_WORDS}{{0,3}}?\s+download"
    rf"|\bdownloads?\s+(?:is|are){_WORDS}{{0,5}}?\s+(?:logged|signed)[\s-]?in\b"
    rf"|\b(?:connecte[zr]?(?:-vous|-toi)?|connexion|inscri\w+(?:-vous|-toi)?){_WORDS}{{0,6}}?\s+(?:pour|avant\s+de){_WORDS}{{0,3}}?\s+t[eé]l[eé]charger"
)
_ACCOUNTS = ("Discord", "Google", "GitHub", "Steam", "Telegram", "Microsoft", "Facebook", "Apple", "Patreon")


def promises_file(url: str) -> bool:
    parts = urlsplit(url)
    path = parts.path
    return "/wiki/" not in path and bool(
        _FILE.search(path) or _ASKED.search(parts.query) or (parts.query and _ASKED.search(path))
    )


def login(text: str) -> tuple[bool, str]:
    """Whether the page asks to log in before it gives the file, and with which account."""
    asked = _LOGIN.search(text)
    return bool(asked), next((name for name in _ACCOUNTS if asked and name.lower() in asked[0].lower()), "")


class LinkRoute:
    def __init__(
        self,
        case: Case,
        password: str = "",
        quick: bool = False,
        visit: bool = False,
        web: Fetcher | None = None,
    ):
        self.case, self.password, self.quick, self.visit = case, password, quick, visit
        self.web = web or Fetcher()
        self.address = Address("")
        self.days: int | None = None
        self.place: int | None = None  # rank among the most visited sites
        self.brand = ""  # the brand that the address or the page shows, when the site is not its own
        self.file: FileRoute | None = None

    def follow(self, url: str) -> None:
        say, plan, case = self.case.say, self.case.plan, self.case
        case.kind = "url"
        first = plan(
            "address",
            "identify",
            say("What does the address really say?", "Que dit vraiment l'adresse ?"),
            "Public Suffix List",
        )
        seen = plan(
            "seen",
            "open",
            say("Has it already been examined in public?", "A-t-il déjà été examiné en public ?"),
            "urlscan.io",
        )
        page = plan("page", "open", say("Where does it lead, and what does the page ask for?", "Où mène-t-il, et que demande la page ?"),
                    say("One visit, without running anything", "Une visite, sans rien exécuter"))  # fmt: skip
        filters = plan(
            "filters",
            "known",
            say("Do the filters of the internet refuse it?", "Les filtres d'internet le refusent-ils ?"),
            ", ".join(sites.FILTERS),
        )
        lists = plan(
            "lists",
            "known",
            say("Is it on a list of scams?", "Est-il sur une liste d'arnaques ?"),
            ", ".join(one.name for one in sites.LISTS),
        )
        many = plan(
            "engines",
            "known",
            say("What do 90 security services say?", "Que disent 90 services de sécurité ?"),
            "VirusTotal",
        )
        linked = plan(
            "linked",
            "known",
            say("Which known programs name this site?", "Quels programmes connus citent ce site ?"),
            "VirusTotal",
        )
        age = plan(
            "age",
            "origin",
            say("Since when does this site exist?", "Depuis quand ce site existe-t-il ?"),
            "RDAP",
        )
        popular = plan("popular", "origin", say("Is it a much visited site?", "Est-ce un site très visité ?"),
                       say("Tranco, the list of the million most visited sites in the world", "Tranco, la liste du million de sites les plus visités au monde"))  # fmt: skip

        self._plan_claude()

        self._do(first, lambda step: self._read(step, url))
        host = self.address.host
        code = re.search(r"(?i)^https?://(?:www\.)?(?:discord\.gg|discord(?:app)?\.com/invite)/([\w-]+)", url)
        with ThreadPoolExecutor(8) as pool:
            jobs = [
                pool.submit(self._do, filters, lambda step: self._filters(step, [host])),
                pool.submit(self._do, lists, lambda step: self._lists(step, [self.address])),
                pool.submit(self._do, many, self._engines),
                pool.submit(self._do, age, self._age),
                pool.submit(self._do, popular, self._popular),
                pool.submit(self._do, seen, self._seen),
            ]
            if code:
                step = plan("invite", "open", say("Which server is it?", "Quel serveur est-ce ?"), "Discord")
                jobs.append(pool.submit(self._do, step, lambda one: self._invite(one, code[1])))
            for job in jobs:
                job.result()
        self._do(page, self._page)
        self._do(linked, self._linked)

    def _plan_claude(self) -> list[Step]:
        say, ask = self.case.say, self.case.for_claude
        return [
            ask("project", "origin", say("Is it the official address?", "Est-ce l'adresse officielle ?")),
            ask("claims", "judge", say("Is what it asks for normal?", "Ce qu'il demande est-il normal ?")),
            ask(
                "happens",
                "judge",
                say("What will happen if you click?", "Que se passera-t-il si vous cliquez ?"),
            ),
        ]

    def close(self) -> None:
        for step in self._plan_claude():
            step.state = YOURS
        self.case.contacted(self.web)
        known = bool(self.place) or (self.days or 0) >= 365
        if self.file:
            self.file.close()
            if known or self.file.vouched:
                return  # the file has its own answer, wherever it comes from
        else:
            learning.recall(self.case, (), learning.same_site(self.address, self.place != 0))
        self.case.verdict = rules.decide(self.case, [] if known else [self.address.site], [])
        self.case.save()

    def _do(self, step: Step, work: object) -> None:
        with self.case.working(step):
            work(step)  # type: ignore[operator]

    # The address

    def _read(self, step: Step, url: str) -> None:
        say = self.case.say
        self.address = told = sites.read(url)
        words = [say(f"site: {told.site}", f"site : {told.site}")]
        if told.platform:
            words = [
                say(
                    f"a page that anybody can open on {told.platform}",
                    f"une page que n'importe qui peut ouvrir sur {told.platform}",
                )
            ]
        own = "" if told.platform else sites.official(told.site)
        if own:
            words.append(say(f"it belongs to {own.capitalize()}", f"il appartient bien à {own.capitalize()}"))
        # Big brands own names that look like copies (googleapis.com): a name among the most visited is not one.
        copies = {"brand", "twin", "near"} & {what for what, _ in told.tricks}
        if copies and not told.platform and 0 < (sites.rank(self.web, told.site) or 0) <= 10_000:
            told.tricks = [trick for trick in told.tricks if trick[0] not in copies]
        for what, detail in told.tricks:
            if what == "at":
                self.case.find(
                    SERIOUS,
                    "disguise",
                    say(
                        f"What stands before the @ is a decoy: {detail}",
                        f"Ce qui est avant le @ est un leurre : {detail}",
                    ),
                    step,
                )
            elif what == "number":
                self.case.find(
                    SERIOUS,
                    "origin",
                    say("A number instead of a name", "Un numéro à la place d'un nom"),
                    step,
                )
            elif what == "short":
                words.append(
                    say(
                        "a shortened address that hides the real one",
                        "une adresse raccourcie, qui cache la vraie",
                    )
                )
            else:
                self.brand = detail
                text = {
                    "brand": (
                        f"It uses the name of {detail.capitalize()} but it is not its site",
                        f"Il porte le nom de {detail.capitalize()}, mais ce n'est pas son site",
                    ),
                    "twin": (
                        f"Letters replaced to look like {detail}",
                        f"Lettres remplacées pour ressembler à {detail}",
                    ),
                    "near": (f"One letter away from {detail}", f"À une lettre de {detail}"),
                }[what]
                self.case.find(NOTE if what == "near" else SERIOUS, "disguise", say(*text), step)
        if sites.posted(url):
            words.append(say("a file posted on Discord", "un fichier posté sur Discord"))
        elif told.private:
            words.append(say("a link made for one person", "un lien fait pour une seule personne"))
        step.result = ", ".join(words)

    # Known

    def _filters(self, step: Step, hosts: list[str]) -> None:
        say = self.case.say
        lines = []
        for host in hosts:
            told = sites.filtered(self.web, host)
            refused = [name for name, answer in told.items() if answer]
            asked = [name for name, answer in told.items() if answer is not None]
            if not asked:
                self.case.gap(
                    say(f"No filter answered for {host}", f"Aucun filtre n'a répondu pour {host}"), step
                )
                lines.append(say("no answer", "pas de réponse"))
                continue
            if refused:
                self.case.find(PROOF if len(refused) >= 2 else SERIOUS, "reputation", say(
                    f"{host} is refused as dangerous by {', '.join(refused)}", f"{host} est refusé comme dangereux par {', '.join(refused)}"), step)  # fmt: skip
                lines.append(say(f"refused by {', '.join(refused)}", f"refusé par {', '.join(refused)}"))
            else:
                lines.append(
                    say(
                        f"no: none of the {len(asked)} that answered blocks it",
                        f"non : aucun des {len(asked)} qui ont répondu ne le bloque",
                    )
                )
        if hosts and sites.exists(self.web, hosts[0]) is False:
            lines.append(say("the site no longer answers to this name", "ce nom ne mène plus nulle part"))
            self.case.gap(say("The site no longer exists", "Le site n'existe plus"), step)
        step.result = (step.result + " · " if step.result else "") + " · ".join(dict.fromkeys(lines))
        self.case.good(step)

    def _lists(self, step: Step, addresses: list[Address]) -> None:
        say = self.case.say
        silent, found = [], []
        with ThreadPoolExecutor(6) as pool:
            for told in addresses:
                for one, how in zip(
                    sites.LISTS,
                    pool.map(lambda one, a=told: sites.listed(self.web, a, one), sites.LISTS),
                    strict=True,
                ):  # type: ignore[misc]
                    if how is None:
                        silent.append(one.name)
                    elif how:
                        found.append(one.name)
                        weight = one.weight if how == "host" else SERIOUS
                        self.case.find(
                            weight,
                            "reputation",
                            say(
                                f"{told.host}: {one.told[0]} ({one.name})",
                                f"{told.host} : {one.told[1]} ({one.name})",
                            ),
                            step,
                            "",
                            one.page,
                        )
        good = len(sites.LISTS) - len(set(silent))
        step.result = (
            say(f"yes: {', '.join(found)}", f"oui : {', '.join(found)}")
            if found
            else say(
                f"no: on none of the {good} lists that I could read",
                f"non : sur aucune des {good} listes que j'ai pu lire",
            )
        )
        for name in dict.fromkeys(silent):
            self.case.gap(
                say(f"The list of {name} could not be read", f"La liste {name} n'a pas pu être lue"), step
            )
        self.case.good(step)

    def _engines(self, step: Step) -> None:
        say, told = self.case.say, self.address
        engine = engines(self.web)
        step.link = f"https://www.virustotal.com/gui/domain/{told.host}"
        if not engine.ready:
            self.case.unable(
                step,
                say("not connected: it is free, and optional", "pas connecté : c'est gratuit, et facultatif"),
            )
            return
        # A private link is never told to anybody: only the name of its site.
        whole = not told.private and urlsplit(told.url).path not in ("", "/")
        answers = [engine.site(told.host)] + ([engine.address(told.url)] if whole else [])
        found = [one for one in answers if one.state == "found"]
        if not found:
            state = answers[0].state
            if state == "unknown":
                step.result = say(
                    "no opinion: nobody has asked them about this site yet",
                    "aucun avis : personne ne les a encore interrogés sur ce site",
                )
            else:
                self.case.unable(step, say("today's questions are used up: the other steps do the work", "questions du jour épuisées : les autres étapes font le travail")
                               if state == "limited" else say("no answer", "pas de réponse"))  # fmt: skip
            return
        worst = max(found, key=lambda one: one.malicious)
        step.result = say(
            f"{worst.malicious} of {worst.engines} report it",
            f"{worst.malicious} sur {worst.engines} le signalent",
        )
        step.link = worst.link
        if worst.malicious >= 2:
            # These services often copy each other, and a new site is easily reported: a number is no proof here either.
            phish = sum("phish" in label.lower() for label in worst.labels)
            what = say(f", {phish} of them for phishing", f", dont {phish} pour hameçonnage") if phish else ""
            self.case.find(SERIOUS, "reputation", say(
                f"{worst.malicious} of {worst.engines} services report it{what}", f"{worst.malicious} services sur {worst.engines} le signalent{what}"),
                step, kind="phishes" if phish >= 3 else "", counted=True)  # fmt: skip
        elif worst.malicious:
            self.case.worsen(step, ODD)
        else:
            self.case.good(step)

    def _linked(self, step: Step) -> None:
        """A download can hide behind a login: VirusTotal may already know what the site gives.

        Anybody can write the address of a site in a malware. So it is never a proof against the site, and a
        well known one, that thousands of programs name, is not asked about. After the page: a free key allows
        four questions a minute, and the file itself comes first when the link gives it.
        """
        say, told, case = self.case.say, self.address, self.case
        if self.file:
            case.skip(step, say("the file itself is looked at", "le fichier lui-même est regardé"))
            return
        if told.platform or self.place:
            case.skip(step, say("any program can name such a well known site", "n'importe quel programme peut citer un site aussi connu"))  # fmt: skip
            return
        engine = engines(self.web)
        if not engine.personal:
            case.unable(step, say("this needs a personal key: it is free, and optional", "il faut une clé personnelle : elle est gratuite, et facultative"))  # fmt: skip
            return
        found = engine.linked(told.host)
        if found is None:
            case.unable(step, say("no answer", "pas de réponse"))
            return
        for one in found:
            if one.told.state == "detected":
                family = f", {one.told.family}" if one.told.family else ""
                case.find(SERIOUS if one.told.opinions.sure else NOTE, "reputation", say(
                    f"A program that names this site is reported by {one.told.malicious} of {one.told.engines} engines{family}",
                    f"Un programme qui cite ce site est signalé par {one.told.malicious} antivirus sur {one.told.engines}{family}"),
                    step, one.name, f"https://www.virustotal.com/gui/file/{one.sha256}", counted=True)  # fmt: skip
        if found:
            step.link = f"https://www.virustotal.com/gui/file/{found[0].sha256}"
        colon = say(": ", " : ")
        step.result = " · ".join(
            f"{one.name}{colon}{one.told.malicious}/{one.told.engines}" for one in found[:SHOWN]
        ) or say(
            "none among the programs that VirusTotal knows",
            "aucun parmi les programmes que VirusTotal connaît",
        )
        if found and not any(one.told.malicious for one in found):
            case.good(step)

    # Origin

    def _age(self, step: Step) -> None:
        say, told = self.case.say, self.address
        if told.platform:
            self.case.skip(
                step,
                say(
                    f"the age of {told.platform} says nothing of this page",
                    f"l'âge de {told.platform} ne dit rien de cette page",
                ),
            )
            return
        day, step.by = sites.created(self.web, told.site)
        if not day:
            step.result = say(
                "nobody can say: the register of its ending keeps this date for itself",
                "impossible à dire : le registre de sa terminaison ne publie pas cette date",
            )
            return
        self.days = (datetime.now(UTC).date() - day).days
        shown = f"{day:%d/%m/%Y}" if self.case.lang == "fr" else f"{day:%Y-%m-%d}"
        since = ago(self.days, self.case.lang)
        step.result = say(f"since {shown} ({since})", f"depuis le {shown} ({since})")
        if self.days < YOUNG:
            weight = SERIOUS if self.brand else NOTE
            self.case.find(
                weight,
                "origin",
                say(
                    f"This name was bought {since}",
                    f"Ce nom a été acheté {since}",
                ),
                step,
            )
        elif self.days >= 365:
            self.case.good(step)

    def _popular(self, step: Step) -> None:
        say, told = self.case.say, self.address
        if told.platform:
            self.case.skip(
                step, say("it is a page on a shared platform", "c'est une page sur une plateforme partagée")
            )
            return
        self.place = sites.rank(self.web, told.site)
        if self.place is None:
            self.case.fail(step, say("no answer", "pas de réponse"), matters=False)
        elif self.place:
            shown = f"{self.place:,}".replace(",", " ")
            step.result = say(
                f"yes: number {shown} in the world",
                f"oui : le {shown}{'er' if self.place == 1 else 'e'} au monde",
            )
            self.case.good(step)
        else:
            step.result = say("no: it is not among the million most visited sites in the world, like most small honest sites",
                              "non : il n'est pas parmi le million de sites les plus visités au monde, comme la plupart des petits sites honnêtes")  # fmt: skip

    # Open

    def _seen(self, step: Step) -> None:
        say = self.case.say
        told = sites.seen(self.web, self.address.host)
        if told is None:
            self.case.fail(step, say("no answer", "pas de réponse"), matters=False)
            return
        if not told:
            step.result = say("no: nobody has had it examined by urlscan.io. That does not say how many people have opened it",
                              "non : personne ne l'a fait examiner par urlscan.io. Cela ne dit pas combien de gens l'ont ouvert")  # fmt: skip
            return
        last = told[0]
        title = re.sub(r"\s+", " ", last.title)[:80]
        step.result = say(f"yes, on {last.when}", f"oui, le {'/'.join(reversed(last.when.split('-')))}") + (
            f" : « {title} »" if title else ""
        )
        step.link = f"https://urlscan.io/result/{last.id}/"
        self.case.keep(
            "urlscan.json", json.dumps([one.__dict__ for one in told], ensure_ascii=False, indent=1)
        )
        picture = self.web.get(f"https://urlscan.io/screenshots/{last.id}.png")
        if not picture.error and picture.data[:4] == b"\x89PNG":
            step.evidence = self.case.keep("screenshot.png", picture.data)

    def _invite(self, step: Step, code: str) -> None:
        say = self.case.say
        told = sites.invite(self.web, code)
        if told is None:
            self.case.fail(step, say("no answer", "pas de réponse"), matters=False)
        elif not told:
            step.result = say("this invitation no longer works", "cette invitation ne marche plus")
        else:
            verified = say(", verified", ", vérifié") if told["verified"] else ""
            step.result = say(f"{told['name']}, created {told['made']}, {told['members']} members{verified}",
                              f"{told['name']}, créé le {'/'.join(reversed(told['made'].split('-')))}, {told['members']} membres{verified}")  # fmt: skip

    def _page(self, step: Step) -> None:
        say, told = self.case.say, self.address
        if told.private and not self.visit and not sites.posted(told.url):
            self.case.unable(
                step,
                say(
                    "not opened: the site would know that you read the message",
                    "pas ouvert : le site saurait que vous avez lu le message",
                ),
            )
            self.case.gap(say("The page was not opened, because this link was made for one person (--visit opens it)",
                              "La page n'a pas été ouverte, car ce lien est fait pour une seule personne (--visit l'ouvre)"), step)  # fmt: skip
            return
        page = self.web.get(told.url, agent="browser")
        if page.error:
            step.result = {
                "http_404": say("the page no longer exists", "la page n'existe plus"),
                "http_403": say("the site refuses to answer me", "le site refuse de me répondre"),
                "private_address": say(
                    "this name leads to a home network, not to the internet",
                    "ce nom mène à un réseau privé, pas à internet",
                ),
                "offline": say("the site does not answer", "le site ne répond pas"),
                "bad_certificate": say(
                    "its security certificate is not valid", "son certificat de sécurité n'est pas valable"
                ),
                "no_such_site": say("this name does not exist", "ce nom n'existe pas"),
            }.get(page.error, page.error)
            self.case.gap(
                say(
                    f"The page could not be read ({step.result})",
                    f"La page n'a pas pu être lue ({step.result})",
                ),
                step,
            )
            return
        text = page.text
        # The tags are looked for in the whole text: twenty thousand empty lines can stand before them.
        script = kinds.extension(urlsplit(page.final_url).path) in kinds.SCRIPTS
        gives_file = text is None or not (
            "html" in page.content_type.lower()
            or (
                not script
                and re.search(r"(?i)<(html|head|body|script|div|a|form|title|meta|iframe|input)\b", text)
            )
        )
        self._hops(step, page, gives_file)
        if text is None or gives_file:
            self._download(step, page)
            return
        self.case.keep("page.html.txt", text)
        self._look(step, page, text)
        self._commands()

    def _hops(self, step: Step, page: Fetched, gives_file: bool) -> None:
        """A new site met on the way is asked to the filters and the lists like the first one."""
        say = self.case.say
        met = {}
        for link in [*page.hops, page.final_url]:
            there = sites.read(link)
            if there.host and there.host != self.address.host and there.site != self.address.site:
                met[there.host] = there
        if not met:
            return
        final = sites.read(page.final_url)
        step.result = say(f"leads to {final.host}", f"mène à {final.host}")
        self.case.expect(say(f"You arrive on another site: {final.host}", f"Vous arrivez sur un autre site : {final.host}"), say("seen by following the link", "vu en suivant le lien"))  # fmt: skip
        self._filters(self.case.step("filters"), list(met))  # type: ignore[arg-type]
        self._lists(self.case.step("lists"), list(met.values()))  # type: ignore[arg-type]
        for what, detail in final.tricks:
            if what in ("brand", "twin"):
                self.brand = detail
                self.case.find(SERIOUS, "disguise", say(f"It ends on {final.host}, which imitates {detail.capitalize()}",
                               f"Il finit sur {final.host}, qui imite {detail.capitalize()}"), step)  # fmt: skip
        if final.site != self.address.site and not (gives_file and self.address.site not in sites.SHORTENERS):
            self.address = final
            for id, work in (("age", self._age), ("popular", self._popular)):
                again = self.case.step(id)
                if again:
                    again.tone = PLAIN if again.tone == GOOD else again.tone
                    self._do(again, work)

    def _look(self, step: Step, page: Fetched, text: str) -> None:
        say, case = self.case.say, self.case
        told = read_page(text, page.final_url)
        said = [step.result] if step.result else []
        if told.title:
            said.append(say(f"to the page “{told.title[:80]}”", f"à la page « {told.title[:80]} »"))
        known = bool(self.place) and (self.days or 0) >= 365
        family, effect, words = nature.says(told.title)
        if family:  # an old and well known site also writes about cheats: a page is not a tool
            case.find(NOTE if known else SERIOUS, family, say(f"The page says it itself: {words}", f"La page le dit elle-même : {words}"), step, nature=effect)  # fmt: skip
        shown = told.brand if told.brand and told.brand != sites.official(self.address.site) else ""
        asks = []
        if told.password:
            asks.append(say("a password", "un mot de passe"))
            case.expect(say("The page will ask you for a password", "La page vous demandera un mot de passe"), say("a password box is written in the page", "une case de mot de passe est écrite dans la page"))  # fmt: skip
        if told.card:
            asks.append(say("a bank card", "une carte bancaire"))
            case.expect(say("The page will ask you for a bank card", "La page vous demandera une carte bancaire"), say("a card box is written in the page", "une case de carte est écrite dans la page"))  # fmt: skip
        if told.phrase:
            asks.append(say("the secret words of a wallet", "les mots secrets d'un portefeuille"))
            case.find(PROOF, "theft", say("It asks for the secret words of a cryptocurrency wallet: nobody honest does",
                      "Elle demande les mots secrets d'un portefeuille : personne d'honnête ne le fait"), step, kind="phishes")  # fmt: skip
        if asks:
            said.append(say(f"it asks for {', '.join(asks)}", f"elle demande {', '.join(asks)}"))
        elif not told.empty and not told.captcha:
            said.append(say("it asks for no password and no bank card", "elle ne demande ni mot de passe, ni carte bancaire"))  # fmt: skip
        elsewhere = [site for site in told.sends if site != self.address.site]
        if shown and (told.password or told.card):
            case.find(PROOF, "theft", say(f"It shows {shown.capitalize()} and asks for {asks[0]}, on a site that does not belong to it",
                      f"Elle montre {shown.capitalize()} et demande {asks[0]}, sur un site qui n'est pas le sien"), step, kind="phishes")  # fmt: skip
        elif self.brand and (told.password or told.card):
            case.find(SERIOUS, "theft", say(f"It asks for {asks[0]} under a name that imitates {self.brand.capitalize()}",
                      f"Elle demande {asks[0]} sous un nom qui imite {self.brand.capitalize()}"), step, kind="phishes")  # fmt: skip
        elif elsewhere and (told.password or told.card):
            case.find(
                NOTE,
                "theft",
                say(
                    f"What is typed is sent to another site: {elsewhere[0]}",
                    f"Ce qu'on tape part vers un autre site : {elsewhere[0]}",
                ),
                step,
            )
        if told.captcha:
            said.append(
                say("hides its content behind a robot test", "cache son contenu derrière un test anti-robot")
            )
            case.gap(
                say(
                    "The page hides its content behind a robot test",
                    "La page cache son contenu derrière un test anti-robot",
                ),
                step,
            )
        elif told.empty and not known:
            said.append(
                say("its text only appears with its scripts", "son texte n'apparaît qu'avec ses scripts")
            )
            case.gap(
                say(
                    "The page is written by its scripts, which are not run here",
                    "La page est écrite par ses scripts, que je n'exécute pas",
                ),
                step,
            )
        if startup.ciphered(text) >= 0:
            said.append(say("hides its own text under a cipher", "cache son propre texte sous un code"))
            case.find(SERIOUS, "hidden", say("The page hides its own text under a cipher, with the key beside it: only what reads it without opening it is fooled",
                      "La page cache son propre texte sous un code, avec la clé à côté : elle ne trompe que ce qui la lit sans l'ouvrir"), step)  # fmt: skip
        self._no_file(step, told, said)
        away = sites.read(told.goes) if told.goes else None
        if away and away.site != self.address.site:
            said.append(say(f"sends to {away.host}", f"envoie vers {away.host}"))
            self._filters(case.step("filters"), [away.host])  # type: ignore[arg-type]
            self._lists(case.step("lists"), [away])  # type: ignore[arg-type]
            case.gap(say(f"This page only shows another one, on {away.host}, which was not opened: check that link too",
                         f"Cette page ne fait qu'en montrer une autre, sur {away.host}, que je n'ai pas ouverte : vérifiez aussi ce lien"), step)  # fmt: skip
        step.result = ", ".join(said) or say("nothing special", "rien de particulier")
        numbers = sites.sirens(told.text)
        if numbers or (told.sells and (self.address.site.endswith(".fr") or told.french) and not known):
            self._do(case.plan("company", "origin", say("Which company is behind it?", "Quelle entreprise est derrière ?"), say("Register of French companies", "Annuaire des entreprises")),
                     lambda one: self._company(one, numbers, told))  # fmt: skip

    def _no_file(self, step: Step, page: Page, said: list[str]) -> None:
        """The link promised a file and gave a page: nobody has looked at the file."""
        say = self.case.say
        asked, account = login(f"{page.title} . {page.text}")
        by = say(f" with {account}", f" avec {account}") if account else ""
        if asked:
            said.append(say(f"asks to log in{by} before the download", f"demande de se connecter{by} avant le téléchargement"))  # fmt: skip
        if not promises_file(self.case.target if "://" in self.case.target else self.address.url):
            return
        why = say(f": it asks to log in{by} first", f" : il faut d'abord se connecter{by}") if asked else ""
        self.case.gap(say(f"This link gives a page, not the file{why}. Download the file without opening it, and give it to me",
                          f"Ce lien donne une page, pas le fichier{why}. Téléchargez le fichier sans l'ouvrir, puis donnez-le-moi"), step)  # fmt: skip

    def _company(self, step: Step, numbers: list[str], page: Page) -> None:
        say = self.case.say
        if not numbers:
            step.result = say("no company number on this page", "aucun numéro d'entreprise sur cette page")
            self.case.find(NOTE, "origin", say("A French shop must say who it is: look for its legal notice",
                           "Une boutique française doit dire qui elle est : cherchez ses mentions légales"), step)  # fmt: skip
            return
        told = sites.company(self.web, numbers[0])
        step.link = f"https://annuaire-entreprises.data.gouv.fr/entreprise/{numbers[0]}"
        if told is None:
            self.case.fail(step, say("no answer", "pas de réponse"), matters=False)
        elif not told:
            step.result = say(
                f"the number {numbers[0]} is not public", f"le numéro {numbers[0]} n'est pas public"
            )
            self.case.find(NOTE, "origin", step.result[0].upper() + step.result[1:], step)
        else:
            state = "" if told["open"] == "A" else say(", closed", ", fermée")
            step.result = (
                f"{told['name']}, {told['city'].title()}, {say('since', 'depuis')} {told['since'][:4]}{state}"
            )
            if state:
                self.case.find(
                    SERIOUS,
                    "origin",
                    say(
                        f"The company that it names is closed: {told['name']}",
                        f"L'entreprise qu'il cite est fermée : {told['name']}",
                    ),
                    step,
                )

    def _commands(self) -> None:
        """Pages that say "press Windows + R and paste" are the speciality of whatwillrun."""
        say = self.case.say
        step = self.case.plan(
            "commands",
            "read",
            say(
                "Does this page ask you to run something?",
                "Cette page demande-t-elle de lancer quelque chose ?",
            ),
            "whatwillrun",
        )
        with self.case.working(step):
            report = chain(self.web).follow(
                reader.Target(
                    "url", self.address.url if self.address.url.startswith("http") else self.case.target, ""
                )
            )
            self.case.keep("whatwillrun.json", to_json(report))
            report.gaps = [gap for gap in report.gaps if gap.reason != "nothing_to_follow"]
            before = len(self.case.findings)
            weigh(self.case, step, report, self.address.host)
            count = len([one for one in report.steps if not one.elsewhere]) - 1
            found = len(self.case.findings) - before
            pasted = next((one for one in report.steps if one.kind in ("command", "script") and one.depth and not one.elsewhere), None)  # fmt: skip
            what = plain(" ".join(pasted.name.split()))[:90] if pasted else ""
            step.result = (
                say(
                    f"yes: it wants you to run a command{f', {what}' if what else ''}",
                    f"oui : elle veut vous faire lancer une commande{f', {what}' if what else ''}",
                )
                if found or pasted
                else say(
                    f"no, but it leads to {count} other address(es), read here too",
                    f"non, mais elle mène à {count} autre(s) adresse(s), lue(s) aussi",
                )
                if count > 0
                else say(
                    "no: this page asks nobody to paste a command",
                    "non : cette page ne demande à personne de coller une commande",
                )
            )
            if count <= 0:
                self.case.good(step)

    def _download(self, step: Step, page: Fetched) -> None:
        """The link gives a file: it goes on the route of the files, in the same check."""
        say = self.case.say
        ends = [
            re.sub(r"[^\w.() -]+", "_", urlsplit(link).path.rstrip("/").rpartition("/")[2])
            for link in (page.final_url, page.url)
        ]
        name = next((end for end in ends if kinds.extension(end)), "") or ends[0] or "download"
        if not kinds.extension(name) and page.text:  # the end of its name is what tells how to read it
            ending = {"batch": ".bat", "powershell": ".ps1", "shell": ".sh", "python": ".py"}
            name += ending.get(script_language(page.text, ""), "")
        step.result = ", ".join(
            filter(None, [step.result, say(f"gives a file: {name}", f"donne un fichier : {name}")])
        )
        if not page.complete or page.size > len(page.data):
            self.case.gap(
                say(
                    f"{name} is too big: download it without opening it, and give it to me",
                    f"{name} est trop gros : téléchargez-le sans l'ouvrir, puis donnez-le-moi",
                ),
                step,
            )
            return
        folder = self.case.folder / "files" / "0"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{name}.part"
        path.write_bytes(page.data)
        self.file = FileRoute(self.case, self.password, self.quick, self.web)
        self.file.links += [page.url, page.final_url]
        if kinds.extension(name) in ("exe", "msi", "zip", "7z", "rar", "scr") and (self.days or 9999) < YOUNG:
            self.case.find(
                SERIOUS,
                CONTEXT,
                say(
                    f"The site that offers it is {self.days} days old: that proves nothing against the program, and nobody has had time to complain",
                    f"Le site qui le propose a {self.days} jours : cela ne prouve rien contre le programme, mais personne n'a encore eu le temps de s'en plaindre",
                ),
                step,
            )
        self.file.follow(path, name)
        if not kinds.extension(name) and self.file.items[0].kind == "text":
            self.case.gap(
                say(
                    f"{name} says nothing of what would open it: it may be a script",
                    f"Le nom {name} ne dit pas ce qui l'ouvrirait : c'est peut-être un script",
                ),
                step,
            )


# The page, read as a text


@dataclass
class Page:
    title: str = ""
    text: str = ""
    brand: str = ""
    password: bool = False
    card: bool = False
    phrase: bool = False
    sends: list[str] = field(default_factory=list)  # the sites that receive what is typed
    captcha: bool = False
    empty: bool = False
    sells: bool = False
    french: bool = False
    goes: str = ""  # the page that it shows in its place, at once


class _Reader(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.inputs: list[dict[str, str]] = []
        self.actions: list[str] = []
        self.words: list[str] = []
        self.title = self.name = self.lang = ""
        self.scripts = 0
        self.refresh = self.frame = ""
        self._in: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        told = {name: value or "" for name, value in attrs}
        if tag in ("script", "style", "title", "noscript"):
            self._in.append(tag)
            self.scripts += tag == "script"
        elif tag in ("input", "textarea"):
            self.inputs.append(told)
        elif tag == "form":
            self.actions.append(told.get("action", ""))
        elif tag == "html":
            self.lang = told.get("lang", "")
        elif tag in ("iframe", "frame", "embed", "object"):
            self.frame = self.frame or told.get("src") or told.get("data", "")
        elif tag == "meta" and told.get("http-equiv", "").lower() == "refresh":
            after = re.search(r"(?i)url\s*=\s*['\"]?([^'\"\s]+)", told.get("content", ""))
            self.refresh = after[1] if after else ""
        elif tag == "meta" and told.get("property", told.get("name", "")).lower() in (
            "og:site_name",
            "og:title",
            "application-name",
        ):
            self.name += " " + told.get("content", "")

    def handle_endtag(self, tag: str) -> None:
        if self._in and self._in[-1] == tag:
            self._in.pop()

    def handle_data(self, data: str) -> None:
        if self._in and self._in[-1] == "title":
            self.title += data
        elif not self._in:
            self.words.append(data)


def read_page(text: str, url: str) -> Page:
    parser = _Reader()
    try:
        parser.feed(text[:3_000_000])
        parser.close()
    except (AssertionError, ValueError):  # a broken page is read as far as possible
        pass
    words = re.sub(r"\s+", " ", " ".join(parser.words)).strip()
    title = re.sub(r"\s+", " ", html.unescape(parser.title)).strip()
    fields = [
        " ".join(
            one.get(name, "") for name in ("type", "name", "id", "autocomplete", "placeholder", "aria-label")
        ).lower()
        for one in parser.inputs
    ]
    secret = re.search(
        r"(?i)\b(seed|recovery|secret)\s+phrase|\b(12|24)[- ](word|mots)|phrase\s+(de\s+récupération|secrète)",
        words,
    )
    head = f"{title} {parser.name}".lower()
    brand = next((name for name, told in sites.BRANDS.items() if re.search(rf"(?<![a-z]){re.escape(name)}(?![a-z])", head)
                  or (re.search(rf"(?<![a-z]){re.escape(name)}(?![a-z])", re.sub(r"\s+", "", head)) and len(name) >= 9)), "")  # fmt: skip
    return Page(
        title=title, text=words, brand=brand,
        password=any(one.startswith("password") for one in fields),
        card=any(re.search(r"cc-number|cardnumber|card-number|card_number|numero.?de.?carte|\bcvv\b|\bcvc\b", one) for one in fields),
        phrase=bool(secret) and any(not re.match(r"(hidden|submit|search|checkbox|radio)", one) for one in fields)
        and bool(re.search(r"(?i)\b(enter|import|restore|type|saisi\w*|entrez|importez|restaurez)\b", words)),
        sends=list(dict.fromkeys(sites.registered(urlsplit(urljoin(url, action)).hostname or "") for action in parser.actions if action)),
        captcha=len(words) < 600 and bool(re.search(r"(?i)challenges\.cloudflare\.com|hcaptcha\.com|recaptcha|verify(ing)? you are (a )?human|vérifi\w+ que vous êtes humain", text)),
        empty=len(words) < 200 and parser.scripts > 0,
        sells=bool(re.search(r"(?i)add to cart|ajouter au panier|\bcheckout\b|mon panier|shopping cart|\bpanier\b", text)),
        french=parser.lang.lower().startswith("fr"),
        goes=urljoin(url, parser.refresh or (parser.frame if len(words) < 200 and not fields else "")) if parser.refresh or parser.frame else "",
    )  # fmt: skip
