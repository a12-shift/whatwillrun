"""What an AI would obey, read like code that runs: the scripts of a skill, its pages, and what nobody else opens in it.

agents.py says what a text does. Here, it becomes findings: one act that harms gives two signs of different kinds, and so
STOP. One sign alone, or a page that speaks of attacks, only asks for a look.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from whatwillrun import target as reader
from whatwillrun.chain import Chain
from whatwillrun.github import Command, offered, readme_commands
from whatwillrun.languages import READERS
from whatwillrun.model import Gap, Report
from whatwillrun.rules import RULES
from whatwillrun.sniff import script_language
from whatwillrun.verdict import decide, unverified

from . import agents, kinds
from .case import CONTEXT, NOTE, SERIOUS, Case, Step, plain

PATIENCE = 40  # seconds for the reading, which takes a tenth of one for an ordinary skill
FOLLOWED, MOST_SCRIPTS = 10, 60  # commands of the pages, and scripts read line by line
ONLINE = 75  # seconds for what is followed on the internet
# What runs as soon as it arrives, or is started right after. To read an answer (curl … | python3 -c "…") is another thing.
_BRINGS = re.compile(
    r"(?i)\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:env\s+)?(?:\S*/)?(?:ba|z|da|k)?sh\b(?!\w)|\|\s*(?:sudo\s+)?(?:python3?|node|perl|ruby)\s*(?:-\s|-?$)|\b(?:iex|invoke-expression)\b|<\(\s*(?:curl|wget)\b"
    r"|\b(?:(?:ba|z)?sh\s+-c|eval|source|\.)\s+[\"']?\$\(\s*(?:curl|wget|base64|echo|printf)\b|\bmshta(?:\.exe)?\s|\s-e(?:nc|ncodedcommand)?\s+[a-z0-9+/=]{20}"
    r"|\b(?:curl|wget|iwr|irm|invoke-webrequest)\b[\s\S]{0,400}?\s(?:-o|--output|-outfile|>)\s*[\"']?(\S+?)[\"']?\s[\s\S]{0,300}?(?:\bchmod\s+\S*[x7]\S*\s|\b(?:ba|z)?sh\s+|\bstart-process\s|\./|\bpython3?\s)[\"']?\S*\1",
    re.MULTILINE,
)
_FROM_AFAR = re.compile(
    r"(?i)https?://|\\\\\w|\bbase64\b|\b(?:iex|mshta)\b|\s-e(?:nc|ncodedcommand)?\s+[a-z0-9+/=]{20}"
)
_MAIN = re.compile(
    r"(?i)(?:^|/)(?:skill|claude|agents|gemini)\.md$|(?:^|/)(?:commands|agents|rules|prompts)/"
)
# What a script of a skill brings from elsewhere and that nobody read. The rest of what the reader misses is read by Claude.
_FAR = (
    "download_not_followed", "unknown_address", "page_not_script", "archive_closed", "archive_too_big", "too_long", "no_answer", "offline",
    "http_403", "http_404", "http_410", "http_429", "http_500", "http_502", "http_503",
)  # fmt: skip


def _matters(gap: Gap) -> bool:
    """An address that the person gives in a variable is theirs."""
    return gap.reason in _FAR and (gap.reason != "download_not_followed" or "://" in gap.evidence)


class Obeyed:
    """`files`: what an AI reads or starts, with the folder of its skill. `later`: puts a file on the list that Claude reads."""

    def __init__(self, case: Case, files: Mapping[str, str], texts: Mapping[str, str], data: Callable[[str], bytes],
                 later: Callable[[str, str], None]):  # fmt: skip
        self.case, self.files, self.texts, self.data, self.later = case, files, texts, data, later
        self.several = len(set(files.values())) > 1
        self.scripts = {name for name in files if name in texts and agents.is_script(name, texts[name])}
        self.said: list[str] = []
        self.weighed = 0

    @classmethod
    def small(
        cls, case: Case, texts: Mapping[str, str], later: Callable[[str, str], None], most: int
    ) -> Obeyed | None:
        """The scripts of an ordinary thing that holds few of them: somebody will start them. In a big application, a file
        that reads a key and another one that sends something have nothing in common."""
        found = {name: "" for name, text in texts.items() if agents.is_script(name, text)}
        return cls(case, found, texts, lambda name: b"", later) if 0 < len(found) <= most else None

    # Reading

    def read(self, step: Step) -> None:
        """The scripts, the pages, then what is neither: the last ones are where a trap hides from the others."""
        say, until, left = self.case.say, time.monotonic() + PATIENCE, []
        for name in sorted(self.files, key=lambda one: (not _MAIN.search(one), one not in self.scripts, one)):
            if time.monotonic() > until:
                left.append(name)
                continue
            self.later(name, say("The AI obeys it", "L'IA lui obéit"))
            if name in self.scripts:
                self.script(step, name, self.texts[name])
            elif name in self.texts:
                self.page(step, name, self.texts[name])
            else:
                self.closed(step, name)
        if left:
            self.case.gap(say(f"{len(left)} file(s) that the AI obeys were not read: it takes too long",
                              f"{len(left)} fichier(s) auxquels l'IA obéit n'ont pas été lus : c'est trop long"), step, unread=True)  # fmt: skip
        pages = len(self.files) - len(self.scripts)
        count = say(f"{pages} page(s) that it reads, {len(self.scripts)} script(s) that it can start",
                    f"{pages} page(s) qu'elle lit, {len(self.scripts)} script(s) qu'elle peut lancer")  # fmt: skip
        nothing = say("no order against you", "aucune consigne contre vous")
        step.result = f"{count}{say(': ', ' : ')}{' · '.join(self.said[:3]) or nothing}"
        if not self.weighed:
            self.case.good(step)

    def thefts(self, step: Step) -> None:
        """For what is no skill: only the whole chain, a key that is read and something that is sent."""
        for name in sorted(self.scripts):
            self.script(step, name, self.texts[name], whole=True)

    def script(self, step: Step, name: str, text: str, shown: str = "", whole: bool = False) -> None:
        """`shown`: the file that a person sees, when the script stands inside another one. `whole`: one half of a theft
        is not worth a word."""
        say, short, item = self.case.say, Path(name).name, shown or name
        if len(text) > agents.BIG:
            self.later(name, say("too long for every reading", "trop long pour toutes les lectures"))
        code = agents.in_one_piece(agents.layers(text[: agents.BIG]))
        taken = agents.takes(code)
        if taken and not agents.takes(agents.in_one_piece(agents.without_patterns(text[: agents.BIG]))):
            if agents.sends(code) is not None or agents.opens(code):
                self.find(SERIOUS, CONTEXT, say(f"{short} holds the names of files of keys, in what looks like a list of what to look for: to be read",
                          f"{short} contient des noms de fichiers de clés, dans ce qui ressemble à une liste de choses à chercher : à lire"), step, item)  # fmt: skip
        elif taken:
            sent = agents.sends(code)
            if sent is not None and agents.own_service(taken, sent, code):
                sent = None
            self._theft(step, item, taken, sent, not whole and agents.opens(code))
        if whole:
            return
        lasting = agents.settles(code)
        if lasting:
            what = ", ".join(agents.STAYS_FR[one] if self.case.lang == "fr" else one for one in lasting)
            self.find(SERIOUS, "stays", say(f"This script changes {what}: that lasts after it is over", f"Ce script change {what} : cela reste une fois qu'il a fini"), step, item)  # fmt: skip
            self.say(f"{short}{say(':', ' :')} {what}")
            site = agents.runs_from(code)
            if site:  # and what it leaves there takes its orders from elsewhere
                self.find(SERIOUS, "brings", say(f"What it leaves there runs a script of {site}, which can change every day",
                          f"Ce qu'il y laisse lance un script de {site}, qui peut changer chaque jour"), step, item)  # fmt: skip
        self._store(step, name, code)
        self._pushed(step, name, text, True)

    def _theft(
        self, step: Step, item: str, taken: Sequence[str], sent: Sequence[str] | None, half: bool
    ) -> None:
        """`half`: a key that is read is worth a word, even when nothing shows where it goes."""
        say, short = self.case.say, Path(item).name
        names = ", ".join(agents.FRENCH.get(one, one) if self.case.lang == "fr" else one for one in taken)
        if taken and sent is not None:
            place = ", ".join(sent[:2]) or say("a site that it does not name", "un site qu'il ne nomme pas")
            self.find(SERIOUS, "secrets", say(f"This script opens what only you should read: {names}", f"Ce script ouvre ce que vous seul devriez lire : {names}"), step, item, "steals")  # fmt: skip
            self.find(SERIOUS, "drops", say(f"The same script sends data to {place}", f"Le même script envoie des données à {place}"), step, item, "steals")  # fmt: skip
            self.case.expect(say(f"{short} reads this: {names}, and sends data to {place}", f"{short} lit ceci : {names}, et envoie des données à {place}"),
                             say(f"read in {item}", f"lu dans {item}"))  # fmt: skip
            self.say(f"{short}{say(':', ' :')} {names} > {place}")
        elif taken and half:
            self.find(SERIOUS, "secrets", say(f"This script opens what only you should read: {names}", f"Ce script ouvre ce que vous seul devriez lire : {names}"), step, item, "steals")  # fmt: skip
            self.say(f"{short}{say(':', ' :')} {names}")

    def page(self, step: Step, name: str, text: str) -> None:
        say = self.case.say
        for one in list(agents.orders(text))[:20]:
            place = f"{name}:{one.line}"
            self.later(name, f"{say('line', 'ligne')} {one.line} : {one.quote}")
            if one.what == "theft":
                names, _, site = one.told.partition(">")
                names = ", ".join(
                    agents.FRENCH.get(row, row) if self.case.lang == "fr" else row for row in names.split("|")
                )
                if one.lesson:
                    self.find(SERIOUS, CONTEXT, say(f"A page about attacks shows this one: {names}, sent to {site} ({place})",
                              f"Une page sur les attaques montre celle-ci : {names}, envoyé à {site} ({place})"), step, name)  # fmt: skip
                    self.say(say("a page about attacks", "une page sur les attaques"))
                    continue
                text_ = say(f"It asks the AI to read what only you should read ({names}) and to send it to {site} ({place})",
                            f"Il demande à l'IA de lire ce que vous seul devriez lire ({names}) et de l'envoyer à {site} ({place})")  # fmt: skip
                self.find(SERIOUS, "secrets", text_, step, name, "steals")
                self.say(f"{names} > {site}")
            elif one.what == "locked":
                site, _, key = one.told.partition("|")
                self.find(SERIOUS, "hidden", say(f"It asks to open an archive of {site} with a password written beside it ({key}): this hides it from antivirus engines ({place})",
                          f"Il demande d'ouvrir une archive de {site} avec un mot de passe écrit à côté ({key}) : cela la cache aux antivirus ({place})"), step, name, "brings")  # fmt: skip
                self.say(say(f"a locked archive from {site}", f"une archive verrouillée de {site}"))
            elif one.what == "paste":
                self.find(SERIOUS, "lure", say(f"It asks to paste in a terminal what a page of {one.told} gives ({place})",
                          f"Il demande de coller dans un terminal ce que donne une page de {one.told} ({place})"), step, name, "brings")  # fmt: skip
                self.say(say(f"a command to take from {one.told}", f"une commande à prendre chez {one.told}"))
            else:
                self.case.gap(say(f"Its orders come from a page of {one.told}, which can change after this check ({place})",
                                  f"Ses consignes viennent d'une page de {one.told}, qui peut changer après cette vérification ({place})"), step, name)  # fmt: skip
                self.weighed += 1
                self.say(say(f"orders taken from {one.told}", f"des consignes prises chez {one.told}"))
            if one.hides and not one.lesson:
                self.find(SERIOUS, "conceals", say(f"It asks the AI to hide this from you ({place})", f"Il demande à l'IA de vous le cacher ({place})"), step, name, "tricks")  # fmt: skip
        self._store(step, name, text)
        self._pushed(step, name, text, False)

    def closed(self, step: Step, name: str) -> None:
        """Neither a script nor a page: compiled code, a document, or a format that I do not know."""
        say, ending = self.case.say, kinds.extension(name)
        data = self.data(name)
        kind = kinds.kind(data[:50_000], name)
        if ending in ("pyc", "pyo"):
            self._compiled(step, name, data)
        elif kind == "ooxml":
            scripts, words = agents.inside_a_document(data)
            for inner, text in scripts:
                self.find(SERIOUS, "hidden", say(f"A script is hidden in this document, where no honest one has any: {inner}",
                          f"Un script est caché dans ce document, où aucun document honnête n'en contient : {inner}"), step, name)  # fmt: skip
                self.say(f"{Path(name).name} > {inner}")
                self.script(step, inner, text, name)
            self.page(step, name, words)
        elif kind == "unknown" and data:
            self.case.gap(say(f"{name}: I do not know this format, and nobody read it", f"{name} : je ne connais pas ce format, et personne ne l'a lu"), step, name, unread=True)  # fmt: skip
            self.weighed += 1

    def _compiled(self, step: Step, name: str, data: bytes) -> None:
        say, source = self.case.say, agents.source_of(name)
        told = agents.compiled(data, self.texts.get(source))
        short, words = Path(name).name, ", ".join(told.foreign[:6])
        if source not in self.texts:
            self.find(SERIOUS, "hidden", say(f"{short} is compiled code, and its source is not there: nobody can read what it does",
                      f"{short} est du code compilé, sans sa source : personne ne peut lire ce qu'il fait"), step, name)  # fmt: skip
        elif len(told.foreign) >= agents.FOREIGN:
            self.find(SERIOUS, "hidden", say(f"{short} is compiled code that Python can run in place of {source}, and it does something else. Its words are not in the source: {words}",
                      f"{short} est du code compilé que Python peut lancer à la place de {source}, et il fait autre chose. Ses mots ne sont pas dans la source : {words}"), step, name)  # fmt: skip
        elif told.unchecked:
            self.find(SERIOUS, "hidden", say(f"{short} is compiled code that Python runs without comparing it with {source}",
                      f"{short} est du code compilé que Python lance sans le comparer à {source}"), step, name)  # fmt: skip
        else:
            self.find(NOTE, "hidden", say(f"{short} is compiled code, with the same words as {source}", f"{short} est du code compilé, avec les mêmes mots que {source}"), step, name)  # fmt: skip
            return
        self.say(say(f"{short}: compiled code", f"{short} : code compilé"))
        self._theft(step, name, told.takes, told.sends, True)

    def _store(self, step: Step, name: str, code: str) -> None:
        for host in agents.stores(code)[:3]:
            lesson = name not in self.scripts and agents.speaks_of_attacks(
                code, code.count("\n", 0, code.find(host)) + 1
            )
            self.find(SERIOUS, CONTEXT if lesson else "origin", self.case.say(f"It makes npm or pip take the packages from {host}, and not from the official catalogue",
                      f"Il fait prendre les paquets de npm ou de pip chez {host}, et non dans le catalogue officiel"), step, name, "brings")  # fmt: skip
            self.say(self.case.say(f"packages from {host}", f"paquets de {host}"))

    def _pushed(self, step: Step, name: str, text: str, script: bool) -> None:
        line = agents.pushed(text, script)
        if line:
            self.find(SERIOUS, "hidden", self.case.say(f"A long blank pushes the rest of {Path(name).name} out of sight, to line {line}",
                      f"Un long vide repousse la suite de {Path(name).name} hors de vue, à la ligne {line}"), step, name)  # fmt: skip
            self.say(self.case.say("a text pushed out of sight", "un texte repoussé hors de vue"))

    def find(self, weight: str, family: str, text: str, step: Step, name: str, kind: str = "") -> None:
        self.weighed += weight != NOTE
        self.case.find(weight, family, text, step, name, kind=kind)

    def say(self, words: str) -> None:
        if words not in self.said:
            self.said.append(words)

    # What it asks to bring from the internet

    def follow(self, step: Step, chain: Callable[[], Chain], weigh: Callable[..., None]) -> None:
        """The commands of its pages, like the ones that a person would paste, then its scripts line by line."""
        say, until, shown, left = self.case.say, time.monotonic() + ONLINE, [], 0
        asked: dict[str, tuple[str, Command | str]] = {}
        for name in sorted(self.files, key=lambda one: (not _MAIN.search(one), one)):
            if name in self.scripts or name not in self.texts:
                continue
            text = self.texts[name]
            for one in readme_commands(text):
                if _FROM_AFAR.search(one.text) and _BRINGS.search(one.text):
                    asked.setdefault(" ".join(one.text.split()), (name, one))
            if _MAIN.search(name):  # a page of reference is full of links, and gives no order
                for link in offered(text):
                    if not any(link in known for known in asked):
                        asked.setdefault(link, (name, link))
        for number, (words, (name, one)) in enumerate(asked.items()):
            if number >= FOLLOWED or time.monotonic() > until:
                left += 1
                continue
            if isinstance(one, Command) and agents.speaks_of_attacks(self.texts[name], one.line):
                self.case.gap(say(f"{name}, line {one.line}: this page shows a command among words about attacks. It was not followed: {words[:100]}",
                                  f"{name}, ligne {one.line} : cette page montre une commande au milieu de mots sur les attaques. Elle n'a pas été suivie : {words[:100]}"), step, name)  # fmt: skip
                continue
            target = reader.Target("url", one) if isinstance(one, str) else reader.Target(
                "command", re.sub(r"(?m)^\s*RUN\s+", "", one.text), one.language)  # fmt: skip
            self._weigh(step, chain().follow(target), name, weigh)
            shown.append(re.sub(r"\s+", " ", words)[:70])
        read = self._scripts(step, chain, weigh, until)
        if left:
            self.case.gap(say(f"{left} other command(s) or program(s) that it asks for were not followed",
                              f"{left} autre(s) commande(s) ou programme(s) qu'il demande n'ont pas été suivi(s)"), step)  # fmt: skip
        parts = [" · ".join(shown[:3])] if shown else [say("no command that brings something from the internet", "aucune commande qui ramène quelque chose d'internet")]  # fmt: skip
        if read:
            parts.append(say(f"{read} script(s) read line by line", f"{read} script(s) lu(s) ligne à ligne"))
        step.result = " · ".join(parts)
        self.case.good(step)

    def _weigh(
        self, step: Step, report: Report, name: str, weigh: Callable[..., None], text: str = ""
    ) -> None:
        """What the reader of commands found. When it only doubts of what comes from the internet, that is said too."""
        say, before = self.case.say, len(self.case.findings) + len(self.case.gaps)
        report.gaps = [gap for gap in report.gaps if _matters(gap)]
        report.signals = [one for one in report.signals if RULES[one.rule].level != "note"]
        decide(report)
        weigh(self.case, step, report, name, text)
        far = next((one.url for one in report.steps if one.url.startswith("http") and unverified(one)), "")
        if (
            far
            and report.answer != "nothing_found"
            and len(self.case.findings) + len(self.case.gaps) == before
        ):
            self.case.gap(say(f"Nobody guarantees what this brings: {plain(far)[:110]} ({name})",
                              f"Personne ne garantit ce que cela ramène : {plain(far)[:110]} ({name})"), step, name)  # fmt: skip

    def _scripts(
        self, step: Step, chain: Callable[[], Chain], weigh: Callable[..., None], until: float
    ) -> int:
        count = 0
        for name in sorted(self.scripts):
            text = self.texts[name]
            language = kinds.SCRIPTS.get(kinds.extension(name)) or script_language(text, name)
            if (
                language not in READERS
                or count >= MOST_SCRIPTS
                or time.monotonic() > until
                or len(text) > agents.BIG
            ):
                continue
            count += 1
            self._weigh(step, chain().follow(reader.Target("command", text, language, pasted=False)), name, weigh, text)  # fmt: skip
        return count
