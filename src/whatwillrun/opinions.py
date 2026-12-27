"""What the names given by the antivirus engines are worth, once the ones that repeat each other are counted once.

"31 engines out of 62 report it" sounds like a proof, and is none. Ten of them can sell the same engine under ten names,
others only say that the program is packed or that it looks unusual, and an official tool that opens tunnels was
reported by 36. What counts is how many of them, on their own, say what the thing does.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from . import families
from .labels import COMMON

NAMED = 3  # engines that must say the same harm, each on its own, before it is told in their name
ENOUGH = 5  # engines that must report it at all

# What the engines and the authors of rules call it. "Trojan" alone says nothing. The first line that fits wins.
_CALLED = (
    ("destroys", r"ransom|filecoder|\bcryptolock|\bwiper|killmbr|killdisk|lockbit|blackcat|\bconti\b|\bakira\b|\bphobos\b|wannacry"),
    ("steals", r"steal|infosteal|\bpws\b|\bpsw\b|passw|grabber|trojan-?spy|trojan\[spy\]|banker|\bspy\.|redline|lumma|vidar|stealc|raccoon|rhadamanthys|agent ?tesla"
               r"|formbook|xloader|lokibot|\baurora\b|amos\b|atomic ?mac|meduza|risepro|mystic|azorult|predator|discord.?token|cookie|clipbanker|clipper|\bacr\b"),
    ("controls", r"\brats?\b|\w+rat\b|backdoor|remote ?(admin|access)|bladabindi|remcos|quasar|xworm|nanocore|cobalt|meterpreter|metasploit|darkcomet|gh0st"
                 r"|netwire|sliver|havoc|botnet|\bbot\b|mirai|gafgyt|reverse ?shell|webshell"),
    ("mines", r"coin ?min|\bminer\b|xmrig|cryptomin|\bmonero"),
    ("spies", r"key ?log|spyware|snake ?key|screen ?(captur|spy)|webcam"),
    ("phishes", r"phish"),
    ("brings", r"download|dropp|\bloader|smokeload|amadey|gootload|bumblebee|hijackloader|\bdldr|dwnldr|exploit|\bexp[./]|\bcve[-_ ]?\d{4}"),
)  # fmt: skip
_CALLED_AS = [(harm, re.compile(pattern, re.IGNORECASE)) for harm, pattern in _CALLED]
# The engine warns of a kind of tool, or of the way it is packed. It does not say that this one harms anybody.
_RISKY = re.compile(
    r"(?i)not-a-virus|risk ?(ware|tool)|hack ?tool|game ?hack|\bcheat|\bpu[aps]\b|\bpup|unwanted|potentially|suspicious application|adware|applicunwnt"
    r"|key ?gen|\bcrack|activator|autokms|vuln?(erable)?driver|remote ?admin|^(tool|program|virtool)[.:]"
)
_LOCKED = re.compile(r"(?i)packed|vmprotect|themida|\benigma|\bupx\b|obfus")
_VAGUE = re.compile(
    r"(?i)^(|generic\w*|agent\w*|msil|heur\w*|malware\w*|trojan|gen\d*|variant|win32|win64|artemis|wacatac|unsafe|"
    r"suspicious|packed|obfus\w*|injector|hacktool|riskware|tool|dropper|downloader|python|nodejs|golang|rust|"
    r"autoit|script|powershell|kryptik|tedy|zusy|lazy|barys|marte|fragtor|ulise|convagent|sabsik|bulz|jaik|jalapeno|nemesis|cerbu|draftor|"
    r"kepavll|ravartar|qwexlafiba|egairtigado|vigorf|leonem|multiverze|sonbokli|malgent|undefined|abtrojan|evo|usbl\w{4,})$"
)
# Where it runs and what kind of file it is: no name of malware.
_PLACE = re.compile(
    r"(?i)^(trojan\w*|linux|android\w*|java|macos\w*|osx|[wxo]97m|o97m|msoffice|msexcel|msword|stealer|spyware|phish\w*|runner|xnet|autohotkey|electron|malware\w*|vbs|susgen|archive|misc|crypt|loader|application|program)$"
)
_SYSTEM = re.compile(
    r"(?i)^(win\w{0,3}|win(32|64)|msil|script|html|powershell|batch|multi|unix|dos\w*|test|file|signature)$"
)
# Engines of one company, or that use the same engine: together, they are one opinion.
_SAME = {
    engine: group[0]
    for group in (
        ("Alibaba", "alibabacloud"),
        ("Avast", "AVG"),
        ("Avira", "F-Secure", "WithSecure"),
        ("BitDefender", "ALYac", "Ad-Aware", "Arcabit", "CTX", "Emsisoft", "FireEye", "GData",
         "MicroWorld-eScan", "Trellix", "VIPRE"),
        ("K7AntiVirus", "K7GW"),
        ("McAfee", "McAfeeD", "Skyhigh", "TrellixENS"),
        ("Sophos", "ZoneAlarm"),
        ("TrendMicro", "TrendMicro-HouseCall"),
    )
    for engine in group
}  # fmt: skip


@dataclass(frozen=True)
class Opinions:
    told: int = 0  # how many engines report it
    apart: int = 0  # how many of them speak for themselves
    harm: str = ""  # the harm that is named the most
    named: int = 0  # how many of them name it, each on its own
    family: str = ""  # the name on which two of them agree
    known: str = ""  # the same, when it is a known malware: its name for a person
    tools: int = 0  # how many only warn of a kind of tool, or of the way it is packed
    locked: int = 0  # how many of these only say that it is packed

    @property
    def sure(self) -> bool:
        """Enough of them say what it does, each on its own: a known malware needs two, a kind of harm three.
        They agree, and that is still an opinion: it adds up with what something else shows, and never proves alone."""
        return self.told >= ENOUGH and (bool(self.known) or self.named >= NAMED)


def precise(name: str) -> bool:
    """Whether a name has a word that is neither a kind of file, nor a kind of malware, nor a shrug: "Ursnif", "Glupteba"."""
    words = re.findall(r"[a-z][a-z0-9]{3,}", name.lower())
    return any(
        word not in COMMON and not _VAGUE.match(word) and not _PLACE.match(word) and not _SYSTEM.match(word)
        for word in words
    )


def called(text: str) -> str:
    """The harm that a name of malware tells, or nothing."""
    text = text.replace("_", " ")
    return next((harm for harm, pattern in _CALLED_AS if pattern.search(text)), "")


def company(engine: str) -> str:
    return _SAME.get(engine, engine)


# BitDefender numbers its names, and those who sell its engine keep the number, sometimes in another base.
_NUMBER = re.compile(r"\.(?:(d)([0-9a-f]{3,8})|(\d{3,}(?:\.[0-9a-f]{8})?)|([0-9a-f]{8,}))$")
_THEIRS = re.compile(
    r"\b(generickd\w*|generic\.[\w.]+|gen:[\w.]+|(qd|dump|gt|cmd|js|vb|sh|ps|heur)[:.][\w.:]+|trojan\.(generic|script))\.[0-9a-f.]+$"
)
# Other engines end with a number too, which is their own: Trojan.Siggen12.345, Trojan.Lumma.Win32.2345.
_OTHERS = re.compile(
    r"\.(win(32|64)?|pws|siggen\d*|encoder|muldrop\d*|downloader\d*|inject\d*)\.\d+$|\bpws\b|\.win(32|64)\."
)


def _clean(label: str) -> str:
    return re.sub(r" (\(b\)|\[many\])$", "", label.lower().strip()[:300])


def _who(label: str) -> str:
    """The engine behind a label, when its way of writing tells it. Otherwise the label itself: the same one twice is one opinion."""
    label = _clean(label)
    number = None if _OTHERS.search(label) else _NUMBER.search(label)
    if number:
        return f"n{int(number[2], 16) if number[1] else number[3] or number[4]}"
    if re.match(r"(artemis!|ti!|real protect|behaveslike\.)", label):
        return "mcafee"
    return re.sub(r"^(trojan|dropper|exploit|phishing|malware)\.(?=\w{2,8}/)", "", label)


def _sold(labels: list[str]) -> bool:
    """One of the names that BitDefender writes, and that says nothing of what the file does."""
    return any(_THEIRS.search(_clean(one)) for one in labels) and not any(
        families.named(one) or called(one) for one in labels
    )


def weigh(said: Mapping[str, str] | Sequence[str], names: Sequence[str] = ()) -> Opinions:
    """`said`: the name that each engine gives, or only the names. `names`: the ones that VirusTotal finds the most common."""
    if isinstance(said, Mapping):  # a name is short: a long one is only there to keep this busy
        said = {engine: str(label or "")[:200] for engine, label in said.items()}
    else:
        said = [str(label or "")[:200] for label in said]
    groups: dict[str, list[str]] = {}
    apart = 0
    if isinstance(said, Mapping):
        for engine, label in said.items():
            groups.setdefault(company(engine), []).append(label)
        apart = len(groups)
        merged: dict[str, list[str]] = {}
        for labels in groups.values():  # two companies that write the very same thing copy each other
            merged.setdefault(_who(labels[0]), []).extend(labels)
        groups = merged
    else:
        for label in said:
            groups.setdefault(_who(label), []).append(label)
        # One engine that names several parts of the same file, and CTX, which rewrites its names: exe.trojan.generic.
        sold = sorted(who for who, labels in groups.items() if who[:1] == "n" and _sold(labels))
        if sold:
            again = [
                who
                for who in groups
                if re.fullmatch(r"\w+\.(trojan|unknown|adware|exploit-kit)\.[\w-]+", who)
            ]
            for who in (*sold[1:], *again):
                groups[sold[0]] += groups.pop(who)
    harms: Counter[str] = Counter()
    words: Counter[str] = Counter()
    met: Counter[families.Family] = Counter()
    tools = locked = 0
    for labels in groups.values():
        serious = [label for label in labels if not _RISKY.search(label.replace("_", " "))
                   and (not _LOCKED.search(label) or families.named(label) or called(label))]  # fmt: skip
        if not serious:
            tools += 1
            locked += all(_LOCKED.search(label) for label in labels)
            continue
        harms.update({harm for harm in map(called, serious) if harm})
        met.update({one for one in map(families.named, serious) if one})
        words.update({word for label in serious for word in re.findall(r"[a-z][a-z0-9]{3,}", label.lower())
                      if word not in COMMON and not _VAGUE.match(word) and not _PLACE.match(word)})  # fmt: skip
    if names:
        words = Counter({name: sum(any(name in label.lower() for label in labels) for labels in groups.values())
                         for name in map(str.lower, names)
                         if len(name) > 2 and name not in COMMON and not _VAGUE.match(name) and not _PLACE.match(name)})  # fmt: skip
    family = max((word for word in words if words[word] >= 2), key=lambda word: words[word], default="")
    apart = apart or len(groups)
    harm, named = max(harms.items(), key=lambda one: one[1], default=("", 0))
    first, count = max(met.items(), key=lambda one: one[1], default=(None, 0))
    if first and count >= 2:  # its name says more than the kind that most engines give
        return Opinions(len(said), apart, first.harm, count, first.name, first.name, tools, locked)
    return Opinions(len(said), apart, harm, named, family, "", tools, locked)
