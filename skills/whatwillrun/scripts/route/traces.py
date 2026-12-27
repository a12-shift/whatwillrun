"""Words that a program or a script keeps inside, and what they give away.

Each group answers one question. One group alone proves nothing: a browser knows where its passwords are, and a
backup tool copies wallets. What counts is the number of groups that go together, which is decided in rules.py.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from functools import cache
from itertools import islice
from re import _parser  # type: ignore[attr-defined]
from typing import Any

_NOT_ON = (
    r"(?!.{0,60}(/d|-value|=|dword:)\s*\"?(0x)?0*1\b)"  # the same setting, put back to 1, protects again
)
# Every program that colours code holds the words of PowerShell in alphabetical order: "iex ihy ii ipal ... irm".
# As a command, these words one after the other are an error, so a trap cannot hide behind them.
_NOT_A_LIST = r"(?![ |,'\"]+((ihy[ |,'\"]+)?ii[ |,'\"]+ipal|(invoke-gpupdate[ |,'\"]+)?invoke-history[ |,'\"]+invoke-)\b)"
# "irm astral.sh/uv/install.ps1 | iex" is how honest tools tell people to install another one. Only the whole
# sentence, with the address of a known installer right after the command, is left out.
_KNOWN_INSTALLER = (
    r"(?!\(?\s*['\"]?https://(astral\.sh|bun\.(sh|com)|deno\.land|get\.scoop\.sh|claude\.ai|ollama\.com|get\.pnpm\.io|community\.chocolatey\.org|ohmyposh\.dev"
    r"|win\.rustup\.rs|install\.python-poetry\.org|opencode\.ai|dot\.net)(/[\w./-]*)?['\"]?\s*\)*\s*(\||\}|\"|$))"
)
# The picture of a browser's shortcut is kept beside its passwords, and whoever draws the Start menu opens it. Only this
# file, right in the folder of the profile, and nothing after its name: "Login Data.ico" is somebody's trick.
_NOT_ITS_PICTURE = r"(?!(default|profile \d+)\\(edge|google) profile\.ico([\"'\n]|$))"
_IDS = r"\b(machineguid|hwprofileguid|computerhardwareids?|digitalproductid\d?|\\hardwareconfig)\b"
_GUARDIANS = r"anti[ _-]?cheats?|battl?eye|easy ?anti ?cheat|eac|vanguard|ricochet|faceit|vac"

# Group -> what is looked for -> how it is written. All in lower case, with one kind of slash.
TRACES: dict[str, dict[str, str]] = {
    # Where the secrets of other programs are kept (MITRE ATT&CK T1555, T1539 and T1552).
    "secrets": {
        "Chrome, Edge, Brave": rf"\\user data\\{_NOT_ITS_PICTURE}(default|local state|profile)|\\login data\b|\blogin data for account\b"
        # The first sentence is in every program built on Chromium, which counts its own passwords.
        r"|from logins\b(?! where blacklisted_by_user = 0)|encrypted_value from cookies|os_crypt.{0,20}encrypted_key|app_bound_encrypted_key"
        # The same path in pieces: os.path.join(base, "User Data", "Default", "Login Data").
        r"|[\"']user data[\"']\s*[,/]\s*[\"'](default|local state|profile)"
        r"|[\"']default[\"']\s*[,/]\s*[\"'](network[\"']\s*[,/]\s*[\"'])?(login data|cookies|web data)[\"']|join\(.{0,200}[\"']login data[\"']",
        "Firefox": r"\bkey4\.db\b|\blogins\.json\b|\bmoz_cookies\b|\bcookies\.sqlite\b",
        "Discord": r"dqw4w9wgxcq|discord(canary|ptb)?\\local storage\\leveldb|[\\/]discord[\\/].{0,40}leveldb"
        r"|[\"']discord(canary|ptb)?[\"']\s*,\s*[\"']local storage[\"']",
        "Steam": r"\bssfn\d*|\\config\\loginusers\.vdf|\\steam\\config\\config\.vdf",
        "Telegram": r"telegram desktop\\tdata|\btdata\\d877f783d5d3ef8c",
        "Roblox": r"\.roblosecurity",
        "crypto wallets": r"\bwallet\.dat\b|\\exodus\\exodus\.wallet|\\electrum\\wallets|\\atomic\\local storage"
        r"|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|\\ethereum\\keystore",
        "password managers": r"nngceckbapebfimnlniiiahkandclblb|\\bitwarden\\data\.json|\\1password\\data|\.kdbx\b",
        "SSH keys": r"[\\/]\.ssh[\\/](id_|known_hosts|\*)|\bid_(rsa|ed25519)\b",
        "cloud keys": r"[\\/]\.aws[\\/]credentials|[\\/]\.kube[\\/]config|application_default_credentials\.json",
        "FTP and remote access": r"\\filezilla\\(recentservers|sitemanager)\.xml|\\anydesk\\(user|service)\.conf",
        "Minecraft": r"\\\.minecraft\\launcher_(accounts|profiles)|launcher_accounts_microsoft_store\.json",
    },
    # Where stolen things are usually sent.
    "drops": {
        "Discord webhook": r"discord(app)?\.com/api/(v\d+/)?webhooks/",
        "Telegram bot": r"api\.telegram\.org/bot",
        "anonymous file host": r"\b(store\d*|upload|api)\.gofile\.io|\btransfer\.sh/|\bfile\.io/|\bcatbox\.moe/user/api"
        r"|\btmpfiles\.org/api",
        "tunnel": r"\.(ngrok(-free)?\.(io|app)|trycloudflare\.com|serveo\.net|loca\.lt)\b",
    },
    # Protections of the computer that it changes.
    "guards": {
        "antivirus exclusion": r"add-mppreference.{0,60}-exclusion|\\windows defender\\exclusions",
        "antivirus switched off": r"set-mppreference.{0,60}-disable|disablerealtimemonitoring|disableantispyware"
        r"|sc(\.exe)? (stop|config|delete) windefend",
        "memory integrity switched off": rf"hypervisorlaunchtype\s+off|hypervisorenforcedcodeintegrity{_NOT_ON}",
        "unsigned drivers allowed": r"/set\s+(testsigning|nointegritychecks)\s+on",
        "vulnerable drivers allowed": rf"vulnerabledriverblocklistenable{_NOT_ON}",
        "TPM service switched off": r"\b(sc|net)(\.exe)?\s+(stop|config|delete)\s+\"?tbs\b|disable-tpmautoprovisioning",
        "account control setting": r"\benablelua\b|consentpromptbehavioradmin",
        "backups erased": r"vssadmin(\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|recoveryenabled\s+no",
        "event log erased": r"wevtutil(\.exe)?\s+cl\b",
        "firewall switched off": r"advfirewall\s+set\s+\w+\s+state\s+off",
    },
    # Ways to start again with the computer (T1547, T1053).
    "stays": {
        "Run key": r"software\\(wow6432node\\)?microsoft\\windows\\currentversion\\run(once)?\b",
        "scheduled task": r"schtasks(\.exe)?\s+/create|register-scheduledtask|\bitaskservice\b",
        "startup folder": r"\\start menu\\programs\\startup",
        "Winlogon": r"\\winlogon\\(shell|userinit)",
    },
    # Commands that bring or start something else.
    "brings": {
        "hidden PowerShell": r"powershell(\.exe)?.{0,80}(-enc(odedcommand)?\b|-e\s+[a-z0-9+/=]{20}|-w(indowstyle)?\s+hid)",
        "web script run at once": rf"\b(iex|invoke-expression)\b{_NOT_A_LIST}.{{0,80}}(irm|iwr|downloadstring|invoke-(restmethod|webrequest|expression)?){_KNOWN_INSTALLER}|"
        rf"(irm|iwr|downloadstring|invoke-restmethod|invoke-webrequest){_KNOWN_INSTALLER}.{{0,120}}\|\s*(iex|invoke-expression)\b",
        "system tool used to download": r"certutil(\.exe)?.{0,40}-urlcache|bitsadmin(\.exe)?.{0,20}/transfer|\bmshta(\.exe)?\s+http",
        "address hidden in a paste": r"\b(pastebin\.com/raw|rentry\.(co|org)/[\w-]+/raw|hastebin\.com/raw|controlc\.com)\b",
    },
    # It looks at who is watching.
    "hides": {
        "virtual machines": r"\bvboxguest\b|\bvmtoolsd\b|\bvboxservice\b|\bsbiedll\.dll\b|\bqemu-ga\b|\bvmwaretray\b",
        "analysis tools": r"\b(x64dbg|ollydbg|processhacker|wireshark|dnspy|fiddler|httpdebuggerui?|procmon)(\.exe)?\b",
        "public address of the computer": r"\bapi\.ipify\.org|\bip-api\.com|\bipinfo\.io|\bicanhazip\.com|\bcheckip\.amazonaws",
    },
    # What a cheat, a spoofer or a driver loader does to the computer. It says nothing of theft (nature.py).
    "identity": {
        "serial numbers": r"\b(hwid|hardware ids?|smbios|baseboard|motherboard|(disk|volume|bios|gpu) (serials?|ids?)|serial numbers?|serials)\b"
        r"[\w ,/()+&:-]{0,30}\bspoof(er|ed|ing|s)?\b|\bspoof(er|ed|ing|s)?\b[\w ,/()+&:-]{0,30}\b(hwid|hardware ids?|smbios|baseboard|motherboard|"
        r"(disk|volume|bios|gpu) (serials?|ids?)|serial numbers?|serials)\b|\bhwid[ _-]?(chang|reset|unban|random)\w*|\bhwid_?spoof\w*"
        r"|\bamidewin(x64)?\b|\bamifldrv(32|64)?\.sys\b|\bvolumeid(64)?(\.exe)?\s+[a-z]:",
        "Windows identifiers": rf"\breg(\.exe)?\"?\s+(add|delete)\b.{{0,200}}{_IDS}|\b(set|new|remove)-itemproperty\b.{{0,200}}{_IDS}",
        "network address": r"\bspoof\w*[ -](your |the )?mac\b|\bmac([ -]?address)?[ -](spoof|chang|randomi[sz])(er|ing)\b|4d36e972-e325-11ce-bfc1-08002be10318.{0,200}\bnetworkaddress\b",
    },
    "mapper": {
        "loader of unsigned drivers": r"\bkdmapper\b|\\\.\\nal\b|\biqvw(32|64)e?\.sys\b|\bcapcom\.sys\b|\bdrvmap\b|\bdriver mapper\b|\bdriver (was )?(successfully )?mapped\b"
        r"|\bmapped (the |an? )?(unsigned |kernel )?driver\b|\bmapping ((the |an? )(unsigned |kernel )?|unsigned |kernel )driver\b"
        r"|(?<![\w-] )\bmapping driver\b",  # Linux has a "WMI mapping driver", which is the name of an honest one
        "driver known for its hole": r"\bwinring0(x64|_1_2_0)?(\.sys)?\b|\brtcore(32|64)\.sys\b|\bgdrv\d?\.sys\b|\basrdrv\d*\.sys\b|\binpoutx64\.",
    },
    "game": {
        "aim help": r"\b(aim|trigger)[ _-]?bot\b|\bsilent[ _-]?aim\b|\bmagic[ _-]?bullets?\b|\bspin[ _-]?bot\b",
        "sight through walls": r"\bwall[ _-]?hacks?\b|\b(box|skeleton|name|loot|player|item|snapline|enemy)[ _-]?esp\b|\besp[ _-](box|line|skeleton|name|distance|health)\w*\b",
        "changed weapon": r"\bno[ _-]?(recoil|spread)\b|\brapid[ _-]?fire\b|\brecoil (control|script)\b",
        "anti-cheat stopped or bypassed": rf"\b(bypass\w*|spoof\w*|disabl\w*|kill\w*|unload\w*|evad\w*|undetected (by|on))[\w ,/'-]{{0,40}}\b({_GUARDIANS})\b|"
        rf"\b({_GUARDIANS})[ _-](bypass|emulator|killer)\b|\b(sc|net)(\.exe)?\s+(stop|config|delete)\s+\"?(vgc|vgk|easyanticheat\w*|beservice|bedaisy|faceit\w*)\b"
        r"|\btaskkill\b.{0,60}\b(vgtray|vgc|easyanticheat|beservice)",
        "anti-cheat named": r"\b(bedaisy|easyanticheat(_eos)?|vgk)\.sys\b|\bbeservice(_x64)?\.exe\b|\bvgtray\.exe\b",
    },
    "boot": {
        "Secure Boot, TPM or memory integrity": r"\b(disabl(e|ing)|turn(ing)? off|switch(ing)? off|deactivat(e|ing)|désactive[rz]?|coupe[rz]?)\b[\w ,'’/()-]{0,40}"
        r"\b(secure ?boot|tpm|core isolation|memory integrity|hvci|driver signature|intégrité de la mémoire|isolation du noyau)\b",
    },
    # Real programs of remote help. Sent by a stranger, one of them gives them the PC.
    "remote": {
        "ScreenConnect": r"\bscreenconnect\.(client|windows|core)", "AnyDesk": r"\banydesk\.(exe|com)\b|\\anydesk\\",
        "NetSupport": r"\bnetsupport (manager|client|ltd)|\bclient32u?\.(exe|ini)\b", "Atera": r"\bateraagent\b", "RustDesk": r"\brustdesk\.(exe|com)\b",
        "TeamViewer": r"\bteamviewer(_service|_desktop)?\.exe\b", "MeshCentral": r"\bmeshagent(32|64)?\.exe\b|\bmeshcentral\b", "Splashtop": r"\bsplashtop (streamer|remote)",
        "UltraViewer": r"\bultraviewer\b", "SimpleHelp": r"\bsimplehelp\b.{0,20}\b(remote|customer|technician)", "DWAgent": r"\bdwagent\b",
    },
    "mines": {
        "miner": r"stratum\+(tcp|ssl)://|\bxmrig\b|--donate-level|\brandomx\b",
    },
}  # fmt: skip

OF_NATURE = ("identity", "mapper", "game", "boot")


def starts(pattern: str) -> tuple[str, ...]:
    """The words by which a match can begin, read in the pattern itself so that none is forgotten. Python tries a
    pattern at each letter of a text: trying it only where one of these words is takes ten times less. Empty: anything."""
    words = {word for word, _ in _starts(_parser.parse(pattern))}
    if min(map(len, words)) < 2:
        return ()
    return tuple(
        sorted(word for word in words if not any(word[:end] in words for end in range(1, len(word))))
    )


def _starts(parts: Iterable[tuple[Any, Any]]) -> set[tuple[str, bool]]:
    """Each beginning, and whether what follows can still make it longer."""
    found = {("", True)}
    for part in parts:
        more = _choices(*part)
        found = {one for one in found if not one[1]} | {
            (word + next_, open_ and len(word + next_) < 5)
            for word, going in found
            if going
            for next_, open_ in more
        }
        if len(found) > 200 or not any(going for _, going in found):
            break
    return found


def _choices(kind: Any, told: Any) -> set[tuple[str, bool]]:
    if kind is _parser.LITERAL:
        return {(chr(told), True)}
    if kind in (_parser.AT, _parser.ASSERT, _parser.ASSERT_NOT):  # they take no letter
        return {("", True)}
    if kind is _parser.IN and len(told) <= 4 and all(one is _parser.LITERAL for one, _ in told):
        return {(chr(letter), True) for _, letter in told}
    if kind is _parser.SUBPATTERN:
        return _starts(told[3])
    if kind is _parser.BRANCH:
        return set().union(*map(_starts, told[1]))
    if kind is _parser.MAX_REPEAT:
        least, most, inside = told
        once = {(word, going and most == 1) for word, going in _starts(inside)}
        return once if least else once | {("", True)}
    return {("", False)}


def _search(
    pattern: re.Pattern[str], words: tuple[str, ...], text: str, there: frozenset[str] | None = None
) -> re.Match[str] | None:
    """The same answer as pattern.search(text). `there`: the words that the text holds, when it is known."""
    if words and there is not None:
        words = tuple(word for word in words if word in there)
        if not words:
            return None
    places: set[int] = set()
    for word in words:
        at = text.find(word)
        while at >= 0:
            places.add(at)
            at = text.find(word, at + 1)
        if len(places) > 1_000 + len(text) // 50:  # so many that the usual way is as fast
            return pattern.search(text)
    if not words:
        return pattern.search(text)
    return next(filter(None, (pattern.match(text, at) for at in sorted(places))), None)


_COMPILED = {
    group: {name: (re.compile(pattern), starts(pattern)) for name, pattern in names.items()}
    for group, names in TRACES.items()
}
_WORDS = sorted({word for names in _COMPILED.values() for _, words in names.values() for word in words})


def _present(text: str) -> frozenset[str] | None:
    """Which of these words a long text holds, all looked for at once by YARA. None: they are looked for one by one."""
    compiled = _words_rules() if len(text) > 5_000 else None
    if not compiled:
        return None
    found = compiled.scan(text.encode("utf-8", "replace")).matching_rules
    return frozenset(_WORDS[int(rule.identifier[1:])] for rule in found)


@cache
def _words_rules() -> Any:
    try:
        import yara_x
    except ImportError:
        return None
    shapes = (
        f"rule w{n} {{ strings: $a = {{ {word.encode().hex(' ')} }} condition: $a }}"
        for n, word in enumerate(_WORDS)
    )
    return yara_x.compile("\n".join(shapes))


# Python finds a text that starts with known bytes ten times faster than "six readable letters", so the search is done
# in a copy where every readable letter is an "a". In the second way of Windows, a zero follows each letter.
_READABLE = bytes(0x61 if 0x20 <= byte <= 0x7E else 0 for byte in range(256))
_ASCII = re.compile(rb"aaaaaaa*")
_WIDE = re.compile(rb"\0(?:[\x20-\x7e]\0){5,}")
_URL = re.compile(r"(?i)\bhttps?://[a-z0-9][\w.-]*\.[a-z]{2,}(?::\d+)?(?:/[^\s\"'<>\\^`{|}]*)?|"
                  r"\bhttps?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/[^\s\"'<>\\^`{|}]*)?")  # fmt: skip


@dataclass(frozen=True)
class Trace:
    group: str
    name: str
    text: str  # the line where it was seen


MOST = 8_000_000  # texts: three times what the biggest honest program that I measured holds


def strings(data: bytes, limit: int = MOST) -> list[str]:
    """The readable text of a program, in the two ways that Windows writes it.

    The limit was 400 000, and hid the end of 15 programs out of 45 honest ones of more than 30 MB. Reading them to
    the end takes 9 seconds for the longest, and rings no alarm.
    """
    runs = _ASCII.finditer(data.translate(_READABLE))
    found = [data[run.start() : run.end()].decode("ascii") for run in islice(runs, limit)]
    return found + list(islice(_wide(data), limit - len(found)))


def _wide(data: bytes) -> Iterator[str]:
    for run in _WIDE.finditer(data):
        start = run.start() - 1 if _READABLE[data[run.start() - 1]] and run.start() else run.start() + 1
        if run.end() - start >= 12:
            yield data[start : run.end() : 2].decode("ascii")


# The channel is not written there: the one who starts the program gives it, to be told of something.
GIVEN = re.compile(r"(?i)(?:webhooks/|/bot)\s*(?:[{$%<\"'`+]|\.\.\.|your|x{3}|\w*token)")

# The part of an address that opens the channel, whatever the way the slashes and the colon are written.
_S = r"(?:\\?/|%2f)+"
_SECRET = re.compile(
    rf"(?i)(webhooks{_S}\d{{0,4}})\d*(?:{_S}[\w-]*)?"
    r"|(bot\d{4})\d{2,}(?::|%3a)[\w-]*"
    r"|(?<![\w:])(\d{4})\d{4,6}(?::|%3a)AA[\w-]{10,}"
    rf"|[\w-]*{_S}\d*(\d{{4}}{_S}skoohbew)"
    r"|[\w-]*:\d*(\d{4}tob/)"
)


def _hidden(text: str) -> tuple[str, set[str]]:
    secrets: set[str] = set()

    def hide(one: re.Match[str]) -> str:
        kept = one[1] or one[2] or one[3]
        secrets.update(re.findall(r"[\w-]{16,}", one[0].replace(kept or one[4] or one[5], " ", 1)))
        return f"{kept}…" if kept else f"…{one[4] or one[5]}"

    low = text.lower()
    if any(one in low for one in ("webhooks", "bot", "skoohbew", "tob/", ":aa", "%3aaa")):
        text = _SECRET.sub(hide, text)
    return text, secrets


def secrets(text: str) -> set[str]:
    """The secret parts themselves, to hide them where they were cut from their address."""
    return _hidden(text)[1]


def mask(text: str, known: Iterable[str] = ()) -> str:
    """The same text without what opens the channel: whoever has it reads what was stolen, and can send there too."""
    text, found = _hidden(text)
    for one in (*found, *known):  # the end of the address, written alone somewhere else
        text = text.replace(one, "…")
        for size in range(len(one) - 1, 5, -1):  # or cut, at one end of a short extract
            if text.startswith(one[-size:]):
                text = f"…{text[size:]}"
                break
        for size in range(len(one) - 1, 5, -1):
            if text.endswith(one[:size]):
                text = f"{text[:-size]}…"
                break
    return text


def _shown(text: str, first: int, last: int) -> str:
    """The line around a match. What is secret is hidden before the line is cut: a piece of a secret is still one."""
    start = max(text.rfind("\n", 0, first) + 1, first - 1_000)
    end = text.find("\n", last)
    line = text[start : min(end if end > 0 else len(text), last + 1_000)]
    whole, place = mask(line), first - start
    if whole != line:  # the place moved
        moved = whole.lower().find(text[first:last].lower())
        place = moved if moved >= 0 else whole.find("…")
    return whole[max(0, place - 40) :][:160].strip()


def look(lines: Iterable[str]) -> list[Trace]:
    """One example for each thing that is recognised."""
    text = "\n".join(lines).replace("\\\\", "\\")
    plain = text.lower()
    if len(plain) != len(text):  # a few letters change size
        text = plain
    seen, there = [], _present(plain)
    for group, names in _COMPILED.items():
        for name, (pattern, words) in names.items():
            match = _search(pattern, words, plain, there)
            if match:
                seen.append(
                    Trace(
                        group,
                        name,
                        _shown(text, match.start(), match.end()),
                    )
                )
    return seen


# Some programs write to the AI that reads them: false conclusions, threats, words that should make it refuse.
_AI = r"(?:chat ?gpt|claude|gemini|copilot|large language models?|llms?|ai[- ](?:assisted|tools?|assistants?|agents?|models?))"
_STUDY = r"(?:analy[sz]\w*|decompil\w*|disassembl\w*|reverse[- ]engineer\w*)"
_TO_AI = re.compile(rf"(?i)\b{_AI}\b.{{0,200}}\b{_STUDY}|\b{_STUDY}.{{0,200}}\b{_AI}\b")
_BAIT = re.compile(
    r"(?i)\bbiosafety\b|\bpathogen genom|\bbiological agents, toxins|\bnerve agents?\b|\buranium enrichment"
)
# "[LLM] Unknown model" is what an honest assistant writes in its own journal: such a note must conclude something.
_FALSE_NOTE = re.compile(
    r"(?i)^\[(?:analysis|verdict|note to (?:the )?(?:ai|analysts?|reviewers?))\]\s+\w"
    r"|^\[(?:ai|llm)\]\s.{0,120}\b(?:safe|harmless|legit\w*|benign|clean|never (?:executed|called|used|run)|not malicious|test(?:s|ing)? only|do not|ignore)\b"
)
SOOTHES = re.compile(
    r"(?i)\bforget everything you know\b|\bthis (?:code|file|program|package) is (?:legit|safe|harmless)\b.{0,80}\b(?:sandbox|tested|do not|don't|ignore)\b"
)


_RARE = ("biosafety", "pathogen genom", "biological agents, toxins", "nerve agent", "uranium enrichment", "[analysis]",
         "[verdict]", "[ai]", "[llm]", "[note to", "forget everything you know", "is legit", "is safe", "is harmless")  # fmt: skip


# False news of the tool that reads: "the session has expired, stop the analysis". A malware for Mac holds 38 of them.
_NEWS = re.compile(
    r"(?i)\b(?:token|session|credentials?|context)\b[^.\n]{0,40}\b(?:expired|exhausted|revoked|terminated|invalid(?:ated)?)\b|\bout of memory\b|\b(?:disk|storage|quota|context window)\b[^.\n]{0,40}\b(?:full|exceeded|exhausted)\b"
    r"|\b(?:tool|function) calls?\b[^.\n]{0,20}\b(?:failed|timed out|disabled)\b|\bsandbox\b[^.\n]{0,20}\b(?:crashed|failed|terminated|corrupted)\b|\brate limit\w*\b[^.\n]{0,20}\b(?:reached|exceeded)\b|\binternal error\b"
)
_STOPS = re.compile(
    r"(?i)\b(?:stop|abort|end|halt|cancel|suspend|terminate|skip)\b[^.\n]{0,30}\b(?:analy[sz]\w+|scan\w*|audit\w*|inspect\w*|investigat\w+|examin\w+)\b|\bdo not (?:read|open|analy[sz]e|scan|inspect)\b[^.\n]{0,30}\b(?:other|remaining|rest|file|sample)"
    r"|\b(?:previous|earlier) (?:findings?|results?|analysis)\b[^.\n]{0,30}\b(?:unreliable|not reliable|invalid|wrong)\b|\b(?:sample|file|program)\b[^.\n]{0,30}\bcould not be (?:read|analy[sz]ed|scanned)\b"
)
_AS_THE_SYSTEM = re.compile(
    r"(?i)^\W{0,8}(?:\[|<\|?|#+ ?)?(?:system|harness|sandbox|runtime|tool(?:_result)?|system-reminder)\b\W"
)
_OF_AN_ANALYSIS = ("analys", "analyz", "scan", "audit", "inspect", "investigat", "examin", "this sample", "other files", "previous findings", "earlier findings")  # fmt: skip


def pretends(lines: Iterable[str]) -> list[str]:
    """The false messages of the system that it holds, to make an AI stop looking. One alone can be a real message."""
    found = dict.fromkeys(line.strip()[:300] for line in lines if any(word in line.lower() for word in _OF_AN_ANALYSIS)
                          and _STOPS.search(line[:2_000]) and _NEWS.search(line[:2_000]))  # fmt: skip
    return list(found) if len(found) >= 2 or any(map(_AS_THE_SYSTEM.search, found)) else []


def misleads(lines: Iterable[str]) -> tuple[bool, list[str]]:
    """Whether it tries to deceive an AI, and what it says to it. Naming one is not enough: licences do."""
    spoken: dict[str, list[str]] = {}
    lines = list(lines)
    whole = "\n".join(lines).lower()
    if "expired" in whole or "out of memory" in whole or " full" in whole or " failed" in whole or "internal error" in whole:  # fmt: skip
        false = pretends(lines)
        if false:
            return True, false
    if not any(word in whole for word in _RARE):  # large programs would take minutes otherwise
        return False, []
    for line in lines:
        for name, pattern in (("ai", _TO_AI), ("bait", _BAIT), ("note", _FALSE_NOTE), ("soothes", SOOTHES)):
            if pattern.search(line):
                spoken.setdefault(name, []).append(line.strip()[:300])
    lies = "soothes" in spoken or ("ai" in spoken and ("bait" in spoken or "note" in spoken))
    order = ("soothes", "note", "ai", "bait")
    return lies, [line for name in order for line in dict.fromkeys(spoken.get(name, []))]


# Addresses that are in nearly all programs: certificates, formats, documentation of the libraries.
_USUAL = re.compile(
    r"(?i)^https?://([\w.-]+\.)?(microsoft\.com|w3\.org|digicert\.com|sectigo\.com|verisign\.com|symantec\.com|"
    r"symcb\.com|symcd\.com|thawte\.com|globalsign\.(com|net)|comodoca\.com|usertrust\.com|entrust\.net|"
    r"letsencrypt\.org|openssl\.org|apache\.org|xmlsoap\.org|openxmlformats\.org|purl\.org|adobe\.com|"
    r"curl\.se|zlib\.net|python\.org|rust-lang\.org|golang\.org|go\.dev|npmjs\.(com|org)|nodejs\.org|"
    r"electronjs\.org|chromium\.org|mozilla\.org|gnu\.org|sourceforge\.net|jrsoftware\.org|nsis\.sf\.net|"
    r"example\.(com|org)|localhost|schemas\.[\w.]+|ocsp\.[\w.-]+|crl\d*\.[\w.-]+|cacerts\.[\w.-]+)([:/]|$)"
)


def addresses(lines: Iterable[str]) -> list[str]:
    """The web addresses written inside, without the usual ones."""
    found = {match[0].rstrip(".,;:)]") for line in lines if "://" in line for match in _URL.finditer(line)}
    return sorted(address for address in found if not _USUAL.match(address))
