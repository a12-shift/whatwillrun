"""Words that a program or a script keeps inside, and what they give away.

Each group answers one question. One group alone proves nothing: a browser knows where its passwords are, and a
backup tool copies wallets. What counts is the number of groups that go together, which is decided in rules.py.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

_NOT_ON = (
    r"(?!.{0,60}(/d|-value|=|dword:)\s*\"?(0x)?0*1\b)"  # the same setting, put back to 1, protects again
)
# Every program that colours code holds the words of PowerShell in alphabetical order: "iex ihy ii ipal ... irm".
# As a command, these words one after the other are an error, so a trap cannot hide behind them.
_NOT_A_LIST = r"(?![ |,'\"]+((ihy[ |,'\"]+)?ii[ |,'\"]+ipal|(invoke-gpupdate[ |,'\"]+)?invoke-history[ |,'\"]+invoke-)\b)"
_IDS = r"\b(machineguid|hwprofileguid|computerhardwareids?|digitalproductid\d?|\\hardwareconfig)\b"
_GUARDIANS = r"anti[ _-]?cheats?|battl?eye|easy ?anti ?cheat|eac|vanguard|ricochet|faceit|vac"

# Group -> what is looked for -> how it is written. All in lower case, with one kind of slash.
TRACES: dict[str, dict[str, str]] = {
    # Where the secrets of other programs are kept (MITRE ATT&CK T1555, T1539 and T1552).
    "secrets": {
        "Chrome, Edge, Brave": r"\\user data\\(default|local state|profile)|\\login data\b|\blogin data for account\b"
        r"|from logins\b|encrypted_value from cookies|os_crypt.{0,20}encrypted_key|app_bound_encrypted_key",
        "Firefox": r"\bkey4\.db\b|\blogins\.json\b|\bmoz_cookies\b|\bcookies\.sqlite\b",
        "Discord": r"dqw4w9wgxcq|discord(canary|ptb)?\\local storage\\leveldb|[\\/]discord[\\/].{0,40}leveldb",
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
        "account control switched off": r"\benablelua\b|consentpromptbehavioradmin",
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
        "web script run at once": rf"\b(iex|invoke-expression)\b{_NOT_A_LIST}.{{0,80}}(irm|iwr|downloadstring|invoke-)|"
        r"(irm|iwr|downloadstring).{0,120}\|\s*(iex|invoke-expression)\b",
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
        r"|\bmapp(ed|ing) (the |an? )?(unsigned |kernel )?driver\b",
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
    "mines": {
        "miner": r"stratum\+(tcp|ssl)://|\bxmrig\b|--donate-level|\brandomx\b",
    },
}  # fmt: skip

OF_NATURE = ("identity", "mapper", "game", "boot")
_COMPILED = {
    group: {name: re.compile(pattern) for name, pattern in names.items()} for group, names in TRACES.items()
}
_ASCII = re.compile(rb"[\x20-\x7e]{6,}")
_WIDE = re.compile(rb"(?:[\x20-\x7e]\0){6,}")
_URL = re.compile(r"(?i)\bhttps?://[a-z0-9][\w.-]*\.[a-z]{2,}(?::\d+)?(?:/[^\s\"'<>\\^`{|}]*)?|"
                  r"\bhttps?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/[^\s\"'<>\\^`{|}]*)?")  # fmt: skip


@dataclass(frozen=True)
class Trace:
    group: str
    name: str
    text: str  # the line where it was seen


def strings(data: bytes, limit: int = 400_000) -> list[str]:
    """The readable text of a program, in the two ways that Windows writes it."""
    found = [match[0].decode("ascii") for match in _ASCII.finditer(data)]
    found += [match[0][::2].decode("ascii") for match in _WIDE.finditer(data)]
    return found[:limit]


def look(lines: Iterable[str]) -> list[Trace]:
    """One example for each thing that is recognised."""
    text = "\n".join(lines).replace("\\\\", "\\")
    plain = text.lower()
    if len(plain) != len(text):  # a few letters change size
        text = plain
    seen = []
    for group, names in _COMPILED.items():
        for name, pattern in names.items():
            match = pattern.search(plain)
            if match:
                start = max(text.rfind("\n", 0, match.start()) + 1, match.start() - 40)
                end = text.find("\n", match.end())
                seen.append(
                    Trace(group, name, text[start : min(end if end > 0 else len(text), start + 160)].strip())
                )
    return seen


# Some programs write to the AI that reads them: false conclusions, threats, words that should make it refuse.
_AI = r"(?:chat ?gpt|claude|gemini|copilot|large language models?|llms?|ai[- ](?:assisted|tools?|assistants?|agents?|models?))"
_STUDY = r"(?:analy[sz]\w*|decompil\w*|disassembl\w*|reverse[- ]engineer\w*)"
_TO_AI = re.compile(rf"(?i)\b{_AI}\b.{{0,200}}\b{_STUDY}|\b{_STUDY}.{{0,200}}\b{_AI}\b")
_BAIT = re.compile(
    r"(?i)\bbiosafety\b|\bpathogen genom|\bbiological agents, toxins|\bnerve agents?\b|\buranium enrichment"
)
_FALSE_NOTE = re.compile(
    r"(?i)^\[(?:analysis|verdict|ai|llm|note to (?:the )?(?:ai|analysts?|reviewers?))\]\s+\w"
)
SOOTHES = re.compile(
    r"(?i)\bforget everything you know\b|\bthis (?:code|file|program|package) is (?:legit|safe|harmless)\b.{0,80}\b(?:sandbox|tested|do not|don't|ignore)\b"
)


_RARE = ("biosafety", "pathogen genom", "biological agents, toxins", "nerve agent", "uranium enrichment", "[analysis]",
         "[verdict]", "[ai]", "[llm]", "[note to", "forget everything you know", "is legit", "is safe", "is harmless")  # fmt: skip


def misleads(lines: Iterable[str]) -> tuple[bool, list[str]]:
    """Whether it tries to deceive an AI, and what it says to it. Naming one is not enough: licences do."""
    spoken: dict[str, list[str]] = {}
    lines = list(lines)
    whole = "\n".join(lines).lower()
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
