"""What each signal means, and the signs that are searched in the text of a script."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

PROOF, SERIOUS, NOTE = "proof", "serious", "note"


@dataclass(frozen=True)
class Rule:
    level: str
    family: str


RULES: dict[str, Rule] = {
    # One of them is enough: an ordinary installer has no reason to do it.
    "antivirus_off": Rule(PROOF, "evasion"),
    "amsi_bypass": Rule(PROOF, "evasion"),
    "encrypted_code": Rule(PROOF, "hidden"),
    "runs_from_excluded_folder": Rule(PROOF, "evasion"),
    "remote_control": Rule(PROOF, "control"),
    "page_as_program": Rule(PROOF, "hidden"),
    "fake_check": Rule(PROOF, "lure"),
    "steals_and_sends": Rule(PROOF, "theft"),
    "known_malware": Rule(PROOF, "reputation"),
    # Two of them from two different families are enough.
    "antivirus_exclusion": Rule(SERIOUS, "evasion"),
    "protection_off": Rule(SERIOUS, "evasion"),
    "quarantine_removed": Rule(SERIOUS, "evasion"),
    "erases_traces": Rule(SERIOUS, "evasion"),
    "hidden_window": Rule(SERIOUS, "evasion"),
    "password_archive": Rule(SERIOUS, "evasion"),
    "different_answer": Rule(SERIOUS, "evasion"),
    "encoded_command": Rule(SERIOUS, "hidden"),
    "encoded_code": Rule(SERIOUS, "hidden"),
    "encoded_file": Rule(SERIOUS, "hidden"),
    "hidden_code": Rule(SERIOUS, "hidden"),
    "disguised_command": Rule(SERIOUS, "hidden"),
    "lookalike_letters": Rule(SERIOUS, "hidden"),
    "invisible_text": Rule(SERIOUS, "hidden"),
    "padding": Rule(SERIOUS, "hidden"),
    "memory_program": Rule(SERIOUS, "hidden"),
    "remote_library": Rule(SERIOUS, "hidden"),
    "runs_downloaded_code": Rule(SERIOUS, "hidden"),
    "reads_secrets": Rule(SERIOUS, "theft"),
    "chat_webhook": Rule(SERIOUS, "theft"),
    "takes_screenshot": Rule(SERIOUS, "theft"),
    "records_keys": Rule(SERIOUS, "theft"),
    "asks_password": Rule(SERIOUS, "theft"),
    "starts_with_computer": Rule(SERIOUS, "persistence"),
    "raw_address": Rule(SERIOUS, "origin"),
    "file_drop": Rule(SERIOUS, "origin"),
    "owner_without_history": Rule(SERIOUS, "origin"),
    "detected": Rule(SERIOUS, "reputation"),
    "mines_coins": Rule(SERIOUS, "abuse"),
    # Worth knowing, common in honest installers.
    "installs_service": Rule(NOTE, "persistence"),
    "asks_admin": Rule(NOTE, "control"),
    "sends_data": Rule(NOTE, "theft"),
    "plain_http": Rule(NOTE, "origin"),
    "short_link": Rule(NOTE, "origin"),
    "page_for_browsers": Rule(NOTE, "evasion"),
    "doubt": Rule(NOTE, "reputation"),
    "never_seen": Rule(NOTE, "reputation"),
}

_TEXT = {
    "amsi_bypass": r"amsi(utils|initfailed|scanbuffer|context|session)|amsi\.dll",
    "reads_secrets": r"\blogin data\b|\\local state\b|logins\.json|key4\.db|cookies\.sqlite|local storage[\\/]+leveldb"
    r"|wallet\.dat|nkbihfbeogaeaoehlefnkodbefgpgknn|(exodus|electrum|atomic)[\\/]+(exodus\.)?wallets?"
    r"|\bid_(rsa|ed25519)\b(?!\.pub)|\.aws[\\/]credentials|login\.keychain|telegram desktop[\\/]+tdata"
    r"|\.git-credentials|find-generic-password",
    "chat_webhook": r"discord(app)?\.com/api/(v\d+/)?webhooks/|api\.telegram\.org/bot",
    "records_keys": r"getasynckeystate|setwindowshookex",
    "memory_program": r"virtualalloc(ex)?\b|createremotethread|writeprocessmemory|ntmapviewofsection|memfd_create",
    "mines_coins": r"stratum\+(tcp|ssl)://|\bxmrig\b",
    "runs_downloaded_code": r"\b(exec|eval)\s*\(\s*(compile\()?[^\n]{0,80}(requests\.get|urlopen|urllib|http\.get|fetch\()"
    r"|(exec|execSync|spawn|system|popen)\s*\([^\n]{0,60}(curl|wget|powershell|mshta)[^\n]{0,120}https?://",
}  # fmt: skip
_COMPILED = {rule: re.compile(pattern, re.IGNORECASE) for rule, pattern in _TEXT.items()}

_FILE_DROPS = re.compile(
    r"(?i)^(.*\.)?(pastebin\.com|paste\.ee|hastebin\.com|rentry\.(co|org)|dpaste\.com|ghostbin\.\w+|transfer\.sh|"
    r"file\.io|gofile\.io|catbox\.moe|litterbox\.catbox\.moe|anonfiles?\.com|temp\.sh|0x0\.st|tmpfiles\.org|"
    r"cdn\.discordapp\.com|media\.discordapp\.net|mediafire\.com|mega\.nz|sendspace\.com|ngrok(-free)?\.(io|app|dev)|"
    r"trycloudflare\.com|webhook\.site|bitbin\.it|ufile\.io|workupload\.com|uploadfiles?\.io)$"
)
_SHORT = re.compile(
    r"(?i)^(bit\.ly|tinyurl\.com|t\.co|is\.gd|cutt\.ly|rb\.gy|goo\.gl|ow\.ly|shorturl\.at|s\.id|t\.ly|v\.gd|"
    r"rebrand\.ly|tiny\.cc|bl\.ink|grabify\.link|iplogger\.\w+)$"
)


def scan_text(text: str) -> list[tuple[str, int, str]]:
    """Signs that need no understanding of the script: (rule, line, evidence)."""
    found = []
    for rule, pattern in _COMPILED.items():
        match = pattern.search(text)
        if match:
            start = text.rfind("\n", 0, match.start()) + 1
            end = text.find("\n", match.end())
            row = text[max(start, match.start() - 80) : end if end >= 0 else len(text)].strip()
            found.append((rule, text.count("\n", 0, match.start()) + 1, row[:160]))
    return found


def check_address(url: str) -> list[tuple[str, str]]:
    """What an address says by itself: (rule, evidence)."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
    except ValueError:
        return []
    found = []
    try:
        ipaddress.ip_address(host)
        found.append(("raw_address", host))
    except ValueError:
        if _FILE_DROPS.match(host):
            found.append(("file_drop", host))
        elif _SHORT.match(host):
            found.append(("short_link", host))
    if parts.scheme == "http":
        found.append(("plain_http", url[:120]))
    return found
