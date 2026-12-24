"""What each signal means, and the signs that are searched in the text of a script."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from .normalize import LOOKALIKES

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
    "destroys_data": Rule(PROOF, "damage"),
    "answer_as_code": Rule(PROOF, "hidden"),
    "picture_as_code": Rule(PROOF, "hidden"),
    "runs_in_memory": Rule(PROOF, "hidden"),
    "remote_library": Rule(PROOF, "hidden"),
    "fake_address": Rule(PROOF, "lure"),
    "hides_itself": Rule(PROOF, "hidden"),
    "known_malware": Rule(PROOF, "reputation"),
    # Two of them from two different families are enough.
    "antivirus_exclusion": Rule(SERIOUS, "evasion"),
    "protection_off": Rule(SERIOUS, "evasion"),
    "quarantine_removed": Rule(SERIOUS, "evasion"),
    "erases_traces": Rule(SERIOUS, "hidden"),
    "moves_data": Rule(SERIOUS, "damage"),
    "hidden_window": Rule(SERIOUS, "evasion"),
    "hidden_file": Rule(SERIOUS, "evasion"),
    "password_archive": Rule(SERIOUS, "hidden"),
    "different_answer": Rule(SERIOUS, "lure"),
    "encoded_command": Rule(SERIOUS, "hidden"),
    "encoded_code": Rule(SERIOUS, "hidden"),
    "encoded_file": Rule(SERIOUS, "hidden"),
    "hidden_code": Rule(SERIOUS, "hidden"),
    "disguised_command": Rule(SERIOUS, "hidden"),
    "lookalike_letters": Rule(SERIOUS, "hidden"),
    "invisible_text": Rule(SERIOUS, "hidden"),
    "padding": Rule(SERIOUS, "hidden"),
    "memory_program": Rule(SERIOUS, "hidden"),
    "runs_downloaded_code": Rule(SERIOUS, "hidden"),
    "reads_secrets": Rule(SERIOUS, "theft"),
    "chat_webhook": Rule(SERIOUS, "theft"),
    "takes_screenshot": Rule(SERIOUS, "theft"),
    "records_keys": Rule(SERIOUS, "theft"),
    "asks_password": Rule(SERIOUS, "theft"),
    "starts_with_computer": Rule(SERIOUS, "persistence"),
    "loads_everywhere": Rule(SERIOUS, "persistence"),
    "opens_the_door": Rule(SERIOUS, "control"),
    "writes_disk": Rule(SERIOUS, "damage"),
    "raw_address": Rule(SERIOUS, "origin"),
    "file_drop": Rule(SERIOUS, "origin"),
    "owner_without_history": Rule(SERIOUS, "origin"),
    "new_hand": Rule(SERIOUS, "origin"),
    "detected": Rule(SERIOUS, "reputation"),
    "disputed_sample": Rule(SERIOUS, "reputation"),
    "revoked_certificate": Rule(SERIOUS, "reputation"),
    "mines_coins": Rule(SERIOUS, "abuse"),
    # Worth knowing, common in honest installers.
    "installs_service": Rule(NOTE, "persistence"),
    "adds_source": Rule(NOTE, "origin"),
    "asks_admin": Rule(NOTE, "control"),
    "sends_data": Rule(NOTE, "theft"),
    "plain_http": Rule(NOTE, "origin"),
    "short_link": Rule(NOTE, "origin"),
    "page_for_browsers": Rule(NOTE, "evasion"),
    "better_known": Rule(NOTE, "origin"),
    "other_fingerprint": Rule(NOTE, "origin"),
    "doubt": Rule(NOTE, "reputation"),
    "never_seen": Rule(NOTE, "reputation"),
    "rarely_seen": Rule(NOTE, "reputation"),
    "closed_archive": Rule(NOTE, "reputation"),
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
    "remote_control": r"socket\.socket\((?s:.{0,400}?)(dup2\(|pty\.spawn|/bin/(ba)?sh)|fsockopen\([^\n]{0,200}/bin/(ba)?sh"
    r"|use socket;[^\n]{0,400}exec\b|net\.sockets\.tcpclient\((?s:.{0,900}?)(\biex\b|invoke-expression)",
    "disguised_command": r"(\[char\]\s*\(?\d+\)?\s*\+\s*){6,}|\[char\[\]\]\s*\(?\s*@?\(?\s*(\d+\s*,\s*){10,}"
    r"|\b([a-z]\^){3,}[a-z]|(%\w+:~-?\d+(,-?\d+)?%){4,}",
    "encoded_code": r"\b(exec|eval)\s*\(\s*(compile\()?\s*(__import__\(['\"])?"
    r"(base64|codecs|zlib|marshal|bytes\.fromhex|atob)\b",
    "mines_coins": r"stratum\+(tcp|ssl)://|\bxmrig\b",
    "runs_downloaded_code": r"\b(exec|eval)\s*\(\s*(compile\()?[^\n]{0,80}(requests\.get|urlopen|urllib|http\.get|fetch\()"
    r"|(exec|execSync|spawn|system|popen)\s*\([^\n]{0,60}(curl|wget|powershell|mshta)[^\n]{0,120}https?://",
}  # fmt: skip
_COMPILED = {rule: re.compile(pattern, re.IGNORECASE) for rule, pattern in _TEXT.items()}
# To name a key so that a program opens a connection with it, or to look whether it is there, takes nothing.
# Nor does a comment.
_NAMED = re.compile(
    r"(?im)\b(?:ssh|scp|sftp|rsync|git|mosh)\b[^\n|;&]{0,200}?\s-i\s+\S{1,200}|\bssh-(?:add|keygen|copy-id)\b[^\n|;&]{0,300}|\b(?:chmod|chown|mkdir|touch|stat)\b[^\n|;&]{0,300}"
    r"|\[\[?\s{1,9}!?\s{0,9}-[a-z]\s{1,9}[^\]\n]{0,300}\]|\b(?:key_filename|identity_?file|private_key_file)\b\s{0,9}[\"']?\s{0,9}[=:]\s{0,9}[^\n,)]{0,300}"
    r"|\b(?:exists|isfile|existssync)\([^\n)]{0,300}\)|^[ \t]{0,200}#(?!!)[^\n]*"
)
_PUBLIC = re.compile(r"[^\s\"'`]{0,200}\.pub\b")
_ASKED = re.compile(r"[^()\n]{0,200}\)?\s{0,9}\.(?:exists|is_file|is_dir)\(\)")


def without_named_keys(text: str) -> str:
    """The same text, line for line, where the keys that are only named no longer look like keys that are read."""
    text = _NAMED.sub(" ", text)
    if ".pub" in text:
        text = _PUBLIC.sub(" ", text)
    return (
        _ASKED.sub(" ", text) if ".exists()" in text or ".is_file()" in text or ".is_dir()" in text else text
    )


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


def fake_name(host: str) -> str:
    """A site name that imitates another one with letters of another alphabet: "real -> imitated"."""
    for label in host.split("."):
        try:
            real = label[4:].encode("ascii").decode("punycode") if label.lower().startswith("xn--") else label
        except (UnicodeError, ValueError):
            continue
        plain = real.translate(LOOKALIKES)
        if real != plain and plain.isascii():
            return f"{real} -> {plain}"
    return ""


def scan_text(text: str) -> list[tuple[str, int, str]]:
    """Signs that need no understanding of the script: (rule, line, evidence)."""
    found = []
    whole = text
    for rule, pattern in _COMPILED.items():
        text = without_named_keys(whole) if rule == "reads_secrets" and pattern.search(whole) else whole
        match = pattern.search(text)
        if match:
            start = text.rfind("\n", 0, match.start()) + 1
            end = text.find("\n", match.end())
            row = text[max(start, match.start() - 80) : end if end >= 0 else len(text)].strip()
            found.append((rule, text.count("\n", 0, match.start()) + 1, row[:160]))
    return found


def is_file_drop(url: str) -> bool:
    try:
        return bool(_FILE_DROPS.match(urlsplit(url).hostname or ""))
    except ValueError:
        return False


def check_address(url: str) -> list[tuple[str, str]]:
    """What an address says by itself: (rule, evidence)."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
    except ValueError:
        return []
    if parts.scheme in ("dns", "finger"):
        return [("answer_as_code", url[:120])]
    found = []
    shown = fake_name(host)
    if shown:
        found.append(("fake_address", shown))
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
