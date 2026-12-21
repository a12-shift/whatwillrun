"""Commands that destroy something or lower the guard of the computer, in any language."""

from __future__ import annotations

import re

_PRECIOUS = {
    "", "/home", "/home/user", "/root", "/etc", "/usr", "/var", "/boot", "/bin", "/lib", "/opt", "/system",
    "/users", "/users/user", "c:", "c:/windows", "c:/windows/system32", "c:/users", "c:/users/user", "d:",
}  # fmt: skip
_DISK = re.compile(
    r"^(\\\\\.\\physicaldrive\d+|/dev/(sd[a-z]|hd[a-z]|vd[a-z]|nvme\d+n\d+|r?disk\d+|mmcblk\d+)\d*)$"
)
_GUARDS = (
    r"\b(ufw|firewalld|apparmor|auditd|iptables|nftables|clamav\S*|falcon-sensor|ossec\S*|wazuh-agent)\b"
)


def _place(word: str) -> str:
    word = word.lower().replace("\\", "/").removesuffix("*.*").rstrip("*").rstrip("/")
    return word if word != "." else "./"


def check(name: str, words: list[str]) -> tuple[str, str] | None:
    """The sign to report, with what was asked. None for an ordinary command."""
    text = " ".join([name, *words])
    low = " ".join(words).lower()
    options = [word.lower() for word in words if re.match(r"[-/]\w", word)]
    if name in ("rm", "rd", "rmdir", "del", "erase", "remove-item"):
        every = any(re.fullmatch(r"-\w*r\w*|--recursive|/s|-recurse", option) for option in options)
        wanted = [word for word in words if not re.match(r"-|/[a-z]$", word.lower()) and word]
        if "--no-preserve-root" in words or (every and any(_place(word) in _PRECIOUS for word in wanted)):
            return "destroys_data", text
    elif name == "dd":
        target = next((word[3:] for word in words if word.startswith("of=")), "")
        if _DISK.match(target.lower()):
            return ("destroys_data" if re.search(r"if=/dev/(zero|u?random)", low) else "writes_disk"), text
    elif name.startswith("mkfs") or name in ("shred", "wipefs", "blkdiscard"):
        if any(_DISK.match(word.lower()) for word in words):
            return "destroys_data", text
    elif name == "format" and re.search(r"\b[a-z]:", low):
        return "destroys_data", text
    elif name in ("clear-disk", "format-volume"):
        return "destroys_data", text
    elif (
        (name == "vssadmin" and re.search(r"\bdelete\b.*\bshadows\b|\bresize\b.*\bshadowstorage\b", low))
        or (name == "wmic" and re.search(r"\bshadowcopy\b.*\bdelete\b", low))
        or (name == "wbadmin" and "delete" in low)
        or (
            name == "bcdedit" and re.search(r"recoveryenabled\s+(no|off|0)|bootstatuspolicy\s+ignoreall", low)
        )
        or (name == "cipher" and "/w" in low)
    ):
        return "destroys_data", text
    elif (
        (name == "ufw" and "disable" in low)
        or (name == "setenforce" and re.search(r"\b0\b|permissive", low))
        or (name == "iptables" and re.fullmatch(r"(-t \w+ )?(-f|--flush)( \w+)?|-p input accept", low))
        or (name == "spctl" and re.search(r"--(master|global)-disable", low))
        or (name == "csrutil" and "disable" in low)
        or (
            name in ("systemctl", "service")
            and re.search(r"\b(stop|disable|mask)\b", low)
            and re.search(_GUARDS, low)
        )
    ):
        return "protection_off", text
    return None
