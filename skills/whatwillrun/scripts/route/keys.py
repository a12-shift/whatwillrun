"""The free keys of the person. None is needed: each one adds a source, with its own daily limit."""

from __future__ import annotations

import os
import sys

NAMES = {
    "virustotal": ("VT_API_KEY", "VIRUSTOTAL_API_KEY"),
    "abusech": ("ABUSECH_AUTH_KEY",),
    "github": ("GITHUB_TOKEN", "GH_TOKEN"),
    "urlscan": ("URLSCAN_API_KEY",),
    "safebrowsing": ("GOOGLE_SAFE_BROWSING_KEY",),
}


def key(source: str) -> str:
    for name in NAMES[source]:
        told = os.environ.get(name)
        found = _registry(name) if told is None else told  # an empty variable switches the source off
        if found:
            return found
    return ""


def _registry(name: str) -> str:
    """On Windows, a key added while the editor was open is not in its environment yet."""
    if sys.platform != "win32":
        return ""
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as place:
            return str(winreg.QueryValueEx(place, name)[0])
    except OSError:
        return ""
