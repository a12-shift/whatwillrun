"""Look for a program in the catalogue of winget, which gives the official address and fingerprint of each version.

Microsoft publishes its index as a small database. It has the names, not the fingerprints, so I choose a few
packages by their name and read their pages. Nothing is installed and winget itself is not used.
"""

from __future__ import annotations

import io
import re
import sqlite3
import struct
import zipfile
import zlib
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import unquote, urlsplit

from .github import GitHub
from .reputation import Web
from .rules import is_file_drop

CDN = "https://cdn.winget.microsoft.com/cache/"
INDEX = CDN + "source2.msix"
_PACKAGES = 4  # packages opened for one program
_AGE = 365  # days in the catalogue. A fake version of a known tool was once accepted, then removed

_REMOTE = re.compile(r"(?i)^(rmm|vnc|remote[- ]?(desktop|control|access|support|management|assistance)?)$")
_FORGES = {"github.com", "gitlab.com", "codeberg.org", "gitee.com", "bitbucket.org"}
# Anybody can put a file there. The list comes from the addresses of the catalogue: those that several
# publishers use, and those under a private name of the Public Suffix List.
_SHARED = re.compile(
    r"(?i)(^|\.)(amazonaws\.com|cloudfront\.net|windows\.net|azureedge\.net|azurefd\.net|azurewebsites\.net|"
    r"cloudapp\.azure\.com|googleapis\.com|googleusercontent\.com|(drive|docs|sites|www)\.google\.com|"
    r"usercontent\.google\.com|appspot\.com|web\.app|firebaseapp\.com|digitaloceanspaces\.com|"
    r"linodeobjects\.com|vultrobjects\.com|backblazeb2\.com|wasabisys\.com|oraclecloud\.com|scw\.cloud|"
    r"aliyuncs\.com|myqcloud\.com|r2\.dev|workers\.dev|pages\.dev|vercel\.app|vercel-storage\.com|netlify\.app|"
    r"supabase\.co|b-cdn\.net|cdn77\.org|cachefly\.net|akamai(zed|hd)\.net|fastly\.net|jsdelivr\.net|unpkg\.com|"
    r"github\.io|gitlab\.io|githubusercontent\.com|raw\.github\.com|sourceforge\.(net|io)|sr\.ht|launchpad\.net|"
    r"launchpadlibrarian\.net|savannah\.gnu\.org|osuosl\.org|fedorapeople\.org|freedesktop\.org|"
    r"maven\.org|nuget\.org|npmjs\.org|pythonhosted\.org|jfrog\.io|archive\.org|dropbox\.com|"
    r"dropboxusercontent\.com|sharepoint\.com|onedrive\.live\.com|1drv\.ms|box\.com|baidupcs\.com|aliyundrive\.net|"
    r"todesktop\.com|crabnebula\.app|gamebanana\.com|itch\.(io|zone)|shopify\.com|squarespace\.com|weebly\.com|"
    r"wixstatic\.com|datocms-assets\.com|hubspotusercontent[\w-]*\.net|zendesk\.com|notion\.site|free\.fr|"
    r"altervista\.org|tuxfamily\.org|qsl\.net|dyndns\.info|eu\.org|jpn\.org)$"
)
# Words of an address that say nothing about the program.
_NOISE = re.compile(
    r"(?i)\b(https?|www|com|net|org|releases?|downloads?|latest|files?|setup|install(er)?|windows|win(32|64)?|"
    r"x(64|86)|amd64|arm64|portable)\b|\.(exe|msi|msix|zip|7z|rar)\b"
)


@dataclass(frozen=True)
class Listing:
    """What the catalogue says about a file."""

    state: str = ""  # file: this very file. site: its publisher uses this site. changed: another fingerprint
    package: str = ""


def place(url: str) -> str:
    """Where a publisher puts its programs: its site, or the releases of its project. "" when anybody can."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""
    if host in _FORGES:
        # Outside of the releases, there are files that anybody can attach to a discussion.
        found = re.match(r"/([^/]+/[^/]+)/(-/)?releases/", parts.path)
        return f"{host}/{found[1]}".lower() if found else ""
    return "" if is_file_drop(url) or _SHARED.search(host) else host


def unpack(data: bytes) -> str:
    """Open the MSZIP format of Windows: blocks that each reuse the end of the one before."""
    out, here = b"", 24
    try:
        while here + 4 < len(data):
            size = struct.unpack_from("<I", data, here)[0]
            block = data[here + 4 : here + 4 + size]
            if block[:2] != b"CK" or len(out) > 20_000_000:
                return ""
            opener = zlib.decompressobj(-15, zdict=out[-32768:]) if out else zlib.decompressobj(-15)
            out += opener.decompress(block[2:], 1 << 16)
            here += 4 + size
    except zlib.error:
        return ""
    return out.decode("utf-8", "replace")


def _written(version: str, text: str) -> bool:
    """True for 2.1.0 in tool-2.1.0.exe, and also for 7.01.0 in tool701.exe."""
    digits = re.sub(r"\D", "", version).rstrip("0")
    short = len(digits) >= 3 and re.search(rf"(?<!\d){digits}0*(?!\d)", text)
    return (len(version) > 1 and version in text) or bool(short)


def _squash(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


@dataclass(frozen=True)
class _Package:
    id: str
    page: str  # the start of its fingerprint, which is part of the address of its page
    remote: bool  # a tool to control a computer: the attacker can use the real one, from the real site
    publisher: str
    parts: tuple[str, ...]
    names: tuple[str, ...]
    common: frozenset[str]  # those that other publishers use too: Desktop, Studio, Player

    def score(self, text: str, words: set[str]) -> float:
        """How much of its names is written there. A common word counts less when the publisher is not there."""

        def weight(name: str) -> float:
            if name not in (text if len(name) > 2 else words):
                return 0
            return len(name) / (3 if name in self.common and not publisher else 1)

        publisher = len(self.publisher) if len(self.publisher) > 2 and self.publisher in text else 0
        parts = [weight(part) for part in self.parts]
        whole = max(weight(name) for name in self.names if name) if any(self.names) else 0
        if not publisher and max(whole, *parts, 0) < 1:
            return 0
        both = 2 if publisher and (any(parts) or whole) else 0
        return max(0.1, publisher + max(sum(parts), whole) + both - 1.5 * parts.count(0))


class Winget:
    def __init__(self, web: Web, github: GitHub):
        self.web, self.github = web, github
        self._packages: list[_Package] | None = None

    def look_up(self, url: str, name: str, sha256: str, names: tuple[str, ...] = ()) -> Listing:
        """`names` are other names of the same file, for when its address is not known."""
        clue = url or " ".join(
            text for text in (name, *names) if not re.fullmatch(r"[0-9a-fA-F]{32,64}", text)
        )
        if not clue:
            return Listing()
        here = place(url) if url.lower().startswith("https://") else ""
        best = Listing()
        chosen = self._choose(clue)
        with ThreadPoolExecutor(_PACKAGES) as pool:
            opened = list(pool.map(lambda package: list(self._manifests(package, clue)), chosen))
        for package, manifests in zip(chosen, opened, strict=True):
            for folder, version, page in manifests:
                prints = re.findall(r"InstallerSha256: *['\"]?([0-9A-Fa-f]{64})", page)
                addresses = re.findall(r"InstallerUrl: *['\"]?(https?://[^\s'\"]+)", page)
                if sha256.lower() in map(str.lower, prints):
                    if self._old(folder):
                        return Listing("file", package.id)
                elif url in addresses and _written(version, url):
                    # Without a number in the address, another file would only be the next version.
                    best = Listing("changed", package.id)
                elif not best.state and here and not package.remote and here in map(place, addresses):
                    best = Listing("site", package.id) if self._old(folder) else best
        return best

    def _old(self, folder: str) -> bool:
        """True when the package was already in the catalogue a year ago."""
        return self.github.had("microsoft/winget-pkgs", folder, datetime.now(UTC) - timedelta(days=_AGE))

    def _choose(self, clue: str) -> list[_Package]:
        """The packages whose names are the most present in an address or a file name."""
        if self._packages is None:
            self._packages = self._load()
        clue = _NOISE.sub(" ", unquote(clue)).lower()
        text, words = _squash(clue), set(re.split(r"[^a-z0-9]+", clue))
        scores = [(package.score(text, words), package) for package in self._packages]
        found = sorted((item for item in scores if item[0]), key=lambda item: (-item[0], len(item[1].id)))
        return [package for _, package in found[:_PACKAGES]]

    def _load(self) -> list[_Package]:
        page = self.web.get(INDEX)
        try:
            with zipfile.ZipFile(io.BytesIO(page.data)) as archive:
                data = archive.read("Public/index.db")
            base = sqlite3.connect(":memory:")
            base.deserialize(data)
            tags = base.execute("select package, tag from tags2_map").fetchall()
            words = dict(base.execute("select rowid, tag from tags2"))
            rows = base.execute("select rowid, id, name, moniker, hash from packages").fetchall()
            base.close()
        except (zipfile.BadZipFile, KeyError, sqlite3.Error, AttributeError):
            return []
        remote = {number for number, tag in tags if _REMOTE.match(str(words.get(tag, "")))}
        users: dict[str, set[str]] = {}
        for _, package, *_ in rows:
            publisher, *parts = map(_squash, package.split("."))
            for part in parts:
                users.setdefault(part, set()).add(publisher)
        common = frozenset(part for part, publishers in users.items() if len(publishers) >= 3)
        packages = []
        for number, package, name, short, digest in rows:
            publisher, *parts = map(_squash, package.split("."))
            packages.append(_Package(package, bytes(digest or b"").hex()[:8], number in remote, publisher,
                                     tuple(filter(None, parts)), (_squash(name), _squash(short or "")), common))  # fmt: skip
        return packages

    def _manifests(self, package: _Package, clue: str) -> Iterator[tuple[str, str, str]]:
        """The folder, the number and the page of the version written in the clue, then of the last one."""
        page = self.web.get(f"{CDN}packages/{package.id}/{package.page}/versionData.mszyml")
        rows = re.findall(
            r"(?m)^- v: *['\"]?([^\s'\"]+).*?\n(?:  .*\n)*?  rP: *['\"]?([^\s'\"]+)", unpack(page.data)
        )
        said = sorted((row for row in rows if _written(row[0], clue)), key=lambda row: -len(row[0]))
        for version, path in dict.fromkeys(said[:2] + rows[:1]):
            text = self.web.get(CDN + path).text
            if text:
                yield path.rsplit("/", 2)[0], version, text
