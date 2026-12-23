"""Bring a copy of a project, a package or an extension, without installing it, and what its catalogue says of it."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import sys
import tarfile
import urllib.request
import zipfile
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

from whatwillrun.fetch import Fetcher

from .run import find, run

MOST = 400_000_000


@dataclass
class Got:
    """`problem`: why nothing came. `flag`: the catalogue itself says that it is malicious."""

    folder: Path | None = None
    name: str = ""
    version: str = ""
    publisher: str = ""
    created: str = ""  # first publication
    updated: str = ""  # publication of this version
    rested: tuple[str, str] = (
        "",
        "",
    )  # the last version that is out for a week, and its day, when this one is younger
    alone: bool = False  # it is the only version that ever came out
    repository: str = ""  # owner/name on GitHub, as the package declares it
    ecosystem: str = ""  # as OSV.dev names it
    page: str = ""  # where a person can read about it
    built_in_public: bool = False  # the catalogue knows the public build that made the file
    installs: str = ""
    flag: str = ""
    problem: str = ""
    sha256: str = ""
    lost: list[str] = field(default_factory=list)  # what could not be taken out of the archive


REST = 7  # days. Eight of ten known attacks through a package were found in less: see references/reading.md


_VERSION = re.compile(r"(\w*?[-_/])?v?(\d+(?:\.\d+)*)(?:\.post\d+)?(?:\+[\w.-]+)?")


def _parts(version: str) -> tuple[str, tuple[int, ...]] | None:
    """What comes before the number, and the number. None for a trial version."""
    found = _VERSION.fullmatch(version)
    return (found[1] or "", tuple(map(int, found[2].split(".")))) if found and len(version) < 60 else None


def rested(dates: dict[str, str], current: str) -> tuple[str, str]:
    """The version just below this one that people had a week to examine, when this one is younger. Of the same major
    number when there is one: an update of an old branch is no replacement. No trial version."""
    limit, now = f"{datetime.now(UTC) - timedelta(days=REST):%Y-%m-%d}", _parts(current)
    if not now or not re.match(r"\d{4}-\d\d-\d\d", dates.get(current, "")) or dates[current][:10] <= limit:
        return "", ""
    old = [(number[:1] == now[1][:1], number, version, day[:10]) for version, day in dates.items()
           for before, number in [_parts(version) or ("?", ())] if before == now[0] and number < now[1] and day[:10] <= limit]  # fmt: skip
    return max(old)[2:] if old else ("", "")  # type: ignore[return-value]


def bring(web: Fetcher, registry: str, name: str, folder: Path) -> Got:
    return {"npm": _npm, "pypi": _pypi, "vscode": _vscode, "openvsx": _openvsx, "chrome": _chrome}[registry](
        web, name, folder
    )


# Git


def clone(repository: str, ref: str, folder: Path, light: bool) -> str:
    """Git only copies: no hook, no filter, no submodule, no link, and none of the settings of the person."""
    git = find("git")
    if not git:
        return _zipball(repository, ref, folder)
    command = [git, "-c", "core.symlinks=false", "-c", "core.longpaths=true", "-c", "core.hooksPath=/dev/null",
               "-c", "protocol.file.allow=never", "-c", "protocol.ext.allow=never", "-c", "advice.detachedHead=false",
               "clone", "--quiet", "--no-recurse-submodules", "--template=", "--single-branch"]  # fmt: skip
    if light:
        command += ["--depth", "1"]
    if ref and not re.fullmatch(r"[0-9a-f]{40}", ref):
        command += ["--branch", ref]
    ran = run([*command, "--", f"https://github.com/{repository}.git", str(folder)], 300, more=QUIET)
    if ran.code == 0 and re.fullmatch(r"[0-9a-f]{40}", ref):
        ran = run([git, "-C", str(folder), "checkout", "--quiet", ref], 60, more=QUIET)
    if ran.code == 0:
        return ""
    return (
        "too slow"
        if ran.late
        else ran.err.decode("utf-8", "replace").strip().splitlines()[-1][:160]
        if ran.err.strip()
        else "git failed"
    )


QUIET = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1",
         "GCM_INTERACTIVE": "never", "GIT_ASKPASS": "echo"}  # fmt: skip


def _zipball(repository: str, ref: str, folder: Path) -> str:
    data, problem = download(f"https://codeload.github.com/{repository}/zip/{quote(ref) or 'HEAD'}")
    return problem or unpack(data, folder)


# Packages


def _npm(web: Fetcher, name: str, folder: Path) -> Got:
    name, _, version = name.rpartition("@") if name.rfind("@") > 0 else (name, "", "")
    got = Got(name=name, ecosystem="npm", page=f"https://www.npmjs.com/package/{name}")
    told, got.problem = _json(web, f"https://registry.npmjs.org/{name.replace('/', '%2f')}")
    if got.problem:
        return got
    got.version = (
        version
        if version in told.get("versions", {})
        else str((told.get("dist-tags") or {}).get(version or "latest", ""))
    )
    release = (told.get("versions") or {}).get(got.version) or {}
    dates = told.get("time") or {}
    got.created, got.updated = dates.get("created", "")[:10], dates.get(got.version, "")[:10]
    known = told.get("versions") or {}
    alive = {one: str(dates[one]) for one in known if one in dates and (one == got.version or not (known[one] or {}).get("deprecated"))}  # fmt: skip
    got.rested, got.alone = rested(alive, got.version), len(known) == 1
    got.publisher = str((release.get("_npmUser") or {}).get("name", ""))
    got.repository = _github(
        (release.get("repository") or {}).get("url", "")
        if isinstance(release.get("repository"), dict)
        else ""
    )
    if "-security" in got.version or told.get("description") == "security holding package":
        got.flag = "npm"
    got.built_in_public = bool((release.get("dist") or {}).get("attestations"))
    count, _ = _json(web, f"https://api.npmjs.org/downloads/point/last-week/{name}")
    got.installs = str(count.get("downloads", ""))
    return _bring(got, str((release.get("dist") or {}).get("tarball", "")), folder)


def _pypi(web: Fetcher, name: str, folder: Path) -> Got:
    name, _, version = name.partition("==")
    got = Got(name=name, ecosystem="PyPI", page=f"https://pypi.org/project/{name}/")
    told, got.problem = _json(web, f"https://pypi.org/pypi/{name}/{version + '/' if version else ''}json")
    simple, _ = _json(web, f"https://pypi.org/simple/{name}/", "application/vnd.pypi.simple.v1+json")
    if (simple.get("project-status") or {}).get("status") == "quarantined":
        got.flag = "PyPI"
    if got.problem:
        return got
    about = told.get("info") or {}
    got.version, got.publisher = (
        str(about.get("version", "")),
        str(about.get("author") or about.get("author_email") or "")[:80],
    )
    files = simple.get("files") or []
    got.created = min(
        (str(one.get("upload-time", "")) for one in files if one.get("upload-time")), default=""
    )[:10]
    days: dict[str, str] = {}
    for one in files:  # the simple catalogue gives files: "name-1.2.tar.gz", "name-1.2-py3-none-any.whl"
        # "my-pkg-1.2.tar.gz", "my_pkg-1.2-py3-none-any.whl": dashes, dots and underscores are the same in a name.
        own = "[-_.]+".join(map(re.escape, re.split(r"[-_.]+", name)))
        shown = re.match(rf"(?i){own}-(\d[\w.!+]*?)(?:-|\.tar|\.zip|$)", str(one.get("filename", "")))
        if shown and one.get("upload-time") and not one.get("yanked"):
            days[shown[1]] = min(days.get(shown[1], "9"), str(one["upload-time"]))
    got.alone = len(days) == 1
    got.rested = rested(days, got.version)
    links = [str(link) for link in (about.get("project_urls") or {}).values()] + [
        str(about.get("home_page") or "")
    ]
    got.repository = next(filter(None, map(_github, links)), "")
    # The source archive holds setup.py, which runs during an installation. Without one, the smallest wheel.
    ours = sorted(
        told.get("urls") or [], key=lambda one: (one.get("packagetype") != "sdist", one.get("size", 0))
    )
    wheels = [one for one in ours if one.get("packagetype") == "bdist_wheel"]
    if not ours:
        got.problem = "no file"
        return got
    got.updated = str(ours[0].get("upload_time", ""))[:10]
    got.built_in_public = any(
        one.get("provenance") for one in files if one.get("filename") == ours[0].get("filename")
    )
    got = _bring(
        got, str(ours[0].get("url", "")), folder, str((ours[0].get("digests") or {}).get("sha256", ""))
    )
    if wheels and ours[0] not in wheels and not got.problem:
        # pip prefers the wheel, which is another file: nothing says that it holds the same code.
        wheel = min(wheels, key=lambda one: _far(str(one.get("filename", ""))))
        name, first = str(wheel.get("filename", "")), got.sha256
        _bring(got, str(wheel.get("url", "")), folder / _safe(name), str((wheel.get("digests") or {}).get("sha256", "")))  # fmt: skip
        if got.problem:
            got.lost.append(f"{name} ({got.problem})")
        got.folder, got.problem, got.sha256 = folder, "", first
    return got


def _far(name: str) -> tuple[bool, str]:
    """The wheel that pip would choose here comes first: for every computer, or for this system."""
    here = {"win32": "win", "darwin": "macosx"}.get(sys.platform, "linux")
    return not (name.endswith("-any.whl") or here in name.rpartition("-")[2]), name


# Extensions


def _vscode(web: Fetcher, name: str, folder: Path) -> Got:
    got = Got(
        name=name, ecosystem="VSCode", page=f"https://marketplace.visualstudio.com/items?itemName={name}"
    )
    listed, _ = _json(web, "https://main.vscode-cdn.net/extensions/marketplace.json")
    if name.lower() in {str(one).lower() for one in listed.get("malicious") or ()}:
        got.flag = "Microsoft"
    removed = (
        web.get("https://raw.githubusercontent.com/microsoft/vsmarketplace/main/RemovedPackages.md").text
        or ""
    )
    row = re.search(rf"(?im)^\|\s*{re.escape(name)}\s*\|\s*([\d/]+)\s*\|\s*([^|]+?)\s*\|", removed)
    if row:
        got.flag = got.flag or f"Microsoft ({row[2]}, {row[1]})"
    question = {
        "filters": [{"criteria": [{"filterType": 7, "value": name}]}],
        "flags": 0x1 | 0x2 | 0x10 | 0x80 | 0x100 | 0x200,
    }
    told, got.problem = post(
        "https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery?api-version=7.2-preview.1",
        question,
    )
    found = ((told.get("results") or [{}])[0]).get("extensions") or []
    if not found:
        got.problem = got.problem or "http_404"
        return got
    about = found[0]
    release = about["versions"][0]
    publisher = about["publisher"]
    got.version, got.created, got.updated = (
        release["version"],
        about["publishedDate"][:10],
        release["lastUpdated"][:10],
    )
    got.publisher = publisher["displayName"] + (
        f" ({publisher['domain']})" if publisher.get("isDomainVerified") else ""
    )
    got.installs = str(
        int(
            next(
                (one["value"] for one in about.get("statistics") or () if one["statisticName"] == "install"),
                0,
            )
        )
    )
    got.repository = next(
        filter(None, (_github(str(one.get("value", ""))) for one in release.get("properties") or ())), ""
    )
    address = next(
        (one["source"] for one in release["files"] if one["assetType"].endswith(".VSIXPackage")), ""
    )
    return _bring(got, address, folder)


def _openvsx(web: Fetcher, name: str, folder: Path) -> Got:
    got = Got(name=name, page=f"https://open-vsx.org/extension/{name.replace('.', '/', 1)}")
    listed, _ = _json(
        web,
        "https://raw.githubusercontent.com/EclipseFdn/publish-extensions/HEAD/extension-control/extensions.json",
    )
    if name.lower() in {str(one).lower() for one in listed.get("malicious") or ()}:
        got.flag = "Open VSX"
    told, got.problem = _json(web, f"https://open-vsx.org/api/{name.replace('.', '/', 1)}")
    if got.problem:
        return got
    got.version, got.updated = str(told.get("version", "")), str(told.get("timestamp", ""))[:10]
    got.publisher = str((told.get("publishedBy") or {}).get("loginName", ""))
    got.installs, got.repository = (
        str(told.get("downloadCount", "")),
        _github(str(told.get("repository") or "")),
    )
    return _bring(got, str((told.get("files") or {}).get("download", "")), folder)


STORE = ("https://clients2.google.com/service/update2/crx?response=updatecheck&acceptformat=crx3&prodversion=143.0"
         "&x=id%3D{id}%26v%3D0%26uc")  # fmt: skip


def _chrome(web: Fetcher, name: str, folder: Path) -> Got:
    got = Got(name=name, page=f"https://chromewebstore.google.com/detail/{name}")
    if not re.fullmatch(r"[a-p]{32}", name):
        got.problem = "not an extension id"
        return got
    answer = web.get(STORE.format(id=name)).text or ""
    if re.search(r'_malware="true"', answer):
        got.flag = "Google"
    elif re.search(r'_policy_violation="true"|_potentially_uws="true"', answer):
        got.flag = "Google (policy)"
    page = web.get(got.page + "?hl=en", agent="browser").text or ""
    title = re.search(r"<title>(.*?) - Chrome Web Store</title>", page)
    if title:
        got.name = f"{title[1]} ({name})"
    for label, shape in (("installs", r">([\d.,]+[KM]?)</span><span[^>]*>users<"), ("updated", r"Updated</div><div[^>]*>([^<]+)<"),
                         ("publisher", r"Offered by</div><div[^>]*>([^<]+)<")):  # fmt: skip
        found = re.search(shape, page)
        if found:
            setattr(got, label, found[1])
    package = re.search(r'codebase="([^"]+)"', answer)
    print_ = re.search(r'hash_sha256="([0-9a-f]{64})"', answer)
    version = re.search(r'<updatecheck[^>]* version="([^"]+)"', answer)
    if not package:
        got.problem = "http_404" if "error-unknownApplication" in answer or not title else "not_served"
        return got
    got.version = version[1] if version else ""
    return _bring(got, package[1].replace("&amp;", "&"), folder, print_[1] if print_ else "")


# Files


def _bring(got: Got, address: str, folder: Path, sha256: str = "") -> Got:
    if not address:
        got.problem = "no file"
        return got
    data, got.problem = download(address)
    if got.problem:
        return got
    got.sha256 = hashlib.sha256(data).hexdigest()
    if sha256 and got.sha256 != sha256:
        got.problem = "the file is not the one that the catalogue announces"
        return got
    folder.mkdir(parents=True, exist_ok=True)
    got.problem = unpack(data, folder, got.lost)
    got.folder = folder
    return got


def download(address: str) -> tuple[bytes, str]:
    """Whole files from the catalogues, which may be bigger than what the reader of web pages keeps."""
    if not address.startswith("https://"):
        return b"", "not https"
    try:
        with urllib.request.urlopen(
            urllib.request.Request(address, headers={"User-Agent": "whatwillrun"}), timeout=60
        ) as answer:
            data: bytes = answer.read(MOST + 1)
    except OSError as error:
        return b"", str(error)[:160]
    return (b"", "too big") if len(data) > MOST else (data, "")


def _safe(name: str) -> str:
    """A name that Windows accepts. "a.js:x" would be written behind a.js, where nobody looks, and "nul.js" nowhere."""
    parts = []
    for part in name.replace("\\", "/").split("/"):
        part = re.sub(r'[<>:"|?*\x00-\x1f]', "_", part)
        if part not in (".", ".."):
            part = re.sub(r"[ .]+$", lambda end: "_" * len(end[0]), part)
        parts.append(f"_{part}" if re.match(r"(?i)(con|prn|aux|nul|com\d|lpt\d)(\.|$)", part) else part)
    return "/".join(parts)


def unpack(data: bytes, folder: Path, lost: list[str] | None = None) -> str:
    """Zip (also behind the header of a Chrome extension) and tar. Names that leave the folder are refused.

    `lost` receives the names of what could not be taken out.
    """
    lost = [] if lost is None else lost
    met: set[str] = set()

    def place(name: str) -> str:
        """Two names that only differ by their capitals are one file on Windows: the second would hide the first."""
        safe = _safe(name)
        while safe.lower() in met:
            head, slash, tail = safe.rpartition("/")
            safe = f"{head}{slash}other-{tail}"
        met.add(safe.lower())
        return safe

    if data[:4] == b"Cr24":
        data = data[12 + int.from_bytes(data[8:12], "little") :]
    try:
        if data[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                if sum(one.file_size for one in archive.infolist()) > 3 * MOST:
                    return "too big"
                for held in archive.infolist():
                    if not held.is_dir():
                        held.filename = place(held.filename)
                        archive.extract(held, folder)
        else:
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                total = 0
                for one in archive:
                    total += one.size
                    if total > 3 * MOST:
                        return "too big"
                    if one.isfile():
                        archive.extract(one.replace(name=place(one.name), deep=False), folder, filter="data")
                    elif not one.isdir():
                        total += _follow(archive, one, folder / place(one.name), folder, lost)
    except (OSError, ValueError, zipfile.BadZipFile, tarfile.TarError, RuntimeError) as error:
        return f"{type(error).__name__}: {error}"[:160]
    return ""


def _follow(archive: tarfile.TarFile, link: tarfile.TarInfo, to: Path, folder: Path, lost: list[str]) -> int:
    """pip and npm follow the links of an archive: the file that they reach is written in their place."""
    body = None
    with contextlib.suppress(KeyError, tarfile.TarError, RecursionError):
        body = archive.extractfile(link)
    if body is None or not to.resolve().is_relative_to(folder.resolve()):
        lost.append(f"{link.name} -> {link.linkname}")
        return 0
    to.parent.mkdir(parents=True, exist_ok=True)
    data = body.read(MOST)
    to.write_bytes(data)
    return len(data)


def post(address: str, question: dict[str, Any]) -> tuple[dict[str, Any], str]:
    request = urllib.request.Request(address, data=json.dumps(question).encode(), headers={
        "User-Agent": "whatwillrun", "Content-Type": "application/json", "Accept": "application/json"})  # fmt: skip
    try:
        with urllib.request.urlopen(request, timeout=40) as answer:
            return json.load(answer), ""
    except (OSError, ValueError) as error:
        return {}, str(error)[:120]


def _json(web: Fetcher, address: str, accept: str = "application/json") -> tuple[dict[str, Any], str]:
    page = web.get(address, headers={"Accept": accept})
    if page.error:
        return {}, page.error
    try:
        told = json.loads(page.data)
    except ValueError:
        return {}, "no_answer"
    return (told, "") if isinstance(told, dict) else ({}, "no_answer")


def _github(link: str) -> str:
    found = re.search(r"github\.com[/:]([\w.-]+/[\w.-]+?)(?:\.git)?(?:[/#?]|$)", link)
    return found[1] if found else ""
