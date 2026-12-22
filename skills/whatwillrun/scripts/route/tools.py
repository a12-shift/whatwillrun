"""The analysis tools: which ones, which version, where they come from, and whether they are really those."""

from __future__ import annotations

import hashlib
import io
import json
import os
import platform
import shutil
import stat
import sys
import tarfile
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .case import home
from .run import run

LIST = Path(__file__).resolve().parent.parent.parent / "references" / "tools.json"


@dataclass
class Tool:
    id: str
    name: str
    version: str
    licence: str
    home: str
    does: dict[str, str]
    assets: dict[str, dict[str, Any]] = field(default_factory=dict)
    core: bool = False  # installed by default. The others wait until a file needs them
    audit: str = ""

    @property
    def asset(self) -> dict[str, Any]:
        return self.assets.get(here()) or self.assets.get("any") or {}

    @property
    def folder(self) -> Path:
        return home() / "tools" / f"{self.id}-{self.version}"

    def path(self) -> Path | None:
        """The program, from my folder or from one where the person already keeps it."""
        if not self.asset:
            return None
        wanted = self.asset["file"]
        if (self.folder / wanted).is_file():
            return self.folder / wanted
        for place in filter(None, os.environ.get("WHATWILLRUN_TOOLS", "").split(os.pathsep)):
            for folder in sorted(Path(place).glob(f"*{self.version}*")):
                found = next(iter(folder.rglob(Path(wanted).name)), None)
                if found and self.genuine(found):
                    return found
        return None

    def genuine(self, found: Path) -> bool:
        """A program found elsewhere is only used when it is the very file of the official release."""
        told = self.asset.get("file_sha256", "")
        return bool(told) and hashlib.sha256(found.read_bytes()).hexdigest() == told


def here() -> str:
    system = {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux")
    machine = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "x64"
    return f"{system}-{machine}"


def catalogue() -> dict[str, Tool]:
    told = json.loads(LIST.read_text("utf-8"))
    return {id: Tool(id=id, **values) for id, values in told["tools"].items()}


def install(tool: Tool) -> str:
    """Download the official release, compare its fingerprint, unpack it. Returns "" or what went wrong."""
    asset = tool.asset
    if not asset:
        return f"no version for {here()}"
    try:
        data = _download(asset)
        opener = _download(asset["opener"]) if "opener" in asset else b""
    except (OSError, ValueError) as error:
        return str(error)
    draft = tool.folder.with_name(tool.folder.name + ".part")
    shutil.rmtree(draft, ignore_errors=True)
    draft.mkdir(parents=True)
    if opener:  # 7-Zip comes as an installer, which its own small opener reads without installing anything
        (draft / "opener.exe").write_bytes(opener)
        (draft / "release.exe").write_bytes(data)
        run([str(draft / "opener.exe"), "x", "-y", f"-o{draft}", str(draft / "release.exe")], 60)
        (draft / "opener.exe").unlink()
        (draft / "release.exe").unlink()
    else:
        _unpack(data, asset["url"], draft, asset["file"])
    program = draft / asset["file"]
    if not program.is_file():
        shutil.rmtree(draft, ignore_errors=True)
        return f"{asset['file']} is not in the release"
    if sys.platform != "win32":
        program.chmod(0o755)
    shutil.rmtree(tool.folder, ignore_errors=True)
    draft.rename(tool.folder)
    return ""


def _download(asset: dict[str, Any]) -> bytes:
    request = urllib.request.Request(asset["url"], headers={"User-Agent": "whatwillrun"})
    with urllib.request.urlopen(request, timeout=60) as answer:
        data: bytes = answer.read()
    said = hashlib.sha256(data).hexdigest()
    if said != asset["sha256"]:
        raise ValueError(f"wrong fingerprint for {asset['url']}: {said}. Nothing was kept.")
    return data


def _unpack(data: bytes, url: str, folder: Path, only: str) -> None:
    if url.endswith((".zip", ".nupkg", ".whl")):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            archive.extractall(folder)
            if sys.platform != "win32":
                _finish(archive, folder)
    elif url.endswith((".tar.gz", ".tgz", ".tar.xz")):
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            archive.extractall(folder, filter="data")
    else:
        (folder / only).write_bytes(data)


def _finish(archive: zipfile.ZipFile, folder: Path) -> None:
    """The links and the rights that zipfile forgets: a Mac application does not start without them."""
    inside = folder.resolve()
    for one in archive.infolist():
        mode, path = one.external_attr >> 16, folder / one.filename
        if stat.S_ISLNK(mode):
            to = archive.read(one).decode("utf-8")
            if (path.parent / to).resolve().is_relative_to(inside):
                path.unlink()
                path.symlink_to(to)
        elif mode & 0o111 and path.is_file():
            path.chmod(0o755)
