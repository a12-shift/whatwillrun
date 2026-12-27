"""The catalogue of winget: what it can vouch for, and what it must not."""

import hashlib
import io
import json
import sqlite3
import struct
import zipfile
import zlib

import pytest

from test_chain import Engines
from web import FakeWeb
from whatwillrun.catalog import CDN, INDEX, Listing, Winget, place, unpack
from whatwillrun.chain import Chain
from whatwillrun.github import API, GitHub
from whatwillrun.render import to_json, to_text
from whatwillrun.reputation import BAZAAR, MalwareBazaar, Reputation, registry_address
from whatwillrun.target import parse

HASH, OTHER = "a" * 64, "b" * 64
URL = "https://dl.acme.example/rocket/rocket-2.1.0-x64.zip"


def mszip(text):
    """The way Microsoft packs the list of versions: a header, then blocks that share their dictionary."""
    data, blocks, before = text.encode(), b"", b""
    for start in range(0, len(data), 32768):
        piece = data[start : start + 32768]
        packer = (
            zlib.compressobj(9, zlib.DEFLATED, -15, zdict=before) if before else zlib.compressobj(9, 8, -15)
        )
        block = b"CK" + packer.compress(piece) + packer.flush()
        blocks += struct.pack("<I", len(block)) + block
        before = piece
    return b"\x0a\x51\xe5\xc0\x18\x00\x00\x02" + struct.pack("<QQ", len(data), len(data)) + blocks


def index(*packages):
    base = sqlite3.connect(":memory:")
    base.executescript(
        "create table packages(rowid integer primary key, id, name, moniker, latest_version, hash blob);"
        "create table tags2(rowid integer primary key, tag); create table tags2_map(tag, package);"
    )
    for number, (package, name, tags) in enumerate(packages, 1):
        base.execute(
            "insert into packages values (?,?,?,?,?,?)", (number, package, name, None, "1", b"\1" * 32)
        )
        for tag in tags:
            row = base.execute("insert into tags2(tag) values (?)", (tag,)).lastrowid
            base.execute("insert into tags2_map values (?,?)", (row, number))
    base.commit()
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("Public/index.db", base.serialize())
    return out.getvalue()


def catalog(installers, package="Acme.Rocket", tags=(), old=True, others=()):
    """The pages of Microsoft for one package. `installers` maps a version to its (address, fingerprint) pairs."""
    folder = f"manifests/{package[0].lower()}/{package.replace('.', '/')}"
    versions = "sV: 1.0\nvD:\n" + "".join(
        f"- v: {version}\n  rP: {folder}/{version}/ab12\n  s256H: {OTHER}\n" for version in installers
    )
    pages = {
        INDEX: index((package, package.split(".")[-1], tags), *others),
        f"{CDN}packages/{package}/01010101/versionData.mszyml": mszip(versions),
    }
    for version, files in installers.items():
        pages[f"{CDN}{folder}/{version}/ab12"] = f"Id: {package}\nInstallers:\n" + "".join(
            f"- Architecture: x64\n  InstallerSha256: {digest.upper()}\n  InstallerUrl: {address}\n"
            for address, digest in files
        )
    history = f"{API}/repos/microsoft/winget-pkgs/commits?path={folder}&per_page=1&until="
    return pages, history, old


class Pages(FakeWeb):
    """`history` starts the address that asks GitHub whether the package is old. The end is the date of the day."""

    def __init__(self, pages, history, old=True):
        super().__init__(pages)
        self.history, self.old = history, old

    def get(self, url, agent="", headers=None, form=None):
        if url.startswith(self.history):
            self.pages[url] = [{"sha": "1"}] if self.old else []
        return super().get(url, agent, headers, form)


def ask(pages, url=URL, name="", digest=HASH, names=()):
    web = Pages(*pages)
    return Winget(web, GitHub(web)).look_up(url, name, digest, names), web


def test_the_very_file_of_the_catalogue():
    found, _ = ask(catalog({"2.1.0": [(URL, HASH)], "2.0.0": [(URL, OTHER)]}))
    assert found == Listing("file", "Acme.Rocket")


def test_an_older_version_is_found_by_the_number_in_its_name():
    versions = {"2.1.0": [(URL, OTHER)], "1.4.2": [(URL.replace("2.1.0", "1.4.2"), HASH)]}
    assert ask(catalog(versions), URL.replace("2.1.0", "1.4.2"))[0].state == "file"


@pytest.mark.parametrize(
    ("version", "file"),
    [("7.22", "rocket722_x64.exe"), ("7.01.0", "rocket-x64-701.exe"), ("22.01", "rocket2201-x64.msi")],
)
def test_a_version_is_found_when_its_number_is_written_without_dots(version, file):
    address = f"https://dl.acme.example/{file}"
    pages = catalog({"9.9": [(URL, OTHER)], version: [(address, HASH)]})
    assert ask(pages, address)[0].state == "file"


def test_a_name_that_looks_like_an_extension():
    address = "https://www.7-zip.example/a/7z2201-x64.msi"
    assert ask(catalog({"22.01": [(address, HASH)]}, "7zip.7zip"), address)[0].state == "file"


def test_a_file_on_the_disk_is_recognised_by_its_name_or_by_the_names_that_virustotal_gives():
    pages = catalog({"2.1.0": [(URL, HASH)]})
    assert ask(pages, "", "rocket-2.1.0-x64 (1).zip")[0].state == "file"
    assert ask(pages, "", HASH, names=("sample.bin", "rocket-2.1.0.zip"))[0].state == "file"
    assert ask(pages, "", HASH)[0] == Listing()


def test_another_file_of_the_same_site():
    installer = "https://dl.acme.example/rocket/rocket-2.1.0.exe"
    assert ask(catalog({"2.1.0": [(installer, OTHER)]}))[0] == Listing("site", "Acme.Rocket")


@pytest.mark.parametrize(
    ("official", "asked"),
    [
        ("https://dl.acme.example/rocket.exe", "https://dl.acme-example.com/rocket.zip"),
        ("https://dl.acme.example/rocket.exe", "https://dl.acme.example.evil.com/rocket.zip"),
        ("https://dl.acme.example/rocket.exe", "http://dl.acme.example/rocket.zip"),  # anybody on the way
        ("https://github.com/acme/rocket/releases/download/2/r.exe", "https://github.com/evil/rocket/releases/download/2/r.zip"),
        # Files that anybody can attach to a discussion
        ("https://github.com/acme/rocket/releases/download/2/r.exe", "https://github.com/acme/rocket/files/12/rocket.zip"),
        ("https://acme.s3.amazonaws.com/rocket.exe", "https://acme.s3.amazonaws.com/rocket.zip"),
        ("https://www.dropbox.com/scl/fi/1/rocket.exe", "https://www.dropbox.com/scl/fi/2/rocket.zip"),
        ("https://mega.nz/acme/rocket.exe", "https://mega.nz/acme/rocket.zip"),
    ],
)  # fmt: skip
def test_a_look_alike_or_a_place_open_to_everybody_vouches_for_nothing(official, asked):
    assert ask(catalog({"2.1.0": [(official, OTHER)]}), asked)[0] == Listing()


def test_another_release_of_the_same_project():
    address = "https://github.com/Acme/Rocket/releases/download/v2/"
    assert ask(catalog({"2": [(address + "r.exe", OTHER)]}), address.lower() + "r.zip")[0].state == "site"


def test_the_same_address_with_another_fingerprint_is_told_and_does_not_reassure():
    assert ask(catalog({"2.1.0": [(URL, OTHER)]}))[0] == Listing("changed", "Acme.Rocket")


def test_an_address_without_a_number_is_expected_to_change():
    address = "https://dl.acme.example/rocket/latest.exe"
    assert ask(catalog({"2.1.0": [(address, OTHER)]}), address)[0] == Listing("site", "Acme.Rocket")


def test_a_common_word_does_not_hide_the_right_package():
    crowd = [(f"Firm{n}.Desktop", "Desktop", ()) for n in range(9)]
    pages = catalog({"2.1.0": [(URL, HASH)]}, others=crowd)
    assert ask(pages, URL.replace("/rocket/", "/desktop/"))[0].state == "file"


def test_a_package_that_has_just_arrived_vouches_for_nothing():
    """A fake version of a known tool has already been accepted in the catalogue."""
    assert ask(catalog({"2.1.0": [(URL, HASH)]}, old=False))[0] == Listing()


def test_a_new_package_of_a_publisher_that_was_already_there():
    pages, history, _ = catalog({"2.1.0": [(URL, HASH)]}, "Acme.Rocket.Lite")
    older, before, _ = catalog({"1": [("https://dl.acme.example/jet.exe", OTHER)]}, "Acme.Jet")
    pages = older | pages | {INDEX: index(("Acme.Rocket.Lite", "Rocket", ()), ("Acme.Jet", "Jet", ()))}
    web = Pages(pages, before)
    web.pages[history] = []
    assert Winget(web, GitHub(web)).look_up(URL, "", HASH) == Listing("site", "Acme.Jet")


def test_two_letters_inside_a_word_are_not_a_name():
    pages, history, _ = catalog({"2.1.0": [(URL, HASH)]})
    names = [
        ("Acme.Rocket.ro", "Rocket", ()),
        ("Acme.Rocket.ck", "Rocket", ()),
        ("Acme.Rocket", "Rocket", ()),
    ]
    web = Pages(pages | {INDEX: index(*names)}, history)
    winget = Winget(web, GitHub(web))
    assert next(package.id for package in winget._choose(URL)) == "Acme.Rocket"
    assert (
        next(package.id for package in winget._choose("https://dl.acme.example/ro/rocket.zip"))
        == "Acme.Rocket.ro"
    )


def test_the_site_of_a_remote_control_tool_is_not_enough():
    installer = "https://dl.acme.example/rocket/rocket.exe"
    pages = catalog({"2.1.0": [(installer, OTHER)]}, tags=("remote-control",))
    assert ask(pages)[0] == Listing()
    assert ask(catalog({"2.1.0": [(URL, HASH)]}, tags=("rmm",)))[0].state == "file"


@pytest.mark.parametrize("page", [None, "", b"PK\x03\x04", Exception("offline"), Exception("no_answer")])
def test_without_the_index_nothing_is_said(page):
    pages, history, old = catalog({"2.1.0": [(URL, HASH)]})
    assert ask((pages | {INDEX: page}, history, old))[0] == Listing()


def test_the_index_is_asked_once_and_few_packages_are_opened():
    pages = catalog({"2.1.0": [(URL, OTHER)]}, others=[(f"Acme.Rocket{n}", "Rocket", ()) for n in range(20)])
    web = Pages(*pages)
    winget = Winget(web, GitHub(web))
    for digest in (HASH, OTHER):
        winget.look_up(URL, "", digest)
    asked = [address for address, _ in web.asked]
    assert asked.count(INDEX) == 1
    assert len([address for address in asked if "versionData" in address]) <= 8


def test_a_long_list_of_versions_is_unpacked():
    text = "".join(f"- v: {n}\n  rP: manifests/a/{n * 7919}\n" for n in range(6000))
    assert unpack(mszip(text)) == text
    assert unpack(b"") == unpack(b"\x0a\x51\xe5\xc0" + b"\xff" * 40) == ""


@pytest.mark.parametrize(
    ("address", "where"),
    [
        ("https://www.acme.example/a.exe", "acme.example"),
        ("https://github.com/A/B/releases/download/v1/a.exe", "github.com/a/b"),
        ("https://github.com/A/B/raw/main/a.exe", ""),
        ("https://gitlab.com/api/v4/projects/1/packages/a.exe", ""),
        ("https://acme.github.io/a.exe", ""),
        ("https://storage.googleapis.com/acme/a.exe", ""),
        ("https://d111.cloudfront.net/a.exe", ""),
        ("https://[bad/a.exe", ""),
    ],
)
def test_places(address, where):
    assert place(address) == where


# In a whole check

RARE = Reputation("clean", 0, 60, sources=1)
DATA = b"MZ rocket"
DIGEST = hashlib.sha256(DATA).hexdigest()
SAME_SITE = {"2.1.0": [("https://dl.acme.example/rocket/setup.exe", OTHER)]}


def follow(reputation, versions=SAME_SITE, extra=None, sample=None):
    known, history, _ = catalog(versions)
    web = Pages(known | {URL: DATA} | (extra or {}), history)
    engines = Engines()
    engines.look_up = lambda _: reputation
    if sample is not None:
        data = [{"sha256_hash": DIGEST, "signature": sample}]
        web.pages[f"{BAZAAR}?query=get_info&hash={DIGEST}"] = {"query_status": "ok", "data": data}
    github = GitHub(web)
    bazaar = MalwareBazaar(web, "secret")
    report = Chain(web, engines, github, bazaar, Winget(web, github)).follow(
        parse(f"iwr {URL} -OutFile r.exe; .\\r.exe")
    )
    report.web = web
    return report


@pytest.mark.parametrize("reputation", [RARE, Reputation("unknown"), Reputation("no_key"), Reputation("clean", 0, 33, sources=1),
                                        Reputation("clean", 0, 60, sources=90, closed=True)])  # fmt: skip
def test_a_new_file_of_the_official_site_is_expected(reputation):
    report = follow(reputation)
    assert report.answer == "nothing_found"
    assert not {"rarely_seen", "closed_archive"} & {signal.rule for signal in report.signals}
    assert "hacked" in to_text(report) and "piraté" in to_text(report, "fr")
    assert json.loads(to_json(report))["steps"][-1]["winget"] == {"state": "site", "package": "Acme.Rocket"}


def test_a_site_explains_that_a_file_is_new_not_that_an_engine_reports_it():
    doubt = Reputation("doubt", 1, 60, sources=2)
    assert follow(doubt).answer == "check"
    assert follow(doubt, {"2.1.0": [(URL, DIGEST)]}).answer == "nothing_found"


def test_the_file_of_the_catalogue_is_expected():
    report = follow(RARE, {"2.1.0": [(URL, DIGEST)]})
    assert report.answer == "nothing_found"
    assert "the very file of winget (Acme.Rocket)" in to_text(report)


def test_the_catalogue_never_excuses_what_others_report():
    listed = {"2.1.0": [(URL, DIGEST)]}
    assert follow(Reputation("detected", 4, 60, sources=1), listed).answer == "check"
    assert follow(Reputation("detected", 30, 60, "lumma", sources=50, major=8), listed).answer == "check"
    registry = {registry_address(DIGEST): {"Answer": [{"type": 16, "data": '"1797277477 25"'}]}}
    assert follow(Reputation("unknown"), listed, registry).answer == "check"


@pytest.mark.parametrize("family", ["", "Nymaim"])
def test_an_official_program_among_the_samples_must_be_checked(family):
    """MalwareBazaar has 7-Zip, WinRAR and about ninety other files of the catalogue."""
    well_known = Reputation("clean", 0, 70, sources=900)
    report = follow(well_known, {"2.1.0": [(URL, DIGEST)]}, sample=family)
    assert (report.answer, [signal.rule for signal in report.reasons]) == ("check", ["disputed_sample"])
    assert "MalwareBazaar" in to_text(report)


def test_a_fingerprint_alone_is_looked_up_under_the_name_of_the_sample():
    known, history, _ = catalog({"2.1.0": [(URL, DIGEST)]})
    data = [{"sha256_hash": DIGEST, "signature": None, "file_name": "rocket-2.1.0-x64.zip"}]
    known[f"{BAZAAR}?query=get_info&hash={DIGEST}"] = {"query_status": "ok", "data": data}
    web = Pages(known, history)
    github = GitHub(web)
    bazaar = MalwareBazaar(web, "secret")
    report = Chain(web, Engines("limited"), github, bazaar, Winget(web, github)).follow(parse(DIGEST))
    assert (report.answer, [signal.rule for signal in report.reasons]) == ("check", ["disputed_sample"])


def test_a_sample_that_only_comes_from_the_same_site_is_a_malware():
    assert follow(RARE, SAME_SITE, sample="Lumma").answer == "stop"
    assert follow(Reputation("detected", 4, 60), {"2.1.0": [(URL, DIGEST)]}, sample="Lumma").answer == "stop"


def test_a_file_that_others_vouch_for_is_not_looked_up():
    report = follow(Reputation("clean", 0, 70, sources=100))
    assert report.answer == "nothing_found"
    assert not any("winget" in address for address, _ in report.web.asked)


def test_a_file_that_was_replaced_is_said():
    report = follow(RARE, {"2.1.0": [(URL, OTHER)]})
    assert report.answer == "check"
    assert "other_fingerprint" in {signal.rule for signal in report.signals}


def test_the_programs_of_a_listed_archive_are_as_expected_as_it_is(tmp_path):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("rocket.exe", b"MZ rocket")
    path = tmp_path / "rocket-2.1.0.zip"
    path.write_bytes(out.getvalue())
    known, history, _ = catalog({"2.1.0": [(URL, hashlib.sha256(out.getvalue()).hexdigest())]})
    web = Pages(known, history)
    github = GitHub(web)
    report = Chain(web, Engines("unknown"), github, winget=Winget(web, github)).follow(parse(str(path)))
    assert [step.kind for step in report.steps] == ["archive", "program"]
    assert report.answer == "nothing_found"
