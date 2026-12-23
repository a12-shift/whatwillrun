"""What somebody hostile would write in a file, a page or a ticket, so that the check misses something or says it wrong."""

import base64
import json
import struct
import time
import zlib

import pytest

from route import documents, files, learning, observed, publish, report, reverse, sites
from route.case import Case, Verdict
from route.unpack import Item


@pytest.fixture
def case(tmp_path):
    return Case(tmp_path, "a.exe", "windows_program", "en", "a.exe")


@pytest.mark.parametrize("link", [
    "https://evil.example\\@www.virustotal.com/gui/file/x", "https://evil.example\\.github.com/x", "https://a@github.com/x", "https://github.com:1/x",
    "https://[x", "http://github.com/x", "javascript:alert(1)//github.com/", "https://github.com.evil.example/", "https://evilgithub.com/", "https://github.com/a b",
])  # fmt: skip
def test_only_the_page_of_a_source_can_be_clicked(link):
    assert report._safe(link) == ""


def test_the_page_of_a_source_stays():
    for link in (
        "https://github.com/ip7z/7zip",
        "https://www.virustotal.com/gui/file/aa/behavior",
        "https://21a.fr",
    ):
        assert report._safe(link) == link


def test_a_decoy_does_not_keep_the_real_script_out_of_the_check(case, tmp_path):
    """setup.bat was renamed to setup.bat.part, a name that the archive already used: nobody read it."""
    route = files.FileRoute(case, web=None)
    route.items = [Item(1, "a.zip", "zip", 10, "", "")]
    folder = tmp_path / "out"
    folder.mkdir()
    (folder / "setup.bat").write_bytes(b"vssadmin delete shadows /all /quiet")
    (folder / "setup.bat.part").write_bytes(b"x")
    route._adopt(route.items[0], [(path, path.name) for path in sorted(folder.iterdir())])
    assert {one.name: one.size for one in route.items[1:]} == {"setup.bat": 35, "setup.bat.part": 1}
    assert all(one.path.endswith(".part") for one in route.items[1:]) and not case.gaps


def test_a_broken_document_does_not_hide_the_next_one(case, monkeypatch, tmp_path):
    def look(case, step, item):
        if item.name == "a.lnk":
            raise struct.error("unpack requires a buffer of 4 bytes")
        return "runs a command", ["https://evil.example/a"]

    monkeypatch.setattr(files, "look_document", look)
    route = files.FileRoute(case, web=None)
    route.items = [Item(1, "a.zip", "zip", 10, "", ""), Item(2, "a.lnk", "shortcut", 1, "", ""), Item(3, "b.lnk", "shortcut", 1, "", "")]  # fmt: skip
    step = case.plan("document", "read", "?", "oletools")
    with case.working(step):
        route._documents(step)
    assert "runs a command" in step.result and route.leads == [("b.lnk", "https://evil.example/a")]
    assert [one.item for one in case.gaps if one.unread] == ["a.lnk"]


@pytest.mark.parametrize("link", ["http://[x", "https://exa\u2100mple.com/"])
def test_an_address_that_nobody_can_read_is_a_sign_and_not_a_crash(link):
    assert sites.read(link).tricks[0][0] == "broken" and not sites.read(link).host


@pytest.mark.parametrize(("text", "kept"), [
    ("CV_mdupont.zip", "CV_someone.zip"), ("mdupont2.zip", "someone2.zip"), ("MDUPONT", "someone"),
    ('python "D:\\Compta Dupont\\outil.py"', 'python "(...)\\outil.py"'), ("\\\\PC-DUPONT\\partage\\a.exe", "(...)\\a.exe"),
    ("opens https://evil.example/reset/3f9a8b7c6d5e4f3a2b1c/jean.dupont@corp.example", "opens https://evil.example/(...)"),
    ("C:\\Users\\Marie Dupont\\AppData\\Local\\x.exe", "C:\\Users\\someone\\AppData\\Local\\x.exe"),
    ("C:\\Users\\mdupont\\Compta\\x.exe", "C:\\Users\\someone\\(...)\\x.exe"), ("write to jean@corp.example.com", "write to (...)@(...)"),
    ("https://[x", "https://(...)"), ("npm:left-pad@1.3.0", "npm:left-pad@1.3.0"), ("C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\System32\\cmd.exe"),
])  # fmt: skip
def test_a_public_text_holds_nothing_of_the_person(monkeypatch, text, kept):
    monkeypatch.setattr(learning.getpass, "getuser", lambda: "mdupont")
    monkeypatch.setenv("COMPUTERNAME", "PC-DUPONT")
    assert learning.anonymous(text) == kept


def published(case, named=True):
    case.verdict, case.started = Verdict("check", "seen", "claude"), time.time()
    case.items = [{"number": 1, "name": "photos.zip", "kind": "zip", "size": 9, "sha256": "a" * 64, "depth": 0},
                  {"number": 2, "name": "x/Payslip Marie Dupont.pdf", "kind": "pdf", "size": 9, "sha256": "b" * 64, "depth": 1},
                  {"number": 3, "name": "x/Ana.exe", "kind": "windows_program", "size": 9, "sha256": "c" * 64, "depth": 1}]  # fmt: skip
    case.name, case.target, case.kind = "photos.zip", "photos.zip", "zip"
    case.find(
        "serious", "macro", "x/Payslip Marie Dupont.pdf starts something", None, "x/Payslip Marie Dupont.pdf"
    )
    return json.dumps(publish.pack(publish.cleaned(case, named)), ensure_ascii=False)


def test_a_document_inside_an_archive_keeps_its_name_private(case):
    told = published(case)
    assert "Dupont" not in told and "Ana.exe" in told and "photos.zip" in told


def test_without_the_name_no_name_of_a_file_is_told(case):
    told = published(case, named=False)
    assert not any(word in told for word in ("Dupont", "Ana", "photos"))


def folded(told):
    return base64.urlsafe_b64encode(zlib.compress(told if isinstance(told, bytes) else json.dumps(told).encode())).decode()  # fmt: skip


def test_a_hostile_ticket_is_refused_in_a_moment(case):
    good = json.loads(published(case))
    for told in (good | {"day": "1960-01-01"}, good | {"files": [["a", "zip", 1e400, "", 0, 0]]}, b"[" * 200_000, good | {"files": [["a", "zip", -1, "", 0, 0]]}):  # fmt: skip
        with pytest.raises(ValueError):
            publish.unpack(publish.unfold(f"```whatwillrun\n{folded(told)}\n```"))
    start = time.monotonic()
    with pytest.raises(ValueError):
        publish.unfold("```whatwillrun" + " " * 65_000)
    assert time.monotonic() - start < 1


def test_a_ticket_cannot_lead_elsewhere(case):
    good = json.loads(published(case))
    for link in ("https://github.com/evil/x/releases/download/v1/setup.exe", "https://web.archive.org/web/2026/https://evil.example/", "https://evil.example/"):  # fmt: skip
        told = good | {"steps": [["virustotal", "known", "?", "VirusTotal", "done", "good", "ok", link]]}
        assert publish.unpack(told).steps[0].link == ""
    page = "https://www.virustotal.com/gui/file/" + "a" * 64
    assert publish.unpack(good | {"steps": [["virustotal", "known", "?", "VirusTotal", "done", "good", "ok", page]]}).steps[0].link == page  # fmt: skip


@pytest.mark.parametrize(
    "piece", ["<script", "<meta ", "<form ", "<iframe", "<script src ", "&#", "atob(", "data:", "<a href="]
)
def test_a_page_cannot_keep_the_check_busy(case, piece):
    step = case.plan("document", "read", "?", "oletools")
    start = time.monotonic()
    documents._page(case, step, Item(1, "a.html", "web_page", 1, "", ""), piece * (400_000 // len(piece)))
    assert time.monotonic() - start < 8


@pytest.mark.parametrize(("host", "told"), [
    ("panel.evil.sh", True), ("update.microsoft.top", True), ("login.office.xyz", True), ("evil.westeurope.cloudapp.azure.com", True), ("203.0.113.9", True),
    ("docs.google.com", True), ("ctldl.windowsupdate.com", False), ("ocsp.digicert.com", False), ("wpad", False), ("index.php", False), ("www.google.com", False),
])  # fmt: skip
def test_only_the_noise_of_windows_is_left_out(host, told):
    row = {"sandbox_name": "Zenbox", "http_conversations": [{"url": f"https://{host}/a"}]}
    assert (observed.read([row]).hosts == [host]) is told


def test_the_reading_of_instructions_stops_in_time(monkeypatch):
    monkeypatch.setattr(reverse, "PATIENCE", 0)
    code = reverse.Code.__new__(reverse.Code)
    code.until, code.cut = time.monotonic() - 1, False
    assert code._late() and code.cut
