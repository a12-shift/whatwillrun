"""Archives made so that this tool and the person who opens them do not see the same files. Everything in them is harmless."""

import gzip
import io
import lzma
import struct
import tarfile
import time
import zipfile

import pytest

from route import files, kinds, rules, unpack
from route.case import Case
from web import FakeWeb

BAT, TEXT = b"@echo off\r\necho hello\r\n", b"Hello, this is a holiday.\r\n"


@pytest.fixture
def opened(tmp_path, monkeypatch):
    """What the step "What does it contain?" gives, with the real 7-Zip."""
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path / "home"))
    seven = files.FileRoute(Case.open("x", "zip", "x", "en"), web=FakeWeb({}))._seven()
    if not seven:
        pytest.skip("7-Zip is not here")
    monkeypatch.setattr(files.FileRoute, "_seven", lambda self: seven)

    def run(name, data):
        place = tmp_path / name
        place.write_bytes(data)
        case = Case.open(str(place), kinds.kind(data, name), name, "en")
        route = files.FileRoute(case, web=FakeWeb({}))
        route.items = [unpack.describe(1, place, name)]
        with case.working(case.plan("open", "open", "?", "7-Zip")) as step:
            route._open(step)
        return route

    return run


def seen(route):
    """Whether a person would be told to look: a file that can run was found, or a part stayed closed."""
    return any(one.runs for one in route.items[1:]) or any(gap.unread for gap in route.case.gaps)


def zipped(*rows, **how):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in rows:
            info = zipfile.ZipInfo(name)
            info.compress_type = zipfile.ZIP_DEFLATED
            for key, value in how.items() if name != "readme.txt" else ():
                setattr(info, key, value)
            archive.writestr(info, data)
    return out.getvalue()


def moved(data, by):
    """The same ZIP, whose places are counted from the start of a longer file."""
    data, at = bytearray(data), 0
    while (at := data.find(b"PK\x01\x02", at)) >= 0:
        data[at + 42 : at + 46] = struct.pack("<I", struct.unpack_from("<I", data, at + 42)[0] + by)
        at += 4
    end = data.rfind(b"PK\x05\x06")
    data[end + 16 : end + 20] = struct.pack("<I", struct.unpack_from("<I", data, end + 16)[0] + by)
    return bytes(data)


def tarred(*rows):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as archive:
        for name, data in rows:
            info = tarfile.TarInfo(name)
            if data is None:
                info.type, info.linkname = tarfile.SYMTYPE, "."
                archive.addfile(info)
            else:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    return out.getvalue()


README = ("readme.txt", TEXT)
FIRST = zipped(README)
TRAPS = {
    "two ZIP files, one behind the other": ("a.zip", FIRST + moved(zipped(("setup.bat", BAT)), len(FIRST))),
    "a file that says it is a folder": ("a.zip", zipped(README, ("setup.bat", BAT), external_attr=0x10, create_system=0)),
    "a name that ends with a dot": ("a.zip", zipped(README, ("setup.bat.", BAT))),
    "a name that ends with dots and spaces": ("a.zip", zipped(README, ("setup.bat. . .", BAT))),
    "a file behind a link": ("a.tar", tarred(README, ("d", None), ("d/setup.bat", BAT))),
    "a compressed script inside a ZIP (xz)": ("a.zip", zipped(README, ("setup.bat.xz", lzma.compress(BAT)))),
    "a compressed script inside a ZIP (gz)": ("a.zip", zipped(README, ("setup.bat.gz", gzip.compress(BAT)))),
    "a compressed script inside a ZIP (lzma)": ("a.zip", zipped(README, ("setup.bat.lzma", lzma.compress(BAT, lzma.FORMAT_ALONE)))),
    "a harmless twin for a name that ends with a dot": ("a.zip", zipped(README, ("setup.bat_", TEXT), ("setup.bat.", BAT))),
    "a TAR behind a TAR": ("a.tar", tarred(README) + tarred(("setup.bat", BAT))),
    "a TAR with a link, cut before its end": ("a.tar", tarred(("d", None), README, ("setup.bat", BAT * 400))[:3_000]),
    "an archive under the name of a page": ("a.zip", zipped(README, ("page.html", gzip.compress(tarred(("setup.bat", BAT)))))),
    "a ZIP behind some noise": ("a.zip", b"\0\1\2\3" * 64 + zipped(README, ("setup.bat", BAT))),
    "a ZIP behind some noise, in a ZIP": ("a.zip", zipped(README, ("b.zip", b"\0\1\2\3" * 64 + zipped(("setup.bat", BAT))))),
}  # fmt: skip


@pytest.mark.parametrize("trap", TRAPS)
def test_what_a_person_would_get_is_not_left_out_in_silence(opened, trap):
    route = opened(*TRAPS[trap])
    assert seen(route), [one.name for one in route.items]


def test_two_files_of_one_name_keep_their_own_signs(opened):
    route = opened("a.zip", zipped(("a.zip", zipped(("run.bat", BAT))), ("b.zip", zipped(("run.bat", BAT + b"rem 2"))), ("c.zip", zipped(("run.bat", BAT + b"rem 3")))))  # fmt: skip
    assert [one.name for one in route.items if one.kind == "script"] == [
        "run.bat",
        "b.zip/run.bat",
        "c.zip/run.bat",
    ]


@pytest.mark.parametrize(("name", "data"), [
    ("a.zip", FIRST), ("a.zip", zipped(README, ("folder/", b""), ("folder/b.txt", TEXT))), ("a.tar", tarred(README, ("latest", None))),
    ("a.txt.gz", gzip.compress(TEXT)), ("notes.z.txt", TEXT), ("a.zip", FIRST + b"\r\n"), ("a.zip", FIRST + bytes(512)),
])  # fmt: skip
def test_an_ordinary_archive_has_no_gap(opened, name, data):
    route = opened(name, data)
    assert not route.case.gaps and all(one.name for one in route.items)


@pytest.mark.parametrize(
    "before", [b"BM", b"ID3 ", b"\0" * 300, b"GIF89a", b"%PDF", b"RIFF", b"<!--" + bytes(300) + b"-->"]
)
def test_a_page_is_a_page_whatever_stands_before_it(tmp_path, before):
    page = b"<!doctype html><html><script>var a=new Uint8Array(atob('TVqQAAMA').split('').map(c=>c.charCodeAt(0)));var b=new Blob([a]);l.href=URL.createObjectURL(b);l.download='invoice.exe';l.click()</script></html>"
    (tmp_path / "invoice.html").write_bytes(before + page)
    item = unpack.describe(1, tmp_path / "invoice.html", "invoice.html")
    assert item.kind == "web_page"
    case = Case(tmp_path, "invoice.html", "web_page", "en", "invoice.html")
    files.look_document(case, case.plan("document", "read", "?", "x"), item)
    assert rules.decide(case, [], []).answer == "stop"


def test_marks_that_lead_to_the_same_zeros_do_not_last():
    marks = 14_000
    jumps = b"".join(b"\x28\xb5\x2f\xfd\0\0" + (((marks - n - 1) * 9) << 3).to_bytes(3, "little") for n in range(marks))  # fmt: skip
    began = time.monotonic()
    assert not list(unpack.frames(jumps + bytes(20_000_000), began + 3))
    assert time.monotonic() - began < 6
