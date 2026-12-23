"""The compression of VMProtect opens without running anything, and what stays closed is counted and said."""

import lzma
import struct
import time

import pytest

from route import files, locks, program
from route.case import GOOD, PLAIN, Case
from web import FakeWeb

RUNS, READS, EMPTY = 0x60000020, 0x40000040, 0xE0000080
SETTINGS = b"\x5d\0\0\0\1"
HOW = {"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 2, "dict_size": 1 << 24}


def pe(sections, start=0x1000):
    """The smallest program of 64 bits with these places: name, address, size in memory, bytes on the disk, flags."""
    head = b"MZ" + b"\0" * 58 + struct.pack("<I", 0x40)
    size = max(at + (room + 0xFFF & ~0xFFF) for _, at, room, _, _ in sections)
    told = b"PE\0\0" + struct.pack("<2H3I2H", 0x8664, len(sections), 0, 0, 0, 0xF0, 0x22)
    more = bytearray(0xF0)
    struct.pack_into("<H", more, 0, 0x20B)
    struct.pack_into("<I", more, 16, start)
    struct.pack_into("<Q2I", more, 24, 0x140000000, 0x1000, 0x200)
    struct.pack_into("<2I", more, 56, size, 0x400)
    struct.pack_into("<I", more, 108, 16)
    rows, body = b"", b""
    for name, at, room, held, flags in sections:
        held += b"\0" * (-len(held) % 0x200)
        rows += name.encode().ljust(8, b"\0") + struct.pack("<6I2HI", room, at, len(held), 0x400 + len(body) if held else 0, 0, 0, 0, 0, flags)  # fmt: skip
        body += held
    return (head + told + bytes(more) + rows).ljust(0x400, b"\0") + body


def code(away, enters=2, calls=3):
    """Some functions, a few of which only lead to the protector."""
    out = bytearray(b"\x90" * 0x3000)
    for number in range(enters + calls):
        at = 0x100 * (number + 1)
        out[at : at + 5] = (b"\xe9" if number < enters else b"\xe8") + struct.pack("<i", away + 0x10 * number - (0x1000 + at + 5))  # fmt: skip
    out[0x2000:0x2020] = b"\\User Data\\Default\\Login Data\0\0\0"
    return bytes(out)


def locked(key=0x1234ABCD, texts=True, old=False, name=".zz1", **more):
    """What VMProtect makes of a program: two empty places, and their pieces in its own one."""
    places = [(0x1000, code(0x10000, **more))] + ([(0x5000, b"key4.db\0" * 64)] if texts else [])
    held, sources = bytearray(b"\x01" * 0x100 + SETTINGS + b"\x01" * 11), []
    for _, body in places:
        sources.append(0x10000 + len(held))
        held += lzma.compress(body, lzma.FORMAT_RAW, filters=[HOW]) + b"\x01" * 16
    held += struct.pack("<2I", 0x10100, 5) if old else struct.pack("<I", 0x10100)
    for number, (at, _) in enumerate(places):
        held += struct.pack("<2I", sources[number], at ^ (0 if old else locks._turn(key, 7 * number)))
    rows = [(".text", 0x1000, 0x3000, b"", RUNS)] + ([(".rdata", 0x5000, 0x200, b"", READS)] if texts else [])
    return pe([*rows, (name, 0x10000, 0x4000, bytes(held), RUNS)], 0x10000)


@pytest.mark.parametrize("how", [{}, {"old": True}, {"key": 0xFFFFFFFF}, {"texts": False}, {"texts": False, "old": True}])  # fmt: skip
def test_the_code_comes_back_whole_without_running_anything(how):
    opened = locks.vmprotect(locked(**how))
    assert opened and opened.by == "VMProtect" and code(0x10000)[:0x3000] in opened.data
    assert (b"key4.db" in opened.data) == how.get("texts", True)
    assert (opened.kept, opened.hidden) == (2, 3)
    told = program.read(opened.data)
    assert not told.broken and [one.size for one in told.sections][:1] == [0x3000]


def test_a_few_bytes_in_a_big_place_are_a_decoy():
    held = b"\x01" * 0x100 + SETTINGS + b"\x01" * 11
    piece = lzma.compress(b"\x90" * 16, lzma.FORMAT_RAW, filters=[HOW])
    held += piece + b"\x01" * 16 + struct.pack("<3I", 0x10100, 0x10110, 0x1000 ^ 0x1234ABCD)
    assert locks.vmprotect(pe([(".text", 0x1000, 0x3000, b"", RUNS), (".zz1", 0x10000, 0x4000, held, RUNS)], 0x10000)) is None  # fmt: skip


def test_a_damaged_piece_or_another_lock_opens_nothing():
    whole = locked()
    assert locks.vmprotect(whole[:0x520] + b"\xff" * 16 + whole[0x530:]) is None  # in the first piece
    upx = pe(
        [("UPX0", 0x1000, 0x8000, b"", EMPTY), ("UPX1", 0x9000, 0x200, b"\x01" * 0x200, 0xE0000040)], 0x9000
    )
    assert locks.hollow(upx) and locks.vmprotect(upx) is None
    for nothing in (b"", b"MZ", b"MZ" + b"\0" * 300, whole[:0x200]):
        assert locks.vmprotect(nothing) is None


def test_an_ordinary_program_has_no_lock():
    plain = pe([(".text", 0x1000, 0x200, b"\x90" * 0x200, RUNS), (".data", 0x2000, 0x900, b"", 0xC0000080)])
    build = pe([(".textbss", 0x1000, 0x9000, b"", 0xE00000A0), (".text", 0xA000, 0x200, b"\x90" * 0x200, RUNS)], 0xA000)  # fmt: skip
    assert not locks.hollow(plain) and not locks.shaped(plain) and not locks.hollow(build)
    assert locks.shaped(locked()) and locks.hollow(locked()[:4096])


def test_a_program_made_to_keep_this_busy_is_left(monkeypatch):
    monkeypatch.setattr(locks, "PATIENCE", 0.5)
    rows = [(".text", 0x1000, 0x3000, b"", RUNS), (".rdata", 0x5000, 0x200, b"", READS)]
    trap = pe([*rows, (".zz1", 0x10000, 0x800000, b"\x01\x02\x01\x00" * 0x200000, RUNS)])
    began = time.monotonic()
    assert locks.vmprotect(trap) is None and time.monotonic() - began < 10


def test_a_piece_never_grows_beyond_its_place():
    bomb = lzma.compress(b"\0" * 50_000_000, lzma.FORMAT_RAW, filters=[HOW])
    assert locks._unfold(bomb, 0, SETTINGS, 0x1000) == b""


def test_a_table_outside_of_every_place_opens_nothing():
    whole = locked()
    at = whole.rindex(struct.pack("<2I", 0x10110, 0x1000 ^ 0x1234ABCD))
    moved = whole[:at] + b"\x01" * 24 + whole[at + 24 :] + whole[at - 4 : at + 24]
    assert locks.vmprotect(moved) is None


@pytest.mark.parametrize("piece", [b"\xe9" * 12_000_000, b"\x90" * 12_000_000])
def test_small_files_that_unfold_a_lot_do_not_keep_this_busy(monkeypatch, piece):
    monkeypatch.setattr(locks, "PATIENCE", 1)
    held = (
        b"\x01" * 0x100
        + SETTINGS
        + b"\x01" * 11
        + lzma.compress(piece, lzma.FORMAT_RAW, filters=[HOW])
        + b"\x01" * 16
    )
    held += struct.pack("<I", 0x2000100) + struct.pack("<4I", 0x2000110, 0x1000, 0x2000120, 0x1000000) * 60
    rows = [(".text", 0x1000, len(piece), b"", RUNS), (".rdata", 0x1000000, 0x200, b"", READS)]
    began = time.monotonic()
    locks.vmprotect(pe([*rows, (".zz1", 0x2000000, 0x4000, held, RUNS)], 0x2000000))
    assert time.monotonic() - began < 8


def test_places_that_show_the_same_bytes_do_not_fill_the_memory(monkeypatch):
    monkeypatch.setattr(locks, "MOST", 0x9000)
    assert locks.vmprotect(locked()) is None


@pytest.mark.parametrize("name", [".data", ".page1", "INIT", ".text1"])
def test_the_name_of_a_place_does_not_hide_what_stays_closed(name):
    opened = locks.vmprotect(locked(name=name))
    assert opened and (opened.kept, opened.hidden) == (2, 3)
    assert locks.shaped(pe([(".text", 0x1000, 0x200, b"\x90" * 0x200, RUNS), (name, 0x2000, 0x200, b"\x90" * 0x200, RUNS)]))  # fmt: skip


# In the route


@pytest.fixture
def route(tmp_path):
    case = Case(tmp_path, str(tmp_path / "a.exe"), "windows_program", "en", "a.exe")
    (tmp_path / "a.exe").write_bytes(locked())
    route = files.FileRoute(case, web=FakeWeb({}))
    route.items = [files.unpack.describe(1, tmp_path / "a.exe", "a.exe")]
    return route


def opened(route):
    step = route.case.plan("open", "open", "?", "7-Zip")
    with route.case.working(step):
        route._open(step)
    return route.case.step("unlock")


def test_what_comes_out_is_read_like_any_file_and_asked_to_nobody(route):
    step = opened(route)
    assert step.state == "done" and "without running anything" in step.result and "2 functions" in step.result
    assert [one.name for one in route.items] == ["a.exe", "a-unlocked.exe"]
    assert [one.name for one in route.runnable] == ["a.exe"]  # no source has ever seen the second one
    assert [one.name for one in route._doubtful()] == ["a.exe", "a-unlocked.exe"]
    assert b"Login Data" in route.items[1].data and b"Login Data" not in route.items[0].data


def test_the_part_that_stays_closed_forbids_a_green_answer(route, monkeypatch):
    monkeypatch.setattr(files.learning, "recall", lambda *_: None)
    opened(route)
    route.unread = {1}
    quiet = route.case.plan("traces", "read", "?", "x")
    with route.case.working(quiet):
        route.case.good(quiet)
    assert quiet.tone == GOOD
    route.close()
    said = [gap.text for gap in route.case.gaps if gap.unread]
    assert quiet.tone == PLAIN and route.case.verdict.answer == "check"
    assert any("2 functions" in one and "3 calls" in one for one in said) and not any("nobody can read" in one for one in said)  # fmt: skip


def test_a_lock_behind_the_lock_is_still_a_lock(route, tmp_path, monkeypatch):
    import random

    monkeypatch.setattr(files.learning, "recall", lambda *_: None)
    noise = random.Random(1).randbytes(0x3000)
    monkeypatch.setitem(locked.__globals__, "code", lambda *_, **__: noise)
    (tmp_path / "a.exe").write_bytes(locked())
    route.items = [files.unpack.describe(1, tmp_path / "a.exe", "a.exe")]
    opened(route)
    step = route.case.plan("abilities", "read", "?", "pefile")
    with route.case.working(step):
        route._abilities(step)
    route.close()
    assert any("nobody can read it from outside" in gap.text for gap in route.case.gaps)


def test_the_code_of_the_lock_itself_was_never_read(route, tmp_path):
    """It runs before the program: a decoy could be compressed, and the rest hidden there."""
    (tmp_path / "a.exe").write_bytes(locked(enters=0, calls=0))
    route.items = [files.unpack.describe(1, tmp_path / "a.exe", "a.exe")]
    assert "runs first was not read" in opened(route).result


def test_a_lock_that_does_not_open_is_said(route, tmp_path):
    (tmp_path / "a.exe").write_bytes(pe([(".one", 0x1000, 0x8000, b"", EMPTY), (".two", 0x9000, 0x200, b"\x01" * 0x200, 0xE0000040)], 0x9000))  # fmt: skip
    route.items = [files.unpack.describe(1, tmp_path / "a.exe", "a.exe")]
    step = opened(route)
    assert step.state == "unable" and len(route.items) == 1 and "nothing is run here" in step.result


def test_the_name_of_a_protector_that_nothing_shows_is_not_a_lock(route, monkeypatch, tmp_path):
    """Detect It Easy named VMProtect in a program of 180 kB whose code was in clear."""
    told = b'{"detects":[{"values":[{"type":"Protector","name":"VMProtect","version":"new"}]}]}'
    monkeypatch.setattr(
        files, "run", lambda *_, **__: type("Ran", (), {"out": told, "text": told.decode()})()
    )
    monkeypatch.setattr(files.Tool, "path", lambda self: tmp_path)
    plain = tmp_path / "b.exe"
    plain.write_bytes(pe([(".text", 0x1000, 0x200, b"\x90" * 0x200, RUNS)]))
    for item, lock in ((files.unpack.describe(1, plain, "b.exe"), None), (route.items[0], "VMProtect")):
        names = route._detect(item)
        assert item.notes.get("protector") == lock and bool(names) == bool(lock)
