"""Where the links of a document lead: the only malware of my first measures that got NOTHING FOUND was a PDF with one."""

from datetime import UTC, datetime, timedelta

import pytest

from route import documents, files, leads, rules, sites
from route.case import Case
from route.unpack import Item


@pytest.fixture
def world(monkeypatch, tmp_path):
    """The public sources, as they would answer."""

    def look(links, blocked=(), listed=(), days=None, rank=0, silent=False, blind=(), name="a.pdf"):
        case = Case(tmp_path, "a.pdf", "pdf", "en", "a.pdf")
        step = case.plan("leads", "read", "Where do its links lead?", "filters")
        asked = []

        def filtered(web, host):
            asked.append(host)
            return {one: None if silent else one in blocked for one in ("A", "B", "C")}

        monkeypatch.setattr(sites, "rank", lambda web, site: None if silent else rank)
        monkeypatch.setattr(sites, "filtered", filtered)
        monkeypatch.setattr(sites, "listed", lambda web, one, which: None if silent else "host" if which.name in listed else "")  # fmt: skip
        day = datetime.now(UTC).date() - timedelta(days=days) if days is not None else None
        monkeypatch.setattr(sites, "created", lambda web, site: (day, "registry"))
        with case.working(step):
            leads.look(case, None, step, [(name, link) for link in links], blind)
        return case, step, asked

    return look


def answer(case):
    return rules.decide(case, [], []).answer


def test_a_button_that_leads_to_a_new_site_is_never_nothing_found(world):
    case, step, _ = world(["https://invoice-portal.example.com/view"], days=9)
    assert "a site opened 9 days ago" in step.result and answer(case) == "check"


def test_a_link_on_a_list_of_phishing_is_a_proof(world):
    case, step, _ = world(["https://trap.example.com/"], listed=("Phishing Army",), days=400)
    assert (
        answer(case) == "stop" and case.findings[0].kind == "phishes" and "known as dangerous" in step.result
    )


@pytest.mark.parametrize(("blocked", "said"), [(("A",), "check"), (("A", "B"), "stop")])
def test_two_filters_are_a_proof_and_one_is_a_sign(world, blocked, said):
    case, _, _ = world(["https://trap.example.com/"], blocked=blocked, days=400)
    assert answer(case) == said


def test_one_broken_link_does_not_hide_the_others(world):
    case, _, _ = world(["http://[x", "https://trap.example.com/"], blocked=("A", "B"), days=400)
    assert answer(case) == "stop" and any("do not read alike" in gap.text for gap in case.gaps)


@pytest.mark.parametrize("link", [
    "https://bit.ly/3abc", "https://t.co/x", "https://linktr.ee/x", "https://somebody.github.io/form", "https://8.8.8.8/a", "https://sites.google.com/view/bank",
    "https://docs.google.com/forms/d/x", "https://drive.google.com/uc?export=download&id=1", "https://www.dropbox.com/s/x/a.exe", "https://www.mediafire.com/file/x",
    "https://t.me/x", "https://github.com/x/y/releases/download/v1/setup.exe",
])  # fmt: skip
def test_a_well_known_name_says_nothing_of_a_page_that_anybody_writes(world, link):
    case, step, _ = world([link], rank=50, days=5_000)
    assert answer(case) == "check" and step.tone != "good"


@pytest.mark.parametrize("link", [
    "https://www.google.com/url?q=https://thief.example.com/login&sa=D", "https://www.google.com/amp/s/thief.example.com/login",
    "https://l.facebook.com/l.php?u=https%3A%2F%2Fthief.example.com%2Flogin",
])  # fmt: skip
def test_the_place_behind_a_well_known_door_is_looked_at(world, link):
    case, _, asked = world([link], blocked=("A", "B"), days=400)
    assert "thief.example.com" in asked and answer(case) == "stop"


def test_an_ordinary_document_raises_nothing(world):
    case, step, _ = world(
        ["https://www.my-old-school.com/course", "https://github.com/ip7z/7zip"], days=4_000
    )
    assert (
        not case.findings and not case.gaps and "not new" in step.result and answer(case) == "nothing_found"
    )


def test_the_most_visited_sites_are_not_even_asked(world):
    _, step, asked = world(["https://en.wikipedia.org/wiki/PDF"], rank=12)
    assert not asked and step.result == "well-known sites: en.wikipedia.org"


def test_a_guide_that_names_the_box_and_a_library_of_discord_is_not_a_trap(world):
    case, _, asked = world(["http://127.0.0.1:3000/dashboard", "http://192.168.1.1/", "https://discord.js.org/docs"], days=4_000)  # fmt: skip
    assert answer(case) == "check" and asked == ["discord.js.org"]


def test_the_name_of_a_computer_at_work_is_told_to_nobody(world):
    _, step, asked = world(["http://intranet/sheet", "http://files.corp.lan/x", "file:///C:/x"])
    assert not asked and step.tone == "good"


def test_silent_sources_are_not_a_good_answer(world):
    case, step, _ = world(["https://old-pirate-site.com/login"], silent=True, days=5_000)
    assert answer(case) == "check" and step.tone != "good" and "no source answered" in step.result


def test_a_document_that_nobody_could_read_has_no_nowhere(world):
    _, step, _ = world([], blind=["a.pdf"])
    assert step.state == "unable" and "nowhere" not in step.result


def test_a_document_that_leads_to_many_sites_says_what_was_left_out(world):
    case, step, asked = world([f"https://site{n}.com/" for n in range(12)], days=4_000)
    assert len(asked) == leads.MOST and "4 more site(s) not looked at" in step.result.replace("sites", "site(s)") and case.gaps  # fmt: skip


def test_a_document_inside_an_archive_is_named(world):
    case, _, _ = world(["https://invoice-portal.example.com/"], days=9, name="x/Contract.pdf")
    assert case.gaps[0].text.startswith("Contract.pdf leads to invoice-portal.example.com")


@pytest.mark.parametrize(("kind", "data"), [
    ("pdf", b"%PDF-1.4 /URI <" + b"https://thief.example.com/login".hex().encode() + b">"),
    ("pdf", b"%PDF-1.4 /URI (https://thief.example.com/log\\151n)"), ("pdf", b"%PDF-1.4 /URI(https://thief.example.com/a_\\(1\\))"),
    ("pdf", b"%PDF-1.4 /URI (www.thief.example.com/login)"), ("pdf", b"%PDF-1.4 /URI (https://thief.example.com/(a))"),
    ("rtf", b'{\\rtf1{\\field{\\*\\fldinst HYPERLINK "http://thief.example.com/login"}{\\fldrslt Click}}}'),
    ("rtf", b"{\\rtf1{\\field{\\*\\fldinst HYPERLINK \"\\'68\\'74\\'74\\'70://thief.example.com/login\"}}}"),
    ("onenote", b"\0\0" + "https://thief.example.com/login".encode("utf-16-le") + b"\0\0"),
])  # fmt: skip
def test_a_link_is_found_whatever_the_way_it_is_written(tmp_path, kind, data):
    case = Case(tmp_path, "a", kind, "en", "a")
    path = tmp_path / "a.part"
    path.write_bytes(data)
    item = Item(1, f"a.{kind}", kind, len(data), "", str(path))
    _, links = documents.look_document(case, case.plan("document", "read", "?", "x"), item)
    assert any("thief.example.com" in link for link in links)


def test_a_pdf_inside_a_zip_gets_the_same_question(tmp_path):
    for kinds_of, asked in (
        (("zip", "pdf"), True),
        (("windows_program", "web_page"), False),
        (("pdf",), True),
    ):
        case = Case(tmp_path, "a", kinds_of[0], "en", "a")
        route = files.FileRoute(case, web=None)
        route.items = [Item(n, f"a.{kind}", kind, 0, "", str(tmp_path / "none")) for n, kind in enumerate(kinds_of, 1)]  # fmt: skip
        for item in route.items:
            item.kept = b""
        route._plan_reading()
        assert bool(case.step("leads")) is asked


def test_nothing_is_said_of_a_page_that_nobody_opened(world):
    from route import behaviour

    case, _, _ = world(["https://bit.ly/3abc"])
    with case.working(case.plan("document", "read", "?", "x")):
        pass
    case.items = [{"number": 1, "name": "a.pdf", "kind": "pdf"}]
    told = {one["id"]: one["state"] for one in behaviour.judge(case)["harms"]}
    assert told["phishes"] == "beyond" and told["hides"] == "no"
