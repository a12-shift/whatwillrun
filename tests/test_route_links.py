"""Links, with an imaginary internet."""

import base64
import hashlib
import json
import struct

import pytest

from route import links, sites, sources
from route.case import Case
from web import FakeWeb


@pytest.mark.parametrize(("url", "trick"), [
    ("https://paypal.com.secure-login.top/x", ("brand", "paypal")), ("https://disc0rd-nitro.gift", ("twin", "discord")),
    ("https://xn--pypal-4ve.com", ("twin", "paypal")), ("https://steamcommunlty.com/tradeoffer", ("near", "steamcommunity")),
    ("https://paypal.github.io", ("brand", "paypal")), ("https://google.com@evil.example/", ("at", "google.com")), ("http://1.2.3.4/a", ("number", "1.2.3.4")),
    ("https://bit.ly/abc", ("short", "bit.ly")),
])  # fmt: skip
def test_addresses_that_lie(url, trick):
    assert trick in sites.read(url).tricks


@pytest.mark.parametrize("url", [
    "https://www.paypal.com/signin", "https://release-assets.githubusercontent.com/a", "https://applewood-farm.com", "https://www.service-public.fr/", "https://a12-shift.github.io/",
])  # fmt: skip
def test_ordinary_addresses(url):
    assert sites.read(url).tricks == []


@pytest.mark.parametrize(("url", "private"), [
    ("https://a.example/reset?token=abcdef123456", "key"), ("https://a.example/?u=me@mail.example", "mail"), ("https://a.example/t/8f3KZ92hds71hdsa8812x", "code"),
    ("https://a.example/blog/how-to-install-python-3-on-windows-10", ""), ("https://a.example/", ""),
])  # fmt: skip
def test_links_made_for_one_person(url, private):
    assert sites.read(url).private == private


# Filters


def question(host):
    name = b"".join(bytes([len(label)]) + label.encode() for label in host.split("."))
    return struct.pack(">6H", 0, 0x0100, 1, 0, 0, 0) + name + b"\0" + struct.pack(">2H", 1, 1)


def answer(host, *addresses):
    asked = question(host)
    rows = b"".join(
        b"\xc0\x0c" + struct.pack(">2HIH", 1, 1, 60, 4) + bytes(map(int, one.split("."))) for one in addresses
    )
    return struct.pack(">6H", 0, 0x8180, 1, len(addresses), 0, 0) + asked[12:] + rows


def dns(host, refused=(), silent=(), broken=()):
    """The pages of the filters for this name."""
    pages = {}
    for name, (service, sign, test) in sites.FILTERS.items():
        for asked in filter(None, (host, test)):
            coded = base64.urlsafe_b64encode(question(asked)).decode().rstrip("=")
            shown = (
                sign
                if (asked == host and name in refused) or (asked == test and name not in broken)
                else "9.9.9.9"
            )
            pages[f"{service}?dns={coded}"] = Exception("offline") if name in silent else answer(asked, shown)
    coded = base64.urlsafe_b64encode(question(host)).decode().rstrip("=")
    return pages | {f"https://dns.google/dns-query?dns={coded}": answer(host, "9.9.9.9")}


def test_a_filter_refuses_accepts_or_says_nothing():
    web = FakeWeb(dns("bad.example", refused=("Cloudflare",), silent=("AdGuard",)))
    assert sites.filtered(web, "bad.example") == {"Cloudflare": True, "Control D": False, "AdGuard": None}


def test_a_filter_that_misses_its_own_test_does_not_count():
    web = FakeWeb(dns("a.example", broken=("Control D",)))
    assert sites.filtered(web, "a.example")["Control D"] is None


# Lists


def one_list(data, weight="proof"):
    return sites.List(
        "Test", "https://list.example/", 4, weight, ("bad", "mauvais"), "https://list.example/"
    ), FakeWeb({"https://list.example/": data})


@pytest.mark.parametrize(("url", "how"), [
    ("https://bad.example.com/a", "host"), ("https://www.evil.com/", "host"), ("https://x.evil.com/", "site"), ("https://good.com/", ""), ("https://mine.github.io/", ""),
])  # fmt: skip
def test_a_list_matches_the_name_or_its_site_never_a_platform(tmp_path, monkeypatch, url, how):
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path))
    one, web = one_list(
        "# list\nbad.example.com\nevil.com\ngithub.io\n" + "\n".join(f"n{i}.example" for i in range(100))
    )
    assert sites.listed(web, sites.read(url), one) == how


def test_a_list_of_fingerprints(tmp_path, monkeypatch):
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path))
    data = json.dumps([hashlib.sha256(b"evil.com").hexdigest()] * 30)
    one = sites.List(
        "Hash", "https://list.example/", 4, "proof", ("", ""), "", lambda data: set(json.loads(data))
    )
    assert (
        sites.listed(FakeWeb({"https://list.example/": data}), sites.read("https://evil.com"), one) == "host"
    )


def test_a_page_instead_of_a_list_is_not_an_empty_list(tmp_path, monkeypatch):
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path))
    one, web = one_list("<html>" + "x" * 5000)
    assert sites.listed(web, sites.read("https://evil.com"), one) is None


# The page


def test_the_words_of_a_wallet():
    assert links.read_page(
        "<p>Enter your recovery phrase</p><textarea></textarea>", "https://a.example"
    ).phrase
    assert not links.read_page("<p>Never share your recovery phrase</p>", "https://a.example").phrase


def test_what_a_page_asks_for():
    told = links.read_page(
        '<title>PayPal</title><form action="https://b.example/x"><input type=password><input name="cc-number"></form>',
        "https://a.example",
    )
    assert (told.brand, told.password, told.card, told.sends) == ("paypal", True, True, ["b.example"])


@pytest.mark.parametrize(("text", "found"), [
    ("RCS Paris 552 100 554", ["552100554"]), ("TVA FR 96 552100554", ["552100554"]), ("SIRET : 552 100 554 00021", ["552100554"]), ("SIREN 123 456 789", []), ("tel 552100554", []),
])  # fmt: skip
def test_company_numbers(text, found):
    assert sites.sirens(text) == found


# The whole route


@pytest.fixture
def follow(tmp_path, monkeypatch):
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path))
    monkeypatch.setattr(sites, "_whois", lambda server, name: "")
    monkeypatch.setattr(sources, "key", lambda name: "")
    monkeypatch.setattr(sources, "token", lambda: "")
    monkeypatch.setattr(sites, "rank", lambda web, site: 50 if site == "paypal.com" else 0)

    def build(url, page, created="2015-01-01", **filters):
        address = sites.read(url)
        web = FakeWeb(
            dns(address.host, **filters)
            | {url: page}
            | {one.url: "\n".join(f"n{i}.example" for i in range(200)) for one in sites.LISTS}
        )
        web.pages["https://data.iana.org/rdap/dns.json"] = {
            "services": [[["example", "com", "top"], ["https://rdap.example/"]]]
        }
        web.pages[f"https://rdap.example/domain/{address.site}"] = {
            "events": [{"eventAction": "registration", "eventDate": created + "T00:00:00Z"}]
        }
        monkeypatch.setattr(sites, "listed", lambda web, address, one: "")
        case = Case.open(url, "url", address.host, "en")
        route = links.LinkRoute(case, web=web)
        route.follow(url)
        route.close()
        return case, web

    return build


def test_an_old_ordinary_page(follow):
    case, _ = follow("https://garden.example/", "<html lang=en><title>Garden</title><p>" + "flowers " * 60)
    assert case.verdict.answer == "nothing_found", (case.findings, case.gaps)


def test_a_new_name_is_never_nothing_found(follow):
    from datetime import UTC, datetime, timedelta

    day = f"{datetime.now(UTC) - timedelta(days=5):%Y-%m-%d}"
    case, _ = follow(
        "https://garden.example/", "<html><title>Garden</title><p>" + "flowers " * 60, created=day
    )
    assert case.verdict.answer == "check"


def test_a_brand_and_a_password_on_a_foreign_site_is_a_proof(follow):
    case, _ = follow(
        "https://account-check.example/",
        "<html><title>Log in to PayPal</title><form><input type=password></form>",
    )
    assert case.verdict.answer == "stop"
    assert any(one.family == "theft" and one.weight == "proof" for one in case.findings)


def test_the_real_site_of_a_brand_may_ask_for_a_password(follow):
    case, _ = follow(
        "https://www.paypal.com/signin",
        "<html><title>Log in to PayPal</title><p>" + "word " * 60 + "<form><input type=password></form>",
    )
    assert case.verdict.answer == "nothing_found", (case.findings, case.gaps)


def test_two_filters_are_a_proof_and_one_is_not(follow):
    page = "<html><title>x</title><p>" + "word " * 60
    assert follow("https://a.example/", page, refused=("Cloudflare", "AdGuard"))[0].verdict.answer == "stop"
    assert follow("https://b.example/", page, refused=("AdGuard",))[0].verdict.answer == "check"


def test_a_private_link_is_not_visited_nor_told(follow):
    url = "https://parcel.example/t/8f3KZ92hds71hdsa8812x"
    case, web = follow(url, "<html>")
    assert not any("8f3KZ" in asked for asked, _ in web.asked)
    assert case.step("page").state == "skipped" and case.verdict.answer == "check"


def test_a_page_that_only_shows_a_robot_test_is_a_gap(follow):
    case, _ = follow(
        "https://a.example/",
        '<html><title>Just a moment</title><script src="https://challenges.cloudflare.com/x"></script>',
    )
    assert case.verdict.answer == "check" and any("robot" in gap.text for gap in case.gaps)


# VirusTotal for agents, on a server of my own


def test_the_identity_is_created_once_and_kept(site, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    server = site({"/api/v3/agents/register": json.dumps({"agent_token": "vtai_abc123"})})
    assert sources.register(server.url.rstrip("/")) == ""
    assert sources.token() == "vtai_abc123"
    assert sources.register("http://127.0.0.1:9") == ""  # a second identity is never asked


def test_the_identity_answers_for_files_and_sites(site, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    sources.place().parent.mkdir()
    sources.place().write_text("Authorization: Bearer vtai_abc123\n")
    stats = {
        "last_analysis_stats": {"malicious": 30, "undetected": 40},
        "detections": ["Trojan.Kepavll", "Win32/Kepavll"],
    }
    server = site(
        {
            "/api/v3/files/aa": json.dumps({"data": stats}),
            "/api/v3/domains/bad.example": json.dumps({"data": stats}),
        }
    )
    engine = sources.Engines(FakeWeb(), server.url.rstrip("/"))
    told = engine.look_up("aa")
    assert (told.state, told.malicious, told.engines, told.family) == ("malware", 30, 70, "kepavll")
    assert engine.site("bad.example").malicious == 30
    assert engine.site("other.example").state == "unknown"
