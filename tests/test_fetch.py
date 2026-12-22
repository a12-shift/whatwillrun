import hashlib

import pytest

from whatwillrun.fetch import Fetcher, allowed_address


@pytest.fixture
def fetcher():
    return Fetcher(allow_private=True)


def test_a_page_is_read_with_its_fingerprint(site, fetcher):
    page = fetcher.get(site({"/x": "echo hi"}).url + "/x")
    assert (page.text, page.status, page.error) == ("echo hi", 200, "")
    assert page.sha256 == hashlib.sha256(b"echo hi").hexdigest()


def test_redirections_are_followed_and_kept(site, fetcher):
    web = site({"/a": (302, {"Location": "/b"}, ""), "/b": "ok"})
    page = fetcher.get(web.url + "/a")
    assert page.text == "ok"
    assert page.final_url == web.url + "/b"
    assert page.hops == [web.url + "/a", web.url + "/b"]


def test_a_redirection_loop_stops(site, fetcher):
    page = fetcher.get(site({"/a": (302, {"Location": "/a"}, "")}).url + "/a")
    assert page.error == "too_many_redirections"


def test_a_missing_page(site, fetcher):
    page = fetcher.get(site({}).url + "/a")
    assert (page.status, page.error, page.text) == (404, "http_404", None)


def test_a_file_that_is_too_big_is_cut(site):
    page = Fetcher(allow_private=True, max_bytes=1000).get(site({"/x": b"a" * 5000}).url + "/x")
    assert (page.error, page.sha256, page.complete) == ("too_big", "", False)


@pytest.mark.parametrize("name", ["Authorization", "x-apikey", "Auth-Key"])
def test_secrets_are_not_sent_to_another_site(site, fetcher, name):
    other = site({"/b": "ok"})
    first = site({"/a": (302, {"Location": other.url + "/b"}, "")})
    fetcher.get(first.url + "/a", headers={name: "Bearer x"})
    assert name in first.requests[0][1]
    assert name not in other.requests[0][1]


def test_a_form_is_sent(site, fetcher):
    web = site({"/api": "ok"})
    assert fetcher.get(web.url + "/api", form={"query": "get_info", "hash": "a b"}).text == "ok"
    assert web.forms == ["query=get_info&hash=a+b"]
    assert web.requests[0][1]["Content-Type"] == "application/x-www-form-urlencoded"


def test_two_forms_are_two_questions(site, fetcher):
    web = site({"/api": "ok"})
    for value in ("a", "b", "a"):
        fetcher.get(web.url + "/api", form={"hash": value})
    assert web.forms == ["hash=a", "hash=b"]


def test_a_form_is_not_sent_again_after_a_redirection(site, fetcher):
    web = site({"/api": (302, {"Location": "/b"}, ""), "/b": "ok"})
    assert fetcher.get(web.url + "/api", form={"hash": "a"}).text == "ok"
    assert web.forms == ["hash=a"]


def test_the_same_page_is_only_asked_once(site, fetcher):
    web = site({"/x": "ok"})
    fetcher.get(web.url + "/x")
    fetcher.get(web.url + "/x")
    assert len(web.requests) == 1
    fetcher.get(web.url + "/x", agent="browser")
    assert len(web.requests) == 2


def test_each_program_presents_itself_as_itself(site, fetcher):
    web = site({"/x": lambda headers: headers["User-Agent"]})
    assert "PowerShell" in fetcher.get(web.url + "/x", agent="powershell").text
    assert fetcher.get(web.url + "/x", agent="curl").text.startswith("curl/")
    assert fetcher.get(web.url + "/x", agent="ai powershell").text == "ai powershell"


@pytest.mark.parametrize(
    "url", ["http://127.0.0.1/x", "http://localhost/x", "http://[::1]/", "http://169.254.169.254/latest",
            "http://192.168.1.1/", "http://10.0.0.1/", "http://0.0.0.0/", "http://2130706433/"]
)  # fmt: skip
def test_the_local_network_is_out_of_reach(url):
    assert Fetcher().get(url).error in ("private_address", "no_such_site")


def test_a_redirection_to_the_local_network_is_refused(site, monkeypatch):
    web = site({"/a": (302, {"Location": "http://192.168.1.1/admin"}, "")})
    fetcher = Fetcher(allowed_hosts={"127.0.0.1"})
    assert fetcher.get(web.url + "/a").error == "private_address"


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://a.example/x", "javascript:1", "x", "http://"])
def test_only_web_addresses(url):
    assert Fetcher().get(url).error == "not_a_web_address"


def test_offline_asks_nothing(site):
    web = site({"/x": "ok"})
    assert Fetcher(offline=True, allow_private=True).get(web.url + "/x").error == "offline"
    assert web.requests == []


def test_a_name_that_does_not_exist():
    assert Fetcher().get("https://nothing.invalid/x").error == "no_such_site"


@pytest.mark.parametrize(
    ("body", "text"),
    [
        ("é".encode("utf-16"), "é"),
        (b"\xef\xbb\xbfhello", "hello"),
        ("é".encode("cp1252"), "é"),
        (b"MZ\x90\x00\x03\x00\x00\x00", None),
        (b"a\x00b\x00\x01\x02", None),
    ],
)
def test_text_is_decoded(site, fetcher, body, text):
    assert fetcher.get(site({"/x": body}).url + "/x").text == text


def test_addresses():
    assert allowed_address("140.82.121.3")
    assert not allowed_address("100.64.0.1")
    assert not allowed_address("::ffff:127.0.0.1")
