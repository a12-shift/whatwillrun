import pytest

from web import FakeWeb
from whatwillrun.reputation import BAZAAR, MalwareBazaar, Sample, VirusTotal, registry_address, registry_share

HASH = "a" * 64
URL = f"https://www.virustotal.com/api/v3/files/{HASH}"


MAJOR = ("Kaspersky", "Microsoft", "ESET-NOD32", "Sophos", "Symantec")


def answer(malicious=0, clean=60, names=(), family="", found_by=None, sources=100, **more):
    """`found_by` gives what each engine says. Without it, big ones agree on the family."""
    if found_by is None:
        found_by = {engine: f"{engine[:4]}.{family or 'Generic'}.A" for engine in MAJOR[:malicious]}
    attributes = {
        "last_analysis_stats": {"malicious": malicious, "suspicious": 0, "undetected": clean, "harmless": 0},
        "last_analysis_results": {
            engine: {"category": "malicious", "result": result} for engine, result in found_by.items()
        },
        "unique_sources": sources,
        "names": list(names),
    }
    if family:
        attributes["popular_threat_classification"] = {
            "suggested_threat_label": f"trojan.{family}",
            "popular_threat_name": [{"value": family, "count": 9}],
        }
    return {"data": {"attributes": attributes | more}}


def ask(page, key="secret"):
    web = FakeWeb({URL: page} if page is not None else {})
    return VirusTotal(web, key).look_up(HASH), web


def test_a_clean_file():
    found, web = ask(answer(clean=70, names=["uv.exe"]))
    assert (found.state, found.malicious, found.engines, found.sources) == ("clean", 0, 70, 100)
    assert web.headers[URL] == {"x-apikey": "secret"}


def test_a_named_malware():
    found, _ = ask(answer(malicious=40, family="lumma"))
    assert (found.state, found.family, found.opinions.harm) == ("detected", "Lumma Stealer", "steals")


@pytest.mark.parametrize(
    "family",
    [
        "generic",
        "msil",
        "",
        "heur",
        "usblej26",
        "gen2",
        "upx",
        "vmprotect",
        "malicious",
    ],
)
def test_vague_or_made_up_names_are_not_a_proof(family):
    assert ask(answer(malicious=4, clean=50, family=family))[0].family == ""
    said = {engine: f"{engine[:4]}.{family}" for engine in MAJOR[:4]}
    assert ask(answer(27, family=family, found_by=said))[0].state == "detected"


@pytest.mark.parametrize(
    "found_by",
    [
        {"Avira": "TR/Lumex.A", "F-Secure": "Trojan.TR/Lumex.A"},  # the same engine under two names
        {"TrendMicro": "Trojan.Lumex", "TrendMicro-HouseCall": "Trojan.Lumex"},
        {"BitDefender": "Gen:Lumex.1", "GData": "Gen:Lumex.1", "Emsisoft": "Gen:Lumex.1 (B)"},
        {"Avast": "Win32:Lumex", "AVG": "Win32:Lumex"},
        {"Ikarus": "Trojan.Win32.Lumex", "Zillya": "Trojan.Win32.Lumex"},  # one copies the other
    ],
)
def test_a_name_repeated_by_one_company_is_not_a_proof(found_by):
    others = {engine: "Trojan.Generic" for engine in ("Kaspersky", "Microsoft", "Sophos")}
    assert ask(answer(17, family="lumex", found_by=others | found_by))[0].state == "detected"


def test_small_engines_alone_are_not_a_proof():
    small = {engine: "Trojan.Lumma" for engine in ("Bkav", "Zillya", "Jiangmin", "MaxSecure", "Cynet")}
    assert ask(answer(6, family="lumma", found_by=small))[0].state == "detected"
    two = small | {"Kaspersky": "Trojan.Lumma", "Microsoft": "Trojan.Lumma"}
    assert ask(answer(7, family="lumma", found_by=two))[0].state == "detected"


def test_a_number_of_engines_is_never_a_proof():
    """Two official tools of GitHub are reported by 28 and by 47 engines, and none of these says that they harm anybody."""
    said = {engine: f"{engine[:4]}.Generic" for engine in MAJOR}
    assert ask(answer(26, found_by=said))[0].state == "detected"
    many = {f"Engine{number}": f"Trojan.Generic.{chr(97 + number)}" for number in range(26)}
    assert ask(answer(47, found_by=said | many))[0].state == "detected"


@pytest.mark.parametrize(
    ("word", "harm"),
    [("Miner", "mines"), ("Keylogger", "spies"), ("Stealer", "steals"), ("TrojanDownloader", "brings")],
)
def test_engines_that_say_what_it_does_are_heard_and_prove_nothing(word, harm):
    """No common name is needed: each says it in its own words. Two of them are not enough."""
    said = {engine: f"{engine[:4]}.{word}.{number}" for number, engine in enumerate(MAJOR)}
    found, _ = ask(answer(27, found_by=said))
    assert (found.state, found.opinions.harm, found.opinions.sure) == ("detected", harm, True)
    two = dict(list(said.items())[:2]) | {engine: f"{engine[:4]}.Generic" for engine in MAJOR[2:]}
    assert not ask(answer(27, found_by=two))[0].opinions.sure


def test_one_or_two_detections_are_only_doubts():
    assert ask(answer(malicious=2, family="lumma"))[0].state == "doubt"


def test_a_certificate_taken_back_by_its_issuer():
    signature = {"verified": "A certificate was explicitly revoked by its issuer."}
    assert ask(answer(signature_info=signature))[0].revoked
    assert not ask(answer(signature_info={"verified": "Signed"}))[0].revoked
    assert not ask(answer())[0].revoked


def test_an_archive_that_nobody_could_open():
    """VirusTotal says what it saw inside an archive. When it saw nothing, no engine did either."""
    archive = {"type_tags": ["compressed", "rar"]}
    assert ask(answer(**archive, tags=["rar"]))[0].closed
    assert not ask(answer(**archive, tags=["rar", "contains-pe"]))[0].closed
    assert not ask(answer(**archive, tags=["rar", "contains-elf"]))[0].closed
    assert not ask(answer(type_tags=["executable", "peexe"], tags=["peexe"]))[0].closed
    assert not ask(answer())[0].closed


def test_an_unknown_file():
    assert ask(None)[0].state == "unknown"


def test_without_a_key_nothing_is_asked():
    found, web = ask(answer(), key="")
    assert found.state == "no_key"
    assert web.asked == []


@pytest.mark.parametrize(
    ("error", "state"), [("http_429", "limited"), ("http_401", "bad_key"), ("offline", "offline")]
)
def test_when_virustotal_does_not_answer(error, state):
    assert ask(Exception(error))[0].state == state


def test_the_key_never_shows():
    assert "secret" not in repr(VirusTotal(FakeWeb(), "secret"))


def registry(*texts, status=0):
    answers = [{"name": "x", "type": 16, "TTL": 900, "data": f'"{text}"'} for text in texts]
    return FakeWeb({registry_address(HASH): {"Status": status, "Answer": answers}})


def test_the_registry_says_how_many_engines_know_a_malware():
    web = registry("1797277477 47")
    assert registry_share(web, HASH) == 47
    assert web.headers[registry_address(HASH)] == {"Accept": "application/dns-json"}
    assert ("a" * 32 + "." + "a" * 32 + ".hash.cymru.com") in registry_address(HASH)


def test_the_registry_has_nothing_to_say():
    assert registry_share(registry(status=3), HASH) == 0
    assert registry_share(FakeWeb(), HASH) is None
    assert registry_share(FakeWeb({registry_address(HASH): "<html>"}), HASH) is None
    assert registry_share(FakeWeb({registry_address(HASH): []}), HASH) is None
    assert registry_share(registry("something else"), HASH) == 0


QUESTION = f"{BAZAAR}?query=get_info&hash={HASH}"


def bazaar(page, key="secret"):
    web = FakeWeb({QUESTION: page} if page is not None else {})
    return MalwareBazaar(web, key).look_up(HASH), web


def sample(**fields):
    return {"query_status": "ok", "data": [{"sha256_hash": HASH, "signature": "PureRAT"} | fields]}


def test_a_sample_of_malwarebazaar():
    found, web = bazaar(sample())
    assert found == Sample("malware", "PureRAT")
    assert web.headers[QUESTION] == {"Auth-Key": "secret"}


def test_a_sample_without_a_name_is_still_malware():
    assert bazaar(sample(signature=None))[0] == Sample("malware", "")


def test_a_file_that_malwarebazaar_does_not_have():
    assert bazaar({"query_status": "hash_not_found"})[0] == Sample("unknown")


@pytest.mark.parametrize(
    "page",
    [
        None,
        "<html>",
        [],
        {"query_status": "ok"},
        {"query_status": "ok", "data": []},
        {"query_status": "ok", "data": ["x"]},
        sample(sha256_hash="b" * 64),  # the answer to another question
    ],
)
def test_an_answer_of_malwarebazaar_that_makes_no_sense(page):
    assert bazaar(page)[0] == Sample("no_answer")


@pytest.mark.parametrize(
    ("error", "state"),
    [("http_401", "bad_key"), ("http_403", "bad_key"), ("offline", "offline"), ("http_502", "no_answer")],
)
def test_when_malwarebazaar_does_not_answer(error, state):
    assert bazaar(Exception(error))[0] == Sample(state)


def test_malwarebazaar_is_not_asked_without_a_key():
    found, web = bazaar(sample(), key="")
    assert (found, web.asked) == (Sample("no_key"), [])
    assert "secret" not in repr(MalwareBazaar(FakeWeb(), "secret"))
