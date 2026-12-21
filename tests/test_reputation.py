import pytest

from web import FakeWeb
from whatwillrun.reputation import VirusTotal

HASH = "a" * 64
URL = f"https://www.virustotal.com/api/v3/files/{HASH}"


def answer(malicious=0, clean=60, label="", names=(), results=()):
    attributes = {
        "last_analysis_stats": {"malicious": malicious, "suspicious": 0, "undetected": clean, "harmless": 0},
        "last_analysis_results": {
            str(i): {"category": "malicious", "result": r} for i, r in enumerate(results)
        },
        "first_submission_date": 1_700_000_000,
        "names": list(names),
    }
    if label:
        attributes["popular_threat_classification"] = {
            "suggested_threat_label": label,
            "popular_threat_name": [{"value": label.split(".")[-1].split("/")[0], "count": 9}],
        }
    return {"data": {"attributes": attributes}}


def ask(page, key="secret"):
    web = FakeWeb({URL: page} if page is not None else {})
    return VirusTotal(web, key).look_up(HASH), web


def test_a_clean_file():
    found, web = ask(answer(clean=70, names=["uv.exe"]))
    assert (found.state, found.malicious, found.engines) == ("clean", 0, 70)
    assert web.headers[URL] == {"x-apikey": "secret"}


def test_a_named_malware():
    found, _ = ask(answer(malicious=40, label="trojan.lumma/stealer"))
    assert (found.state, found.family) == ("malware", "lumma")


@pytest.mark.parametrize("label", ["trojan.generic", "trojan.msil", "", "hacktool.agent/heur"])
def test_vague_names_are_not_a_proof(label):
    assert ask(answer(malicious=27, label=label))[0].state == "detected"


def test_one_or_two_detections_are_only_doubts():
    assert ask(answer(malicious=2, label="trojan.lumma"))[0].state == "doubt"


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
