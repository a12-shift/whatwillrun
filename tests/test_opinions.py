"""What the names given by antivirus engines are worth. The labels are real ones, received in December 2026."""

import time

import pytest

from route import behaviour, rules
from route.case import PROOF, SERIOUS, Case
from whatwillrun.families import family, named
from whatwillrun.opinions import called, weigh
from whatwillrun.reputation import Reputation, state_of

# A loader of drivers locked by VMProtect. Its code was opened and read: no theft, and an unsigned driver.
LOCKED = {
    "Bkav": "W32.Malware.FCB488A1",
    "Lionic": "Trojan.Win32.Generic.4!c",
    "Elastic": "malicious (high confidence)",
    "MicroWorld-eScan": "QD:Trojan.GenericKDQ.8C9EE34D96",
    "ALYac": "QD:Trojan.GenericKDQ.8C9EE34D96",
    "VIPRE": "QD:Trojan.GenericKDQ.8C9EE34D96",
    "Arcabit": "QD:Trojan.GenericQ.8C9EE34D96",
    "Symantec": "Trojan.Gen.MBT",
    "ESET-NOD32": "Win64/Packed.VMProtect.AC suspicious application",
    "Paloalto": "generic.ml",
    "BitDefender": "QD:Trojan.GenericKDQ.8C9EE34D96",
    "Sophos": "Mal/Generic-S",
    "F-Secure": "Trojan.TR/W64.Agent",
    "McAfeeD": "Real Protect-LS!D69B669A1ADF",
    "SentinelOne": "Static AI - Malicious PE",
    "Trapmine": "malicious.moderate.ml.score",
    "CTX": "exe.trojan.generic",
    "Emsisoft": "QD:Trojan.GenericKDQ.8C9EE34D96 (B)",
    "Ikarus": "Trojan.Win32.Wacatac",
    "Varist": "W64/ABTrojan.DKPX-1297",
    "Avira": "TR/W64.Agent",
    "Antiy-AVL": "Trojan/Win32.Kepavll",
    "Gridinsoft": "Trojan.Heur!.02212023",
    "Microsoft": "Trojan:Win32/Kepavll!rfn",
    "GData": "QD:Trojan.GenericKDQ.8C9EE34D96",
    "Google": "Detected",
    "DeepInstinct": "MALICIOUS",
    "Cylance": "Unsafe",
    "MaxSecure": "Trojan.Malware.237718119.susgen",
    "Fortinet": "Riskware/Application",
    "Tamiza": "ML:Win64/Generic.T5",
    "alibabacloud": "VirTool:Win/Wacatac.B9nj",
}  # fmt: skip
STEALER = ["W32.Malware.1888AB66", "Trojan.Win32.Remus.a!c", "malicious (high confidence)", "Artemis!Trojan", "WinGo/Kryptik.ABV trojan",
           "TrojanSpy.Win64.REMUS.YXGLWZ", "generic.ml", "UDS:Trojan-Downloader.Win32.Remus", "Mal/Generic-S", "Trojan:Win32/Wacatac.B!ml"]  # fmt: skip
ONE_ENGINE = ["Trojan.GenericKD.82593496", "7zip.trojan.generic", "Trojan.GenericKD.82593496", "Trojan.GenericKD.82593496 (B)", "Trojan.Generic.D4EC46D8"]  # fmt: skip


def test_thirty_two_engines_that_prove_nothing():
    them = weigh(LOCKED)
    assert (them.told, them.sure, them.harm, them.known) == (32, False, "", "")
    assert them.apart <= 24 and them.tools == 3 and them.locked == 1
    assert state_of(32, them) == "detected"


def test_the_same_without_the_names_of_the_engines():
    """The free service gives the labels only: the ones of a same engine are recognised by their number."""
    them = weigh(list(LOCKED.values()))
    assert not them.sure and 15 <= them.apart <= 24


def test_seven_brands_can_be_one_engine():
    """The last one writes the same number in another base."""
    assert weigh(ONE_ENGINE).apart == 1
    assert weigh(["Gen:Variant.Nemesis.47903", "exe.unknown.nemesis", "Trojan.Nemesis.DBB1F", "Gen:Variant.Nemesis.47903 (B)"]).apart == 1  # fmt: skip


def test_a_stealer_that_engines_name():
    them = weigh(STEALER)
    assert (them.sure, them.harm, them.known) == (True, "steals", "Remus")


@pytest.mark.parametrize("labels", [
    ["Riskware.Win32.ConnectWise.1!c", "not-a-virus:HEUR:RemoteAdmin.Win32.ConnectWise.gen", "Program.RemoteAdmin.975", "RiskWare.ScreenConnect.Abused",
     "Hacktool.ConnectWiseControl!8.17790 (CLOUD)", "Win32/RemoteAdmin.ConnectWiseControl.Q potentially unsafe application"],
    ["HackTool.Win32.Frp.A", "Riskware/FRP", "PUA.Frp.x", "not-a-virus:NetTool.Win64.Frp", "Tool.Frp.12"],
])  # fmt: skip
def test_a_kind_of_tool_is_not_a_malware(labels):
    them = weigh(labels)
    assert not them.sure and them.tools == len(labels)


def test_two_engines_are_not_enough():
    assert not weigh(["Trojan.Lumma.A", "Win32/Lumma.B"]).sure
    assert weigh([]).told == 0 and state_of(0, weigh([])) == "clean"


@pytest.mark.parametrize(("text", "name"), [
    ("SIGNATURE_BASE_Lumma_Stealer", "Lumma Stealer"), ("win.agent_tesla", "Agent Tesla"), ("Agent Tesla", "Agent Tesla"), ("RedLineStealer", "RedLine Stealer"),
    ("Trojan.Generic", ""), ("Win64/Packed.VMProtect.AC suspicious application", ""), ("agent", ""),
])  # fmt: skip
def test_known_malware_has_a_name_and_a_source(text, name):
    found = named(text)
    assert (found.name if found else "") == name
    if found:
        assert found.link.startswith("https://") and found.harm in behaviour.HARMS


def test_what_a_known_malware_takes_is_said_in_both_languages():
    lumma = family("lumma")
    assert lumma and "les mots de passe enregistrés dans les navigateurs" in lumma.taken("fr")
    assert len(lumma.taken("en")) == len(lumma.takes) > 1


@pytest.mark.parametrize(("text", "harm"), [
    ("Exploit.CVE-2017-11882.Gen", "brings"), ("Win32/Filecoder.AB", "destroys"), ("PDF/Phishing.Agent", "phishes"), ("Trojan:Win32/Kepavll!rfn", ""),
])  # fmt: skip
def test_what_a_name_tells(text, harm):
    assert called(text) == harm


def test_the_sentence_never_calls_a_number_a_malware(tmp_path):
    them = weigh(LOCKED)
    for lang in ("en", "fr"):
        weight, text, harm = rules.engines_say(Reputation("detected", 32, 63, opinions=them), lang)
        assert (weight, harm) == (SERIOUS, "") and "32" in text and "63" in text
        assert ("without saying" if lang == "en" else "sans dire") in text
        assert ("separate opinions" if lang == "en" else "avis distincts") in rules.worth(them, lang)
    weight, text, harm = rules.engines_say(Reputation("malware", 31, 66, opinions=weigh(STEALER)), "fr")
    assert (weight, harm) == (PROOF, "steals") and "Remus" in text and "voleur" in text


def test_a_locked_loader_that_engines_distrust_is_risky_and_not_a_known_malware(tmp_path, monkeypatch):
    """The answer that was wrong: "yes, a known malware", from a number alone, for a program whose code shows no theft."""
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path))
    case = Case.open("loader.exe", "file", "loader.exe", "en")
    many, own = (
        case.plan("virustotal", "known", "?", "VirusTotal"),
        case.plan("antivirus", "known", "?", "Microsoft Defender"),
    )
    weight, text, harm = rules.engines_say(Reputation("detected", 32, 63, opinions=weigh(LOCKED)), "en")
    case.find(weight, "reputation", text, many, kind=harm, counted=True)
    case.find(
        SERIOUS,
        "antivirus",
        "Microsoft Defender distrusts it, without saying what it does (Trojan:Win32/Kepavll!rfn)",
        own,
        counted=True,
    )
    case.find(
        SERIOUS, "mapper", "Loads unsigned drivers", case.plan("nature", "read", "?", "x"), nature="driver"
    )
    told = behaviour.judge(case)
    assert told and (told["state"], told["kind"]) == ("unsettled", "")
    assert "no proof" in told["said"] and "yes" not in told["said"]
    answer = rules.decide(case, [], [])
    assert answer.answer == "check" and answer.reason.startswith("Risky by its nature")


# What two hostile readings found


RESOLD = ["Trojan.Script.1091944"] * 5 + [
    "Trojan.Script.D10A968",
    "zip.trojan.generic",
    "Trojan/Script.Agent",
]


def test_brands_that_sell_one_engine_never_take_an_alarm_away():
    """A real malware: eight brands, one engine. It got NOTHING FOUND, as if one or two engines were wrong."""
    them = weigh(RESOLD)
    assert them.apart == 2 and state_of(8, them) == "detected"
    assert state_of(2, weigh(["Unsafe", "Malicious"])) == "doubt"


def test_engines_that_number_their_names_are_not_one_engine():
    labels = ["Gen:Variant.Lumma.1234", "Trojan.PWS.Lumma.1567", "Trojan.Lumma.Win32.2345", "Trojan.Win64.Lumma.16008244", "W32.AIDetectMalware",
              "Mal/Generic-S", "malicious (high confidence)"]  # fmt: skip
    them = weigh(labels)
    assert (them.apart, them.sure, them.known) == (7, True, "Lumma Stealer")


def test_a_packed_malware_keeps_its_name():
    them = weigh(
        [
            "Win.Packed.AsyncRAT-9861056-1",
            "Backdoor.MSIL.AsyncRAT.gen",
            "W32.AIDetect",
            "Mal/Generic-S",
            "ml.x",
        ]
    )
    assert (them.known, them.locked) == ("AsyncRAT", 0) and them.sure


@pytest.mark.parametrize("name", ["PUA:Win64/XMRig", "HackTool:Win32/Meterpreter", "Trojan:Win32/Kepavll!rfn", "Trojan:Win32/Wacatac.B!ml", "Trojan:Win32/Agent", "Program:Win32/Uwamson.A!ml"])  # fmt: skip
def test_a_name_that_says_nothing_or_warns_of_a_tool(name):
    assert rules.vague_threat(name)


@pytest.mark.parametrize("name", ["Trojan:Win32/Ursnif.A", "Trojan:Win32/Zbot", "Trojan:Win32/Glupteba.A", "Rootkit:Win32/Necurs", "Trojan:Win64/ShadowPad.A", "Trojan:Win32/LummaStealer!rfn"])  # fmt: skip
def test_a_precise_name_of_the_antivirus_of_the_pc_is_a_proof(name):
    assert not rules.vague_threat(name)


def decided(tmp_path, monkeypatch, *found):
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path))
    case = Case.open("a.exe", "file", "a.exe", "en")
    for group, text, more in found:
        case.find(SERIOUS, group, text, None, **more)
    return rules.decide(case, [], []).answer


NUMBER = ("reputation", "30 of 60 engines distrust it", {"counted": True})
NAMED_BY_TWO = (
    "reputation",
    "30 of 60 engines distrust it. Of about 20 separate opinions, 2 speak of a stealer",
    {"counted": True, "kind": "steals"},
)
DRIVER = ("kernel", "It can load a driver", {"nature": "driver"})
LOADER = ("mapper", "Goes through a driver", {"nature": "driver"})
OFF = ("guards", "Switches the antivirus off", {"nature": "antivirus"})
FETCHES = ("brings", "Brings other code: hidden PowerShell", {})


@pytest.mark.parametrize(("found", "answer"), [
    ((NUMBER, DRIVER), "check"), ((NUMBER, LOADER), "check"), ((NAMED_BY_TWO, NUMBER, LOADER), "check"), ((NUMBER, NAMED_BY_TWO, LOADER), "check"),
    ((NUMBER, FETCHES), "stop"), ((FETCHES, NUMBER), "stop"), ((OFF, DRIVER), "stop"), ((NUMBER,), "check"),
])  # fmt: skip
def test_the_answer_does_not_depend_on_who_answers_last(tmp_path, monkeypatch, found, answer):
    assert (
        decided(tmp_path, monkeypatch, *found) == decided(tmp_path, monkeypatch, *reversed(found)) == answer
    )


@pytest.mark.parametrize(("labels", "words"), [
    (["Trojan.Lumma.A", "Win32/Lumma.B", "Lumma!C", "LummaStealer.D"], ("Lumma Stealer", "too few to be sure")),
    (["Backdoor.Odd.A", "Unsafe", "Malicious", "Mal/Generic-S", "ml.x", "W32.AI"], ("Of about 6 separate opinions, 1 speaks of",)),
    (["Unsafe", "Malicious", "ml.x"], ("without saying what it would do",)),
])  # fmt: skip
def test_the_sentence_is_true_for_odd_counts(labels, words):
    weight, text, _ = rules.engines_say(Reputation("detected", len(labels), 60, opinions=weigh(labels)), "en")
    assert weight == SERIOUS and all(one in text for one in words) and "Only" not in text


def test_a_hostile_label_is_read_at_once():
    began = time.perf_counter()
    weigh(["trojan." + "a.1" * 100_000, "", "é" * 5_000, "generic." * 50_000 + "12"])
    assert time.perf_counter() - began < 2


# Three honest installers of the week got STOP: words of their manual were added up like acts


SECRETS = ("secrets", "Looks at the secrets of: Chrome, Edge, Brave, SSH keys", {"talk": True})
SCRIPTS = ("brings", "Brings other code: web script run at once", {"talk": True})
RULE = ("yara", "DITEKSHEN_MALWARE_Win_Agentteslav3: AgentTeslaV3 infostealer payload", {})
CUTS = ("guards", "Touches the protections: memory integrity switched off", {"nature": "protections"})
CHEATS = ("game", "Has the words of a game cheat", {"nature": "game", "talk": True})


@pytest.mark.parametrize(("found", "answer"), [
    ((SECRETS, SCRIPTS), "check"), ((RULE, CUTS, CHEATS), "check"), ((RULE, SCRIPTS), "check"), ((RULE,), "check"),  # the three of them
    ((RULE, SECRETS), "stop"), ((RULE, FETCHES), "stop"), ((RULE, NUMBER), "stop"), ((SECRETS, FETCHES), "check"), ((SECRETS, LOADER), "stop"),
    ((("secrets", "Looks at the secrets of: Chrome, SSH keys", {}), FETCHES), "stop"),
])  # fmt: skip
def test_words_of_a_big_program_are_not_added_up_like_acts(tmp_path, monkeypatch, found, answer):
    assert (
        decided(tmp_path, monkeypatch, *found) == decided(tmp_path, monkeypatch, *reversed(found)) == answer
    )
