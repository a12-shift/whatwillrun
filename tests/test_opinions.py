"""What the names given by antivirus engines are worth. The labels are real ones, received in December 2026."""

import time

import pytest

from route import behaviour, rules
from route.case import SERIOUS, Case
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
    assert state_of(32) == "detected"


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
    assert weigh([]).told == 0 and state_of(0) == "clean"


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
    weight, text, harm = rules.engines_say(Reputation("detected", 31, 66, opinions=weigh(STEALER)), "fr")
    assert (weight, harm) == (SERIOUS, "steals") and "Remus" in text and "voleur" in text
    assert "pas une preuve" in text


# The examples of attacks in my own tests, as six engines of VirusTotal named them on 27 December 2026. Three of them
# say "loader", each on its own, and the file harms nobody: the tool answered STOP to it.
MY_OWN_TESTS = {
    "Sangfor": "Trojan.Generic-BAT.Save.16bf08b8", "Tamiza": "Exploit:PS1/ReflectiveMemLoader.T3", "Rising": "Downloader.Agent/PS!1.149B1 (CLASSIC)",
    "McAfeeD": "Trojan:Script/AMSIFXZ.NE", "Xcitium": "TrojWare.Win32.BadShell.XSQ@7pmj24", "huorong": "TrojanDownloader/PS.NetLoader.hc",
}  # fmt: skip


@pytest.mark.parametrize("labels", [MY_OWN_TESTS, STEALER])
def test_engines_alone_never_say_stop_whatever_they_name(tmp_path, monkeypatch, labels):
    """However many they are, and even when they agree on a name: something else must show it."""
    them = weigh(labels)
    assert them.sure  # they do agree
    weight, text, harm = rules.engines_say(Reputation("detected", len(labels), 60, opinions=them), "en")
    said = ("reputation", text, {"counted": True, "kind": harm})
    assert weight == SERIOUS and "no proof" in text
    assert decided(tmp_path / "alone", monkeypatch, said) == "check"
    assert decided(tmp_path / "with", monkeypatch, said, FETCHES) == "stop"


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
    assert them.apart == 2 and state_of(8) == "detected"
    assert state_of(2) == "doubt"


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
def test_a_precise_name_is_not_a_vague_one(name):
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


# A rule of YARA speaks of one file

HIJACK = ("yara", "CAPE_Hijackloaderstub: HijackLoader Stub Executable", {"item": "stub.exe"})


def in_a_box(tmp_path, monkeypatch, found, beside=0, parents=(0, 1, 1), said=()):
    """An installer (1), a program (2) and a script (3), then `beside` other scripts of the same application."""
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path))
    case = Case.open("setup.exe", "windows_program", "setup.exe", "en")
    names = ["setup.exe", "stub.exe", "page.js", *(f"part-{number}.js" for number in range(beside))]
    parents = (*parents, *[1] * beside)
    case.items = [{"number": number, "name": name, "kind": "script" if name.endswith("js") else "windows_program", "parent": parent}
                  for number, (name, parent) in enumerate(zip(names, parents, strict=True), 1)]  # fmt: skip
    for group, text, more in found:
        case.find(SERIOUS, group, text, None, **more)
    case.verdict = rules.decide(case, [], [])
    assert all(word in behaviour.judge(case)["said"] for word in said)
    return case.verdict


def test_an_unsure_rule_does_not_add_up_with_another_file_of_a_big_application(tmp_path, monkeypatch):
    """An honest installer of 290 MB: a rule rang on the launcher of its updates, and a page of its help tells how to install."""
    page = ("brings", "Brings other code: web script run at once", {"item": "page.js"})
    answer = in_a_box(
        tmp_path, monkeypatch, (HIJACK, page), beside=60, said=("maybe", "none confirms another")
    )
    assert answer.answer == "check" and answer.reason
    assert in_a_box(tmp_path, monkeypatch, (page, HIJACK), beside=60).answer == "check"


def test_the_texts_of_a_big_archive_accuse_none_of_the_files_that_it_holds(tmp_path, monkeypatch):
    """The same installer: its archive holds the page of help, and another page where a second rule rang."""
    rule = ("yara", "ELCEEF_HTML_Smuggling_A: x", {"item": "part-0.js"})
    whole = ("brings", "Brings other code: web script run at once", {"item": "setup.exe", "talk": True})
    page = ("brings", "Brings other code: web script run at once", {"item": "page.js"})
    for found in ((HIJACK, rule, whole, page), (page, whole, rule, HIJACK)):
        assert in_a_box(tmp_path, monkeypatch, found, beside=60).answer == "check"


@pytest.mark.parametrize(("other", "beside", "parents"), [
    ("stub.exe", 60, (0, 1, 1)),  # the same file
    ("setup.exe", 60, (0, 1, 1)),  # the file that holds it
    ("page.js", 60, (0, 1, 2)),  # a file that it holds
    ("", 60, (0, 1, 1)),  # the whole thing
    ("page.js", 0, (0, 1, 1)),  # a trap of three files, sent together
])  # fmt: skip
def test_an_unsure_rule_adds_up_with_what_goes_with_its_file(tmp_path, monkeypatch, other, beside, parents):
    sign = ("brings", "Brings other code: hidden PowerShell", {"item": other})
    assert in_a_box(tmp_path, monkeypatch, (HIJACK, sign), beside, parents, ("probably",)).answer == "stop"


def test_libraries_do_not_hide_what_is_beside_them(tmp_path, monkeypatch):
    """A trap sent with the forty libraries that its program needs, flat or inside it."""
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path))
    for inside in (1, 2):
        case = Case.open("game.zip", "zip", "game.zip", "en")
        case.items = [{"number": n, "name": name, "kind": kind, "parent": 1 if n > 1 else 0} for n, (name, kind) in enumerate(
            (("game.zip", "zip"), ("setup.exe", "windows_program"), ("run.bat", "script"), ("version.dll", "windows_program")), 1)]  # fmt: skip
        case.items += [{"number": 5 + n, "name": f"lib{n}.dll", "kind": "windows_program", "parent": inside} for n in range(40)]  # fmt: skip
        case.find(SERIOUS, "yara", "SEKOIA_Lumma: x", None, "version.dll")
        case.find(SERIOUS, "brings", "Brings other code: hidden PowerShell", None, "run.bat")
        assert rules.decide(case, [], []).answer == "stop"


def test_a_list_of_words_about_miners_is_not_a_miner(tmp_path, monkeypatch):
    """The wheels of GuardDog and of this tool: one file lists the names of miners, another one the ways to hide a command."""
    mines = ("mines", "Mines cryptocurrency: miner", {"item": "part-1.js"})
    hides = ("brings", "Brings other code: hidden PowerShell", {"item": "page.js"})
    assert in_a_box(tmp_path, monkeypatch, (mines, hides), beside=60).answer == "check"
    assert in_a_box(tmp_path, monkeypatch, (mines, hides), beside=3).answer == "stop"
    same = ("brings", "Brings other code: hidden PowerShell", {"item": "part-1.js"})
    assert in_a_box(tmp_path, monkeypatch, (mines, same), beside=60).answer == "stop"
    secrets = ("secrets", "Looks at the secrets of: Chrome, Edge", {"item": "part-9.js"})
    assert in_a_box(tmp_path, monkeypatch, (secrets, hides), beside=60).answer == "stop"


def test_thousands_of_files_of_one_name_are_weighed_in_a_moment(tmp_path, monkeypatch):
    monkeypatch.setenv("WHATWILLRUN_HOME", str(tmp_path))
    case = Case.open("a.zip", "zip", "a.zip", "en")
    case.items = [{"number": 1, "name": "a.zip", "kind": "zip", "parent": 0}]
    for n in range(6_000):
        at = 2 + 3 * n
        case.items += [{"number": at, "name": f"{n}.zip", "kind": "zip", "parent": 1}, {"number": at + 1, "name": "a.js", "kind": "script", "parent": at},
                       {"number": at + 2, "name": "b.js", "kind": "script", "parent": at}]  # fmt: skip
    for n in range(50):
        case.find(SERIOUS, "yara", f"Rule_{n}: x", None, "a.js")
        case.find(SERIOUS, "brings", f"Brings {n}", None, "b.js")
    began = time.monotonic()
    rules.decide(case, [], [])
    assert time.monotonic() - began < 5


def test_two_other_signs_still_say_stop_beside_a_rule_that_stands_alone(tmp_path, monkeypatch):
    signs = [("brings", "Brings other code: hidden PowerShell", {"item": "page.js"}), ("guards", "Touches the protections: antivirus exclusion", {"item": "part-1.js"})]  # fmt: skip
    answer = in_a_box(tmp_path, monkeypatch, (HIJACK, *signs), beside=60)
    assert answer.answer == "stop" and "Hijack" not in answer.reason


def test_a_second_rule_on_the_file_that_rings_is_heard(tmp_path, monkeypatch):
    second = ("yara", "SIGNATURE_BASE_Downloader: x", {"item": "page.js"})
    sign = ("brings", "Brings other code: hidden PowerShell", {"item": "page.js"})
    assert in_a_box(tmp_path, monkeypatch, (HIJACK, second, sign), beside=60).answer == "stop"
