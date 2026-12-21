import getpass
import socket

import pytest

from reading import pick, read, urls
from whatwillrun.values import Val, known
from whatwillrun.world import LINUX, WINDOWS, World


@pytest.fixture
def world():
    return World(WINDOWS, reader=lambda url: None)


def test_running_a_downloaded_file_points_back_to_its_address(world):
    world.save(known("https://a.example/x.exe"), known(r"C:\Temp\x.exe"), 1)
    world.execute_path(known(r"c:/temp\X.EXE"), 2)
    run = world.events[-1]
    assert (run.kind, run.url) == ("execute", "https://a.example/x.exe")


def test_running_a_file_from_an_extracted_archive_points_to_the_archive(world):
    world.save(known("https://a.example/1.zip"), known(r"C:\t\1.zip"), 1)
    world.extract(known(r"C:\t\1.zip"), known(r"C:\t\out"), 2, password="1")
    world.execute_path(known(r"C:\t\out\1\1.exe"), 3)
    run = world.events[-1]
    assert (run.url, run.member) == ("https://a.example/1.zip", "1/1.exe")


def test_a_file_written_by_the_script_is_run_as_text(world):
    world.write(known(r"C:\t\a.ps1"), known("iwr https://a.example"), 1)
    world.execute_path(known(r"C:\t\a.ps1"), 2)
    assert pick(world.events, "execute")[0].text == "iwr https://a.example"


def test_an_unknown_folder_still_matches_by_file_name(world):
    world.save(known("https://a.example/x.exe"), Val(("\ue000/x.exe",)), 1)
    world.execute_path(Val(("\ue000\ue000/x.exe",)), 2)
    assert world.events[-1].url == "https://a.example/x.exe"


def test_a_file_from_a_cloned_repository_points_to_its_raw_address():
    world = World(LINUX, reader=lambda url: None)
    world.clone(known("https://github.com/some/tool.git"), known("tool"), 1)
    world.cwd = "tool"
    world.execute_path(known("./install.sh"), 2)
    assert world.events[-1].url == "https://raw.githubusercontent.com/some/tool/HEAD/install.sh"


def test_the_profile_never_contains_anything_from_this_computer():
    values = " ".join([*WINDOWS.variables.values(), *LINUX.variables.values()]).lower()
    assert getpass.getuser().lower() not in values.split("\\")
    assert socket.gethostname().lower() not in values


def test_the_usual_processor_is_preferred_and_the_other_choices_are_kept(world):
    url = Val(("https://a.example/arm64/x.zip", "https://a.example/x64/x.zip"))
    world.save(url, known("x.zip"), 1)
    event = world.events[0]
    assert event.url == "https://a.example/x64/x.zip"
    assert event.others == ("https://a.example/arm64/x.zip",)


def test_a_command_inside_a_command_is_read_at_once():
    events = read("shell", "s='sh -c'\n$s 'curl https://a.example/x -o /tmp/x'\nsh /tmp/x")
    assert urls(events) == ["https://a.example/x"]
    assert pick(events, "download")[0].line == 2
    assert pick(events, "execute")[-1].url == "https://a.example/x"


def test_a_script_written_by_another_one_is_read_at_once():
    events = read("batch", "echo irm https://a.example/x -o x.exe > a.ps1\npowershell -f a.ps1\nx.exe")
    assert urls(events, "execute")[-1] == "https://a.example/x"


def test_a_command_that_calls_itself_for_ever_stops():
    events = read("batch", "echo a.cmd > a.cmd\ncall a.cmd")
    assert len(events) < 10


def test_an_archive_that_nobody_downloaded_hides_nothing():
    assert pick(read("shell", "unzip x.zip -d /; /usr/bin/foo; ./x"), "execute") == []
