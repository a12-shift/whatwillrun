from whatwillrun.values import HOLE, Val, join, known, show, union


def test_joining_known_strings_gives_one_string():
    assert join(known("https://"), known("a.example")).options == ("https://a.example",)


def test_joining_keeps_every_possibility():
    arch = union(known("x64"), known("arm64"))
    assert join(known("app-"), arch, known(".zip")).options == ("app-x64.zip", "app-arm64.zip")


def test_an_unknown_part_stays_visible():
    value = join(known("https://a.example/"), Val.unknown(), known("/setup.exe"))
    assert not value.is_known
    assert show(value.text) == "https://a.example/<?>/setup.exe"


def test_complete_options_come_first():
    assert union(Val.unknown(), known("x")).options == ("x", HOLE)


def test_possibilities_are_capped():
    many = union(*(known(str(n)) for n in range(6)))
    assert len(join(many, many).options) == 8


def test_content_of_a_page_keeps_its_address_when_wrapped_in_blanks():
    page = Val(("echo hi",), origin="https://a.example/x")
    assert join(known(" "), page, known("\n")).origin == "https://a.example/x"
    assert join(known("prefix "), page).origin == ""
