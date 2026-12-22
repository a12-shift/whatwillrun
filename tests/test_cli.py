import hashlib
import io
import json
import re
import sys
from pathlib import Path

import pytest

from test_chain import PROGRAM, SITE, infection
from web import FakeWeb
from whatwillrun import cli
from whatwillrun.reputation import BAZAAR

SOURCE = Path(cli.__file__).parent


@pytest.fixture
def run(monkeypatch, capsys):
    for name in ("VT_API_KEY", "VIRUSTOTAL_API_KEY", "GITHUB_TOKEN", "GH_TOKEN", "ABUSECH_AUTH_KEY"):
        monkeypatch.delenv(name, raising=False)

    def go(*arguments, pages=None, tty=True, stdin=""):
        monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
        monkeypatch.setattr(sys.stdout, "isatty", lambda: tty, raising=False)
        monkeypatch.setenv("NO_COLOR", "1")
        monkeypatch.setenv("LC_ALL", "en_US.UTF-8")
        code = cli.main(list(arguments), FakeWeb(pages))
        out = capsys.readouterr()
        return code, out.out, out.err

    return go


def test_the_exit_code_tells_the_answer(run):
    assert run("echo hello")[0] == 0
    assert run("curl https://a.example/x | sh")[0] == 1
    assert run(f"irm {SITE}/ps | iex", pages=infection())[0] == 2
    assert run("")[0] == 3


def test_a_command_can_be_pasted(run):
    code, out, _ = run(pages=infection(), stdin=f"irm {SITE}/ps | iex\n")
    assert code == 2 and out.startswith("STOP")


def test_a_command_without_quotes_is_refused(run):
    """whatwillrun curl https://... | sh would give the report to the shell."""
    code, out, err = run("curl", "https://a.example/x", tty=False)
    assert (code, out) == (3, "")
    assert "quotes" in err


def test_the_owners_of_the_addresses_can_see_us(run):
    assert "--offline" in run("echo hello")[2]
    assert run("--offline", "echo hello")[2] == ""


def test_a_failure_of_the_tool_is_never_taken_for_an_answer(run, monkeypatch):
    def broken(self, target):
        raise ValueError("unexpected")

    monkeypatch.setattr("whatwillrun.chain.Chain.follow", broken)
    code, out, err = run("echo hello")
    assert (code, out) == (3, "")
    assert "ValueError" in err


def test_json_can_be_read_by_another_program(run):
    _, out, _ = run("--json", "echo hello", tty=False)
    assert json.loads(out)["answer"] == "nothing_found"


def test_the_language_can_be_chosen(run):
    assert run("--lang", "fr", "echo hello")[1].startswith("RIEN TROUVÉ")


def test_malwarebazaar_is_asked_with_the_key_of_the_environment(run, monkeypatch):
    body = b"MZ" + bytes(300)
    digest = hashlib.sha256(body).hexdigest()
    question = f"{BAZAAR}?query=get_info&hash={digest}"
    sample = {"query_status": "ok", "data": [{"sha256_hash": digest, "signature": "PureRAT"}]}
    pages = {"https://a.example/x.exe": body, question: sample}
    assert run(PROGRAM, pages=pages)[0] == 1
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "secret")
    code, out, _ = run(PROGRAM, pages=pages)
    assert code == 2
    assert "PureRAT (MalwareBazaar)" in out and "secret" not in out
    data = json.loads(run("--json", PROGRAM, pages=pages)[1])
    assert data["steps"][-1]["malware_bazaar"] == {"state": "malware", "family": "PureRAT"}
    refused = run(PROGRAM, pages=pages | {question: Exception("http_403")})[1]
    assert "MalwareBazaar refused the key" in refused


def test_help_after_an_infection(run):
    assert "another device" in run("--infected")[1]


def test_nothing_in_the_tool_can_start_a_program():
    forbidden = re.compile(
        r"\bimport (subprocess|ctypes|pickle|marshal|pty|winreg)\b|\bfrom (subprocess|ctypes|pickle)\b"
        r"|\bos\.(system|popen|exec\w*|spawn\w*|startfile)\b|(?<![\w.\"'])(eval|exec|compile|__import__)\("
        r"|shell=True|importlib"
    )
    for path in SOURCE.rglob("*.py"):
        for number, row in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            assert not forbidden.search(row), f"{path.name}:{number}: {row}"


def test_nothing_is_written_on_the_disk():
    for path in SOURCE.rglob("*.py"):
        code = path.read_text(encoding="utf-8")
        assert not re.search(r"\.write_(text|bytes)\(|open\([^)]*[\"'][wax]b?[\"']|extractall|\.extract\(", code
                             .replace("world.extract(", "")), path.name  # fmt: skip


def test_reading_a_command_does_not_run_it(run, tmp_path):
    witness = tmp_path / "witness"
    for command in (f"echo x > {witness}", f"New-Item {witness}", f'cmd /c "echo x > {witness}"'):
        run(command)
    assert not witness.exists()


def test_a_wrong_path_is_said_and_gets_no_answer(run):
    code, out, err = run("C:/nowhere/outil é.exe")
    assert code == cli.FAILED and not out and "outil é.exe" in err
