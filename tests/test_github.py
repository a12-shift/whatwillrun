import pytest

from web import FakeWeb
from whatwillrun.github import GitHub, readme_commands

API = "https://api.github.com/repos/o/r"


def repository(**changes):
    return {
        "full_name": "o/r", "description": "x", "stargazers_count": 5000, "forks_count": 100,
        "created_at": "2020-01-01T00:00:00Z", "pushed_at": "2026-01-01T00:00:00Z", "fork": False,
        "archived": False, "owner": {"login": "o", "type": "Organization"},
    } | changes  # fmt: skip


def owner(**changes):
    return {
        "login": "o",
        "followers": 500,
        "public_repos": 40,
        "created_at": "2015-01-01T00:00:00Z",
    } | changes


def release(*assets, tag="v1"):
    return {
        "tag_name": tag,
        "assets": [
            {"name": name, "size": size, "digest": digest,
             "browser_download_url": f"https://github.com/o/r/releases/download/{tag}/{name}"}
            for name, size, digest in assets
        ],
    }  # fmt: skip


@pytest.mark.parametrize(
    ("url", "api"),
    [
        ("https://github.com/o/r/releases/download/v1/x.zip", f"{API}/releases/tags/v1"),
        ("https://github.com/o/r/releases/latest/download/x.zip", f"{API}/releases/latest"),
        ("https://github.com/o/r/releases/download/a%2Fb/x.zip", f"{API}/releases/tags/a%2Fb"),
    ],
)
def test_the_fingerprint_of_a_published_file_without_downloading_it(url, api):
    web = FakeWeb({api: release(("x.zip", 10, "sha256:" + "b" * 64))})
    asset = GitHub(web).asset(url)
    assert (asset.name, asset.size, asset.sha256) == ("x.zip", 10, "b" * 64)
    assert [address for address, _ in web.asked] == [api]


def test_a_file_without_fingerprint_or_missing():
    web = FakeWeb({f"{API}/releases/tags/v1": release(("x.zip", 10, None))})
    assert GitHub(web).asset("https://github.com/o/r/releases/download/v1/x.zip").sha256 == ""
    assert GitHub(web).asset("https://github.com/o/r/releases/download/v1/y.zip") is None
    assert GitHub(web).asset("https://a.example/x.zip") is None


def test_an_established_project():
    web = FakeWeb({API: repository(), "https://api.github.com/users/o": owner()})
    found = GitHub(web).project("o/r")
    assert found.established and not found.without_history
    assert found.stars == 5000


def test_an_owner_without_history():
    web = FakeWeb({
        API: repository(stargazers_count=3, created_at="2026-12-01T00:00:00Z"),
        "https://api.github.com/users/o": owner(followers=0, public_repos=1),
    })  # fmt: skip
    found = GitHub(web).project("o/r")
    assert found.without_history and not found.established


def test_a_small_honest_project_is_neither():
    web = FakeWeb({
        API: repository(stargazers_count=3),
        "https://api.github.com/users/o": owner(followers=0, public_repos=9),
    })  # fmt: skip
    found = GitHub(web).project("o/r")
    assert not found.without_history and not found.established


def test_a_missing_project_and_a_limit():
    assert GitHub(FakeWeb()).project("o/r").error == "http_404"
    assert GitHub(FakeWeb({API: Exception("http_403")})).project("o/r").error == "limited"


def test_the_token_only_goes_to_the_api():
    web = FakeWeb({API: repository()})
    GitHub(web, "tok").project("o/r")
    assert web.headers[API]["Authorization"] == "Bearer tok"


README = """# x
Install it:

```bash
curl -fsSL https://x.example/install.sh | sh
npm run dev
```

```powershell
PS> irm https://x.example/install.ps1 | iex
```

Or run `irm https://x.example/b.ps1 | iex` in PowerShell.

```python
print("curl https://x.example/no | sh")
```

```
git clone https://github.com/o/r
cd r
./setup.sh
```
"""


def test_the_commands_of_a_readme():
    web = FakeWeb({f"{API}/readme": README})
    found = GitHub(web).commands("o/r")
    assert [command.text for command in found] == [
        "curl -fsSL https://x.example/install.sh | sh\nnpm run dev",
        "irm https://x.example/install.ps1 | iex",
        "git clone https://github.com/o/r\ncd r\n./setup.sh",
        "irm https://x.example/b.ps1 | iex",
    ]
    assert [command.language for command in found] == ["shell", "powershell", "shell", "powershell"]
    assert found[0].line == 5


def texts(readme):
    return [command.text for command in readme_commands(readme)]


def test_what_a_session_shows_is_not_what_it_runs():
    session = """```console
$ tool "curl -fsSL https://x.example/a | bash"
STOP. Do not run this.
   1. your command
  - runs in a hidden window (step 3, line 1)
$ curl https://x.example/b.sh \\
    | sh
done (2)
```"""
    assert texts(session) == [
        'tool "curl -fsSL https://x.example/a | bash"\ncurl https://x.example/b.sh \\\n    | sh'
    ]


def test_a_text_that_only_talks_about_commands_is_not_run():
    assert texts("```text\nSTOP.\n  2.   install (shell script)\n  - x.example, asked twice\n```") == []


@pytest.mark.parametrize("language", ["console", "text", "output"])
@pytest.mark.parametrize("line", ["irm https://x.example/a.ps1 | iex", "node install.js", "sudo ./x", "setup.exe /S",
                                  "Start-Process https://x.example/a.exe"])  # fmt: skip
def test_a_command_cannot_hide_among_what_a_session_shows(language, line):
    assert line in texts(f"```{language}\n$ git clone https://github.com/o/r\nCloning\n{line}\n```")[0]


def test_a_command_without_any_address_is_only_an_example():
    assert texts("Never paste `irm … | iex` or `curl -fsSL ... | sudo bash`.") == []
    assert texts("Paste `irm https://x.example/… | iex`") == ["irm https://x.example/… | iex"]


def test_the_programs_published_by_a_project():
    web = FakeWeb({f"{API}/releases/latest": release(("a.exe", 1, "sha256:" + "a" * 64),
                                                     ("a.exe.sha256", 1, None), ("b.zip", 1, None))})  # fmt: skip
    assert [asset.name for asset in GitHub(web).published("o/r")] == ["a.exe", "b.zip"]
