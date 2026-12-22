# Contributing

## The most useful thing

Send me a command that got the wrong answer. If it is a real attack, change the address to something ending in `.example` and remove the program: the way it hides is what I need.

## Set up

```sh
git clone https://github.com/a12-shift/whatwillrun
cd whatwillrun
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run python bench/run.py attacks
```

The tests need no network. If you change a sentence or a signal, run `uv run python docs/build.py` to rebuild the pictures of the README and the list of signals.

## How it works

1. `target` guesses what was given: a command, an address, a project, a file, a fingerprint.
2. `normalize` removes what hides the text (invisible characters, letters of another alphabet) and notes it.
3. `powershell`, `shell` and `batch` read the script as an interpreter would, but on an imaginary computer (`world`). A value may have several possibilities, or a part that nobody can know before the script runs. `programs` and `filters` know what the usual commands do.
4. The reading gives events: this address is fetched, this file is run, this folder is hidden from the antivirus.
5. `chain` fetches what would run, recognises it (`sniff`, `unwrap`) and starts again with it.
6. `reputation` and `github` add what is known about the programs and the projects.
7. `verdict` turns the signals (`rules`) and the missing parts into one of the three answers, and `render` writes it.

### The plugin

`skills/whatwillrun/scripts/check.py` follows the route for Claude, and uses the package above for commands.

- `route/case.py` holds a check: its steps, what they found, what is missing. It is written on the disk after each step, for the panel and the report.
- `route/files.py`, `projects.py`, `links.py` and `commands.py` choose the steps for each kind of target. `rules.py` weighs what they found.
- `route/tools.py` installs the analysis tools of `references/tools.json`. A new version needs its new fingerprints, and a look at what changed.
- `route/learning.py` remembers the checks, notes the lessons and keeps the learned rules. A lesson never makes an answer softer, and a test checks it. [improving.md](skills/whatwillrun/references/improving.md) says how a lesson becomes a correction.
- `hooks/register.tsx` draws the panel, and `route/report.py` the page. `claude plugin validate .` and `claude plugin test .` check the panel.

## Publish a version

1. Change the number in `pyproject.toml`, `src/whatwillrun/__init__.py` and `.claude-plugin/plugin.json`, then run `uv lock`. A test compares them.
2. In `CHANGELOG.md`, the title of the version must be its number and nothing else.
3. Push the tag `v` followed by the number. The tests run again, then the release is made with the part of the changelog about it. Without that part, nothing is published.

## Rules I hold to

- What is checked is never run. The package in `src` starts nothing and writes nothing on the disk; the plugin only starts the tools of its list, git, gh and the antivirus of the system, and never sends a file.
- What could not be followed is said. A gap is not a detail: it forbids NOTHING FOUND.
- A new signal comes with an attack that needs it, in `bench/attacks.py` or in the tests, and must not give STOP to any installer of `bench/installers.txt`.
- No real malware in the repository. Copies use `.example` addresses and empty programs.
- Every sentence exists in English and French, in `messages.py`, and is understandable without knowing the field.
