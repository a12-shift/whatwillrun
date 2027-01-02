---
name: setup
description: Get whatwillrun ready on this computer - shows what is there and what is missing, installs the analysis tools after a yes, offers VirusTotal, and tries everything on a harmless trap.
disable-model-invocation: true
license: MIT
compatibility: Needs uv, and internet access to download the tools.
---

# Getting started

`CHECK` stands for `uv run --quiet --frozen --python ">=3.12" --project "${CLAUDE_PLUGIN_ROOT}/skills/whatwillrun" --script "${CLAUDE_PLUGIN_ROOT}/skills/whatwillrun/scripts/check.py"`. Add `--lang fr` when the user writes in French, `--lang en` otherwise.

1. If `uv --version` does not answer, everything stops there: whatwillrun runs with [uv](https://docs.astral.sh/uv/getting-started/installation/). Give the command of that page for this system, say what it does, and wait for a yes before you run it.
2. `CHECK setup`. The panel beside the conversation fills up while it works (`/route` brings it back). Nothing is installed at this step.
3. If tools are missing, list them in one short table: name, what it is for, size. Say that each one is the official release, compared with a fingerprint, and kept in `~/.whatwillrun/tools`. Ask once. After a yes, `CHECK setup install`. After a no, go on: the checks work without them, and see less.
4. If VirusTotal is not connected, offer it once: a free identity for this user alone, without an account, 1000 questions a day. Only fingerprints and the addresses of links are told to it. After a yes, `CHECK connect virustotal`. MalwareBazaar needs a key that the user creates: give the address, do not insist.
5. End with what is ready, what was refused, and one example to try: "is this safe?" with a file, a link, a command or a project.
