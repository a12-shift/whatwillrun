"""The harmless trap of the first picture, and the check of it that the picture tells.

    uv run python docs/trap.py en
    uv run python docs/trap.py fr

Makes the archive in a temporary folder, checks it with the plugin, concludes as Claude does, and keeps the steps in
check.json. The analysis tools must be installed. The plugin remembers what it checked, so give it an empty
WHATWILLRUN_HOME (with the tools) each time. Nothing here steals: the game only holds the
words that a real one would use, and the address of its Discord channel does not exist.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

DOCS = Path(__file__).parent
SKILL = DOCS.parent / "skills" / "whatwillrun"
KEPT = ("id", "stage", "title", "by", "result", "tone", "state")

LOOKED_AT = r"\\Google\\Chrome\\User Data\\Default\\Login Data"
SENT_TO = "https://discord.com/api/webhooks/0/example"
GAME = f"""// Night Garden, my first game. Thanks for testing!
const files = [
  "{LOOKED_AT}",
  "\\\\Mozilla\\\\Firefox\\\\Profiles\\\\key4.db",
];
const channel = "{SENT_TO}";
console.log("Night Garden", files.length, channel.length);
"""

# What Claude adds after its reading
READ = {
    "en": {
        "project": ("nobody: no name, no page, no older version", "gap", ""),
        "claims": ("it calls itself a game, and there is no game inside", "serious", "tricks"),
        "reading": ("takes the saved passwords and sends them to a Discord channel", "proof", "steals"),
        "happens": (
            "It copies the passwords saved in Chrome and Firefox",
            "play.js, lines 2 to 5",
            "It sends them to somebody on Discord",
            "play.js, line 6",
            "You see no game: only its name is written",
            "play.js, line 7",
        ),
        "verdict": (
            'This "game" takes the passwords saved in your browser and sends them to a Discord channel. '
            "No antivirus knows it yet.",
            "Do not open it, and warn your friend by another way: their account may be stolen.",
        ),
    },
    "fr": {
        "project": ("personne : ni nom, ni page, ni ancienne version", "gap", ""),
        "claims": ("il se dit un jeu, et il n'y a pas de jeu dedans", "serious", "tricks"),
        "reading": (
            "prend les mots de passe enregistrés et les envoie dans un salon Discord",
            "proof",
            "steals",
        ),
        "happens": (
            "Il copie les mots de passe enregistrés dans Chrome et Firefox",
            "play.js, lignes 2 à 5",
            "Il les envoie à quelqu'un sur Discord",
            "play.js, ligne 6",
            "Vous ne voyez aucun jeu : seul son nom s'écrit",
            "play.js, ligne 7",
        ),
        "verdict": (
            "Ce « jeu » prend les mots de passe enregistrés dans votre navigateur et les envoie dans un salon "
            "Discord. Aucun antivirus ne le connaît encore.",
            "Ne l'ouvrez pas, et prévenez votre ami par un autre moyen : on lui a peut-être volé son compte.",
        ),
    },
}


def archive(folder: Path) -> Path:
    path = folder / "my-game.zip"
    with zipfile.ZipFile(path, "w") as file:
        for name, text in (("play.js", GAME), ("README.txt", "Double-click play.js to start.\n")):
            file.writestr(
                zipfile.ZipInfo(f"my-game/{name}", (2026, 12, 23, 0, 0, 0)), text, zipfile.ZIP_DEFLATED
            )
    return path


def record(language: str, folder: Path) -> dict:
    env = os.environ | {"CLAUDE_CODE_SESSION_ID": f"picture-{language}", "PYTHONUTF8": "1"}

    def check(*words: str) -> None:
        script = [sys.executable, str(SKILL / "scripts" / "check.py"), "--lang", language, *words]
        done = subprocess.run(script, env=env, capture_output=True, text=True, encoding="utf-8")
        assert done.returncode < 3, done.stderr

    check("run", str(archive(folder)))
    live = Path(env["WHATWILLRUN_HOME"]) / "live" / f"picture-{language}.json"
    place = json.loads(live.read_text("utf-8"))["folder"]
    read = READ[language]
    for step in ("project", "reading", "claims"):
        text, weight, kind = read[step]
        check("--case", place, "--weight", weight, *(("--type", kind) if kind else ()), "did", step, text)
    check("--case", place, "happens", *read["happens"])
    check("--case", place, "verdict", "stop", *read["verdict"])
    case = json.loads((Path(place) / "case.json").read_text("utf-8"))
    return {
        "name": case["name"],
        "verdict": case["verdict"],
        # what "guard" says is about the computer that records, not about the game
        "steps": [{key: step[key] for key in KEPT} for step in case["steps"] if step["id"] != "guard"],
        "findings": [{key: one[key] for key in ("weight", "family", "text", "item")} for one in case["findings"]],
    }  # fmt: skip


if __name__ == "__main__":
    file = DOCS / "check.json"
    told = json.loads(file.read_text("utf-8")) if file.exists() else {}
    with tempfile.TemporaryDirectory() as folder:
        told[sys.argv[1]] = record(sys.argv[1], Path(folder))
    file.write_text(json.dumps(told, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    for step in told[sys.argv[1]]["steps"]:
        print(step["id"], step["tone"], step["by"], step["result"], sep=" | ")
