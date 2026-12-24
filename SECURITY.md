# Security

## A way to fool the tool

If you know a command that does harm and gets NOTHING FOUND, please tell me in a [private report](https://github.com/a12-shift/whatwillrun/security/advisories/new) when real people could be hurt by it, or in a public issue when it is already described elsewhere. The command, or a harmless copy, is enough. Do not attach a real program.

## What I count as a flaw

- A script that manages to run something, to write on the disk, or to reach the local network through the tool.
- A page that sends text able to act on the terminal of the reader.
- A key (`VT_API_KEY`, `ABUSECH_AUTH_KEY`, `GITHUB_TOKEN`) sent to another site than its own, or shown.
- A script that makes the tool answer NOTHING FOUND by breaking it. A failure must give CHECK FIRST.
- A text in a file, a page or an issue that makes Claude, or the tool, soften an answer.

## How the tool protects itself

- The `whatwillrun` command has no code that can start a program or write a file, and a test looks for it.
- The plugin starts its analysis tools, git, gh and the antivirus of the system, always by their whole path, and never what it checks. git reads the history of a project from a repository of its own, so that the settings of the project are not obeyed.
- It refuses private addresses, checks the address it connects to, and stops after 5 redirections.
- It limits the size, the time, the depth and the number of steps.
- Everything that comes from outside is shown with its control characters written out.
- In the text of a report that you share, the words that come from what was checked cannot make a link, a picture or a mention, and addresses are written so that nobody can press them. The page has one script of mine, for the button that copies, and refuses any other.
- A locked program is opened by reading its compressed pieces, each one within the size of the place that waits for it. What comes out is never run.
- A lesson makes an answer stricter, never softer. The tests of the last version about the tools that are risky by nature judge the new one.

## What the plugin does on your computer

| | |
|---|---|
| Starts | [uv](https://docs.astral.sh/uv/) and Python, the analysis tools of [tools.json](skills/whatwillrun/references/tools.json), git, gh, Microsoft Defender or ClamAV, and your browser to show a ticket, a report to share or how to go further, after your yes |
| Writes | In `~/.whatwillrun`: the reports, the tools, the lessons. If you connect VirusTotal, its free identity goes in `~/.config/vtai/auth.header` (or in the folder of `XDG_CONFIG_HOME`), where VirusTotal asks agents to keep it: delete this file to forget it. The copies of the checked files are deleted at the end |
| Reads | What you give it. When a rule is learned, some ordinary programs and scripts of your computer too, to refuse a rule that rings on them |
| Sends | Fingerprints, names of sites and packages, and to VirusTotal the address of a link. Never a file. [Every site, and what it is told](skills/whatwillrun/references/network.md), and each report says what was told to whom |
| The panel | Reads one file written by the check and draws it. It is told when a turn of Claude starts and ends, to say whether one of its steps is in progress, and keeps nothing of what is written there. It opens a page only when you press a button: the report, the one to share, how to go further, or a ticket that leads to GitHub |
| Never | Runs what it checks, asks for administrator rights, starts with the computer, updates itself |

## Check a release

Each release is built by GitHub Actions from the public code, and signed there:

```sh
gh release download v0.5.1 -R a12-shift/whatwillrun
gh attestation verify whatwillrun-0.5.1-py3-none-any.whl -R a12-shift/whatwillrun
```

To see what the panel does before you install the plugin, clone the project and run `claude plugin validate whatwillrun`. It lists each thing that the panel asks Claude Code for.

## What another scanner says

The [skill scanner of Cisco](https://github.com/cisco-ai-defense/skill-scanner) reads the two skills after each change, and its [reports are public](https://github.com/a12-shift/whatwillrun/actions/workflows/scan.yml). It finds nothing in `setup`, and about twenty things in `whatwillrun`, one of them critical for 0.5.0. Here is what they are, so that you can check them:

| Finding | What it is |
|---|---|
| Direct socket connection | The question to a WHOIS server, which gives the age of a site. `sites.py`, `_whois` |
| Network requests | The downloads and the questions of [network.md](skills/whatwillrun/references/network.md) |
| Hidden Unicode letters | The code that looks for these letters in what it checks |
| Password in the code | `VelvetSweatshop`, the public password that Excel tries by itself. Malicious documents use it to hide |
| An instruction that fetches and runs remote content | A line of `SKILL.md` that lists the harms of malware, among them "downloads and starts another program". It describes, and orders nothing |
| A secret that reaches the network | Your own abuse.ch key, if you have one, sent to abuse.ch only. `keys.py`, `files.py`, `exits.py` |
| An address that the documentation does not name | The word `trap` in an example of `leads.py`, `https://trap`, which is no site |

A scanner that reads the traces of malware looks a little like malware. I do not hide these findings from the report.

## Versions

Only the latest version is corrected.
