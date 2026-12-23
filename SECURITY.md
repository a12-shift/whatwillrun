# Security

## A way to fool the tool

If you know a command that does harm and gets NOTHING FOUND, please tell me in a [private report](https://github.com/a12-shift/whatwillrun/security/advisories/new) when real people could be hurt by it, or in a public issue when it is already described elsewhere. The command, or a harmless copy, is enough. Do not attach a real program.

## What I count as a flaw

- A script that manages to run something, to write on the disk, or to reach the local network through the tool.
- A page that sends text able to act on the terminal of the reader.
- A key (`VT_API_KEY`, `ABUSECH_AUTH_KEY`, `GITHUB_TOKEN`) sent to another site than its own, or shown.
- A script that makes the tool answer NOTHING FOUND by breaking it. A failure must give CHECK FIRST.

## How the tool protects itself

- The `whatwillrun` command has no code that can start a program or write a file, and a test looks for it.
- The plugin starts its analysis tools, git, gh and the antivirus of the system, always by their whole path, and never what it checks. git reads the history of a project from a repository of its own, so that the settings of the project are not obeyed.
- It refuses private addresses, checks the address it connects to, and stops after 5 redirections.
- It limits the size, the time, the depth and the number of steps.
- Everything that comes from outside is shown with its control characters written out.

## Versions

Only the latest version is corrected.
