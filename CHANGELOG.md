# Changelog

## 0.2.0 (not released)

- A program without any detection no longer counts as recognised when fewer than 10 people have sent it to VirusTotal, unless it comes from an established project. The installer of a real campaign got NOTHING FOUND this way.
- "Known malware" now needs 5 of the 11 big engines, or 3 of them and a name shared by two companies. Engines of one company count once, and words that name nothing are ignored, with the list of [AVClass](https://github.com/malicialab/avclass). pe-sieve and restic no longer get STOP.
- Says when a program is signed with a certificate that its issuer has taken back.

## 0.1.0

First version.

- Follows a command, an address, a GitHub project, a file or a fingerprint, step by step, without running anything.
- Reads PowerShell, sh and bash, and batch files, including code that is encoded, compressed, encrypted or cut in pieces.
- Three answers (STOP, CHECK FIRST, NOTHING FOUND), in English or French, as text or JSON.
- Compares fingerprints with VirusTotal when a key is given, and shows the age and the audience of GitHub projects.
- Comes with a Claude Code plugin.
