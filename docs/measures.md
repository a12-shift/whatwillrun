# Measures

The commands were measured on 21 December 2026 with version 0.1.0, the programs on 22 December with the code of 0.2.0. Installers change, and so does what the antivirus engines know, so a later run can differ.

## What was measured

| List | What is in it |
|---|---|
| [`installers.txt`](../bench/installers.txt) | 41 install commands copied from the documentation of known projects. I used them while writing the tool. |
| [`fresh.txt`](../bench/fresh.txt) | 30 others, measured before I had looked at their scripts. |
| [`later.txt`](../bench/later.txt) | 32 others, measured the same way once the tool was finished. |
| [`attacks.py`](../bench/attacks.py) | 55 harmless copies of attacks, each with its MITRE ATT&CK number. The addresses cannot exist and the programs are zeros. |

VirusTotal is left out of this measure. For the installers and for the attacks, every program is declared clean, as if the malware was too new to be known. That is the worst case for the attacks. With a key, a malware that the antivirus engines already know gives STOP, but a new one often has no detection at all: see below.

## Results

| | STOP | CHECK FIRST | NOTHING FOUND | Steps followed |
|---|--:|--:|--:|--:|
| installers (41) | 0 | 5 | 36 | 130 of 138 |
| fresh (30), first try | 1 | 7 | 22 | 101 of 109 |
| fresh (30), corrected | 0 | 4 | 26 | 106 of 109 |
| later (32), first try | 0 | 12 | 20 | 126 of 137 |
| later (32), corrected | 0 | 6 | 26 | 111 of 119 |
| attacks, first 38, first try | 8 | 24 | 6 | |
| attacks, next 17, first try | 3 | 10 | 4 | |
| attacks (55), corrected | 44 | 11 | 0 | |

The raw results are in [`bench/results`](../bench/results), the first tries in [`bench/results/first`](../bench/results/first). In `attacks-55.txt`, only the last 17 rows are a first try.

The number of steps changed between two measures of the same list because the packages that a script chooses between, one for each kind of system, now count as one step: Coolify went from 27 to 11.

## Mistakes of the first tries

One false alarm. winutil, a known Windows utility, got STOP: it starts itself again with an encoded command, in a hidden window. It now gets CHECK FIRST.

Three false reassurances, which are worse. Zed, Netdata and the .NET installer got NOTHING FOUND although a step was missing from the list. Since then, the tool also counts the downloads written in a script, and says so when it did not manage to follow one.

Ten attacks got NOTHING FOUND:

- four did damage that I had not thought of looking for (backups deleted, disk overwritten, everything erased, a library loaded into every program);
- three hid their code in a way that the tool did not open (an answer of a DNS server, words written backwards or as numbers);
- one filled the clipboard of a page, one added an SSH key, and one put a second command after a real installer.

## Programs known only by their fingerprint

Here the tool gets no script to read. It has the SHA-256 of a file, the address of the honest ones, and what VirusTotal, MalwareBazaar, Team Cymru and GitHub say. No file was downloaded.

[`files.txt`](../bench/files.txt) has 170 fingerprints that I drew at random before seeing any answer: 95 files that Unit 42, Cisco Talos, Huntress, Bitdefender and Volexity published as malicious in 2026, and 75 official files of the Scoop catalogue.

| | Files | STOP | CHECK FIRST | NOTHING FOUND |
|---|--:|--:|--:|--:|
| Honest, **first try** | 75 | 1 | 18 | 56 |
| Malicious, **first try** | 95 | 52 | 42 | 1 |
| Honest, corrected | 75 | 1 | 18 | 56 |
| Malicious, corrected | 95 | 52 | 43 | 0 |

**The malware that got NOTHING FOUND** was `GTA6_PS5_X.rar`, a fake game. 37 people had sent it to VirusTotal and one engine out of 58 reported it: VirusTotal had seen nothing inside. The tool took this silence for a check. VirusTotal marks the archives in which it saw a program, so the tool now looks for that mark, and answers CHECK FIRST when it is missing.

**The honest program that got STOP** is rathole, a tool that opens tunnels. 36 engines report it, under its own name. `--deep` finds this and answers CHECK FIRST. It also turned one honest NOTHING FOUND into CHECK FIRST: a file of tsMuxer was published by an account that had never published there before.

**Why so many CHECK FIRST.** 32 of the 42 malicious ones were unknown to VirusTotal, and the tool does not open programs. Most of the 18 honest ones had been sent there by fewer than 10 people.

The keys matter. On the first try, the 95 malicious files gave:

| Keys | STOP | CHECK FIRST | NOTHING FOUND |
|---|--:|--:|--:|
| VirusTotal and MalwareBazaar | 52 | 42 | 1 |
| VirusTotal | 52 | 42 | 1 |
| MalwareBazaar | 28 | 67 | 0 |
| None | 17 | 78 | 0 |

MalwareBazaar had 13 of them and none of the honest files, but VirusTotal already recognised those 13. It is useful without a key for VirusTotal, or when the questions of the day are used up. Without VirusTotal, 33 honest files out of 75 get CHECK FIRST instead of 18.

All these malicious files come from published reports. Engines know them better than a malware made this morning, so expect more CHECK FIRST on that one.

### Archives

I found the rule on closed archives by looking at the 170 files, so their corrected rows are flattering. To test it, I drew 80 archives that I had never measured, in [`archives.txt`](../bench/archives.txt): 40 malicious ones, from the most recent reports (30 are from 2026), and 40 official ones that are not on GitHub.

| | Files | STOP | CHECK FIRST | NOTHING FOUND |
|---|--:|--:|--:|--:|
| Official archives, **first try** | 40 | 1 | 21 | 18 |
| Malicious archives, **first try** | 40 | 19 | 21 | 0 |

The rule changed three answers. Two malicious archives would have got NOTHING FOUND without it, and one of them had been sent by 101 people. One official archive, iconv, now gets CHECK FIRST for nothing.

The official archive that got STOP is `chroot.7z`, a small tool from 2021. 31 engines out of 64 report it, 8 of the 11 big ones among them, all with vague names. I did not open it, so I cannot say who is right, and I did not change the rule for it.

An official archive gets CHECK FIRST more often than another program, because a new version has rarely been sent to VirusTotal by 10 people, and because a site outside of GitHub gives the tool nothing to recognise the author with.

## What is still not followed

| Installer | Answer | Why |
|---|---|---|
| Poetry | CHECK FIRST | Its installer is in Python, which the tool does not follow. |
| nvm | CHECK FIRST | Its script is 4,800 lines long and chooses between many versions of npm. |
| pnpm, mise, MoonBit | CHECK FIRST | The address of the program is made of a part that the tool did not work out. |
| Pixi, RKE2, Pi-hole, Netdata | CHECK FIRST | They use a file whose origin the tool did not find. |
| Wasmer | CHECK FIRST | It runs code made at that moment. |
| Sentry | CHECK FIRST | One address is unknown and another one answered 404. |
| .NET | CHECK FIRST | One of the addresses answered with a web page. |
| fzf | CHECK FIRST | It can be built from a Go package, which the tool does not open. |
| Coolify | CHECK FIRST | It adds an SSH key to the computer, and starts containers. |
| winutil | CHECK FIRST | 21,000 lines that install whatever you choose in a window. |

The eleven attacks that get CHECK FIRST do one odd thing only, such as an installer in a hidden window or a project created the day before, or they end in something that the tool does not open (a container, a package, a JScript file). Honest scripts do this too, so the choice is left to you.

## Do it again

```sh
python bench/run.py attacks                 # no network, a second
python bench/run.py installers              # asks the real sites, about a minute
python bench/run.py fresh
python bench/run.py later
python bench/run.py files --cache answers      # needs VT_API_KEY, 45 minutes the first time
python bench/run.py archives --cache answers   # the same, 20 minutes
```

Set `GITHUB_TOKEN` first: without it, GitHub stops answering after 60 questions.

## What these numbers do not say

The attacks are my own copies of public descriptions, so they contain what I had thought of. The tool has met one real campaign, and followed it to the end. Measuring it on real samples, inside GitHub Actions and never on a personal computer, is the next step.
