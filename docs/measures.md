# Measures

The commands were measured on 21 December 2026 with version 0.1.0, the programs on 22 December with the code of 0.2.0. The commands were then measured again with [the real answers of VirusTotal](#with-the-real-answers-of-virustotal). Installers change, and so does what the antivirus engines know, so a later run can differ.

**Version 0.4.0**, measured on 23 December 2026 without any key, gives the same answers as the corrected rows below: 88 NOTHING FOUND and 15 CHECK FIRST for the 103 install commands, 44 STOP and 11 CHECK FIRST for the 55 attacks, 66 NOTHING FOUND and 34 CHECK FIRST for the 100 Windows installers, 7 STOP and 93 CHECK FIRST for the 100 recent malware.

All of this is about the `whatwillrun` command. The plugin adds the reading of the files themselves, which these lists do not measure: they hold commands and fingerprints, not files. It has [its own measure](#the-plugin-on-the-files-of-the-week).

## What was measured

| List | What is in it |
|---|---|
| [`installers.txt`](../bench/installers.txt) | 41 install commands copied from the documentation of known projects. I used them while writing the tool. |
| [`fresh.txt`](../bench/fresh.txt) | 30 others, measured before I had looked at their scripts. |
| [`later.txt`](../bench/later.txt) | 32 others, measured the same way once the tool was finished. |
| [`attacks.py`](../bench/attacks.py) | 55 harmless copies of attacks, each with its MITRE ATT&CK number. The addresses cannot exist and the programs are zeros. |

VirusTotal is left out of this first measure. For the installers and for the attacks, every program is declared clean, as if the malware was too new to be known. That is the worst case for the attacks. With a key, a malware that the antivirus engines already know gives STOP, but a new one often has no detection at all: see below.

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

### What the engines claim, not how many they are

Version 0.5.0 no longer takes a number of engines for a proof. I compared the two rules on the 151 answers of VirusTotal that I had kept, without asking anything again.

| | Files known to VirusTotal | "Known malware", by the number | "Known malware", by what they claim |
|---|--:|--:|--:|
| Honest | 60 | 2 | 0 |
| Malicious | 64 | 44 | 23 |

The two honest ones were frp (28 engines) and SharpHound (47), two official releases of GitHub. The 22 malicious ones that lose STOP keep CHECK FIRST: the engines distrust them, and none, or only one or two, says what they do. The old rule was right about them by luck, for the reason that made it wrong about the others. One malicious file gained STOP.

The tables below and above were measured with the old rule. On the same answers, kept from that day, the new one gives:

| | Files | STOP | CHECK FIRST | NOTHING FOUND |
|---|--:|--:|--:|--:|
| Published malware, VirusTotal and MalwareBazaar | 135 | 47 (71 before) | 88 | 0 |
| Official programs, VirusTotal and MalwareBazaar | 115 | 0 (2 before) | | |
| Recent malware, VirusTotal only | 100 | 44 (60 before) | 56 | 0 |

GitHub and winget were not asked again for this, so only the column of STOP is given for the official programs.

### Since 0.5.2, what they claim is not enough either

On 27 December 2026, three engines said, each on its own, that a file of my own tests was a loader. It holds examples of attacks, harms nobody, and the tool answered STOP to it. So engines no longer give STOP alone, however many agree and whatever the name. Their opinion still adds up with a sign that something else shows, and STOP comes back.

On the answers of VirusTotal and MalwareBazaar that I had kept, with nothing but the fingerprint:

| | Files | STOP before | STOP now |
|---|--:|--:|--:|
| Published malware, VirusTotal and MalwareBazaar | 135 | 47 | 17 |
| Recent malware, VirusTotal only | 100 | 44 | 0 |
| Official programs, VirusTotal and MalwareBazaar | 215 | 0 | 0 |

The ones that lose STOP get CHECK FIRST, never NOTHING FOUND. This is the price on a fingerprint alone. A file that the tool can read gives other signs, and I have not measured yet how many of them come back to STOP.

### Archives

I found the rule on closed archives by looking at the 170 files, so their corrected rows are flattering. To test it, I drew 80 archives that I had never measured, in [`archives.txt`](../bench/archives.txt): 40 malicious ones, from the most recent reports (30 are from 2026), and 40 official ones that are not on GitHub.

| | Files | STOP | CHECK FIRST | NOTHING FOUND |
|---|--:|--:|--:|--:|
| Official archives, **first try** | 40 | 1 | 21 | 18 |
| Malicious archives, **first try** | 40 | 19 | 21 | 0 |

The rule changed three answers. Two malicious archives would have got NOTHING FOUND without it, and one of them had been sent by 101 people. One official archive, iconv, now gets CHECK FIRST for nothing.

The official archive that got STOP is `chroot.7z`, a small tool from 2021. 31 engines out of 64 report it, 8 of the 11 big ones among them, all with vague names. I did not open it, so I cannot say who is right, and I did not change the rule for it.

An official archive gets CHECK FIRST more often than another program, because a new version has rarely been sent to VirusTotal by 10 people, and because a site outside of GitHub gives the tool nothing to recognise the author with.

### The catalogue of winget

Of the 115 official files above, 39 got CHECK FIRST, most of them because almost nobody had sent them to VirusTotal yet. The [catalogue of winget](https://github.com/microsoft/winget-pkgs) gives the address and the fingerprint of 370,000 installers. I measured what it is worth before using it.

**The fingerprint alone is not enough.** 5 of the 39 files are in the catalogue. The others are mostly portable versions, when the catalogue has the installer. But the publisher often puts both in the same place, so the tool accepts two proofs: the very same file, or another file from the place where the catalogue takes the programs of this publisher.

**Is the place a good proof?** I compared the 12,863 places of the catalogue with the 178,762 addresses that [URLhaus](https://urlhaus.abuse.ch/) received from 2 to 22 December 2026. 149,884 of these are in places open to everybody (GitHub outside of the releases, Dropbox, cloud storage), which the tool never accepts. The others come from 6,951 places, and none of them is in the catalogue.

**Is the fingerprint a good proof?** MalwareBazaar has 1,204,459 samples, and 95 of them are in the catalogue. They are 7-Zip, WinRAR, AutoHotkey, Neovim, CPU-Z and other known programs, sent there by mistake or because an attacker had used them. Before this measure, the tool answered STOP to them. It now answers CHECK FIRST and says why.

| | Files | STOP | CHECK FIRST | NOTHING FOUND |
|---|--:|--:|--:|--:|
| The 115 official files, before | 115 | 2 | 39 | 74 |
| The 115 official files, with the catalogue | 115 | 2 | 19 | 94 |
| The 135 malicious files, before and after | 135 | 71 | 64 | 0 |

I wrote the rule while looking at these files, so I drew 200 others, in [`windows.txt`](../bench/windows.txt): 100 Windows installers whose fingerprint is written in the packages of six maintainers of Chocolatey, and 100 programs and archives that MalwareBazaar had received in the last two days. This was measured without any key, the worst case.

| | Files | STOP | CHECK FIRST | NOTHING FOUND |
|---|--:|--:|--:|--:|
| Official installers, without the catalogue | 100 | 0 | 95 | 5 |
| Official installers, **first try** | 100 | 0 | 42 | 58 |
| Official installers, corrected | 100 | 0 | 34 | 66 |
| Recent malware, **first try** and corrected | 100 | 7 | 93 | 0 |

The corrections: a common word such as "desktop" hid the right package, and an address without a version number, whose file changes with each version, was taken for a replaced file. The 34 that are left are mostly not in the catalogue, or are downloaded without encryption, which the tool refuses to trust.

What this does not prove:

- The malicious files have no address in my lists, only a name, so these two tables only test the fingerprint. The comparison with URLhaus tests the place.
- A publisher whose site is hacked is still trusted. The answer says so each time. One detection is enough to go back to CHECK FIRST, unless the catalogue has this very file.
- The catalogue is not perfect: [a modified version of Zapret](https://github.com/microsoft/winget-pkgs/issues/366274) was reported there in April 2026. This is why a package must be a year old to count.
- The site of a remote control tool is never a proof, because an attacker can send you the real one.

## With the real answers of VirusTotal

On 22 December I asked VirusTotal and MalwareBazaar about the programs of the 103 install commands, then about the 200 files of `windows.txt`. The rules are those of 0.2.0, which I had already corrected on these lists without a key. Only the answers of the two sites are new. Of the 83 installers that get NOTHING FOUND here, one (Viber) owes it to those corrections.

| | Number | STOP | CHECK FIRST | NOTHING FOUND |
|---|--:|--:|--:|--:|
| Install commands | 103 | 0 | 45 | 58 |
| Official Windows installers | 100 | 3 | 14 | 83 |
| Recent malware, VirusTotal only | 100 | 60 | 40 | 0 |

The malware of this list comes from MalwareBazaar, so all 100 get STOP with its key. This proves nothing, and the last row leaves it out.

**The install commands.** With every program declared clean, 15 of them got CHECK FIRST. With the real answers, 45 do, and for 22 of these the only reason is that fewer than 10 people had sent this version of the program to VirusTotal, or nobody. uv, Deno for Windows, rclone, Trivy and Claude Code are among them. Most of these projects serve their programs from their own site, where the tool finds nothing to recognise them with. Dapr and Foundry use GitHub, but from a repository that has fewer than 500 stars. A 23rd command, the one of Ollama, has programs too big for the tool to download entirely. The 22 others have a step that the tool did not follow, or do something that deserves a look: see the next section.

I did not change the rule. A stolen account that publishes an infected version looks exactly like this for the first hours: the right site, a new file, no detection.

**The three installers that get STOP.** Two are WirelessNetView from NirSoft, in a zip and in an installer. 19 and 25 engines report it, several under its own name. `--deep` cannot lift this STOP, because the program is not on GitHub and a file can take any name. The third is Clover 3.3.5, which 41 engines out of 71 report, 13 of them as Softcnapp, an adware. I think that STOP is right for this one, but it stays counted among the official installers.

**The 14 that get CHECK FIRST.** Seven had been sent by fewer than 10 people, without any detection. Three are reported by 3 to 7 engines: two programs of IObit and the suite of Sysinternals. Two are new and reported by one engine, one was unknown to VirusTotal, and one had been examined by 39 engines when the tool asks for 40. `--deep` adds a fifteenth, the DejaVu fonts.

**The 40 malware that VirusTotal does not settle.** 14 were unknown to it, 20 were reported by too few engines, and 6 by none, among them fake tools for Roblox. Those six are why the silence of the engines is not enough to get NOTHING FOUND.

**Two mistakes in the reading of archives.** The tool did not find the program of pnpm for Windows nor the script of Nix in their archives, because the installers give the name without its folder, or with a star. It also called "protected" four archives that were only too big: Deno, AWS CLI, Cursor and Encore. I corrected both, and the tables above keep the answers from before.

The raw results are in [`keys.json`](../bench/results/first/keys.json) and [`windows.json`](../bench/results/first/windows.json).

## The plugin, on the files of the week

On 23 December 2026 I drew 100 installers among the new versions that winget had received in the last seven days, one for each publisher. The list was written before the first answer. Each file was downloaded and checked by the plugin as somebody without any key would, then erased. These are the answers of the rules, before Claude reads anything. Only honest files were measured this time.

| | Files | STOP | CHECK FIRST | NOTHING FOUND |
|---|--:|--:|--:|--:|
| Without capa and FLOSS, **first try** | 80 | 4 | 58 | 18 |
| Without capa and FLOSS, corrected | 80 | 1 | 61 | 18 |
| 24 of them with the whole route, **first try** | 24 | 1 | 17 | 6 |
| 24 of them with the whole route, corrected | 24 | 0 | 17 | 7 |

For the corrected rows, I checked again the files that had a sign, and not the others.

**20 files have no answer.** Four were bigger than 300 MB, one had changed since the list, one took more than 15 minutes, and I stopped before the last 14. Most of these are big, so the table says more about small installers than about big ones.

**Three signs rang for nothing**, and two of them together were enough for STOP:

- The list of PowerShell words that every program that colours code holds, where `iex` is close to `irm`, was taken for a command that runs a script of the web.
- capa saw a webcam in the uninstaller of NSIS, because of one number that it sends to a window.
- A public YARA rule recognises `UAC.dll`, an ordinary module of NSIS.

**The STOP that is left** is Fabric. Its program knows where Discord, SSH and cloud keys are kept, and its README asks to paste `iwr … | iex`, as a trap would. I did not soften this one: I first want to see what the same change does to real malware.

**Why so many CHECK FIRST.** For most of them the only reason is that nobody guarantees this version yet: it is a few days old, and VirusTotal was not asked.

The raw results are in [`week-quick.json`](../bench/results/first/week-quick.json) and [`week-full.json`](../bench/results/first/week-full.json).

## Big installers, before and after

Eight of the slowest files of this list, checked again with 0.4.3 on the same computer, two at a time, without capa and FLOSS:

| Installer | Size | Files inside | 0.4.2 | 0.4.3 |
|---|--:|--:|--:|--:|
| Konjugate 3.0.6 | 244 MB | 24,808 | more than 15 min | 3 min 11 s |
| Firefox 162.0.2 (MSIX) | 197 MB | 20,175 | 9 min 40 s | 2 min 58 s |
| lgtmaybe 4.6.0 | 132 MB | 5,161 | 8 min 12 s | 1 min 20 s |
| Lexora Buddy 0.26.1 | 185 MB | 6,224 | 7 min 57 s | 1 min 36 s |
| SHARPpy Reimagined 3.11.3 | 203 MB | 5,835 | 4 min 39 s | 1 min 2 s |
| LibreDB Studio 2.4.0 | 109 MB | 3,694 | 4 min 30 s | 1 min |
| Q-music 0.4.51 | 123 MB | 1,615 | 3 min 46 s | 56 s |
| ArWen 3.0.18 | 193 MB | 142 | 2 min 37 s | 1 min 12 s |

For the seven that already had an answer, I compared everything that the check writes: the files found inside, the findings, what could not be read and the text of each step are the same. For Firefox, the time that is left is the one of Microsoft Defender.

capa and FLOSS still take minutes, because they follow the code of each program: LibreDB with the whole route went from 14 min 36 s to 10 min.

Konjugate had never had an answer. Its first one was STOP, for nothing: among the files of Linux that it carries, one describes a "WMI mapping driver", which was read as the loading of a hidden driver. It is now CHECK FIRST.

## The first real malware

The same day, the weekly check tried the plugin on real malware for the first time: 62 files that MalwareBazaar had just received, and 60 installers that winget had just received. They were drawn at random, downloaded on computers of GitHub that are erased afterwards, and never run. MalwareBazaar was not asked about its own files, and neither was VirusTotal.

| | Files | STOP | CHECK FIRST | NOTHING FOUND |
|---|--:|--:|--:|--:|
| Malware, **first try** | 62 | 17 | 38 | 7 |
| Malware, corrected | 62 | 18 | 43 | 1 |
| Malware, corrected, if nobody else had known them | 62 | 12 | 49 | 1 |
| Honest, **first try** | 32 | 0 | 32 | 0 |
| Honest, corrected | 52 | 1 | 40 | 11 |

The corrected rows are the same files, after I had seen the mistakes: only the next weeks will tell what the tool does with files that it never met.

**Seven malware got NOTHING FOUND.** Four were scripts whose name had lost its end, and two were web pages received as a file. The last one is still missed, and I keep the list of these files private, because it would mostly help those who write them.

**No honest file could get NOTHING FOUND at first**, because Windows gave no answer about any signature: the check had been started from PowerShell 7. Four installers were too slow to get an answer, and the computer that had fifteen others was stopped before the end. The eight that still have no answer are bigger than 300 MB.

**The honest STOP** is Factory, an AI assistant for code. It writes `[LLM]` in front of its messages, as some malware do to deceive the AI that reads them, and a public YARA rule recognises one of its libraries. [0.5.0 corrects it](#050-as-a-whole).

## What 0.5.0 adds, measured one by one

All on 23 December 2026, on the files of the week described above. The honest programs were read on my computer. For the malware, only fingerprints and earlier results were used there.

| What | On which files | Result |
|---|---|---|
| Texts of a program read to the end, and not only the first 400,000 | 45 big honest programs | 15 were cut before. No new serious alarm, 9 seconds for the slowest |
| Programs hidden inside another one | 45 honest programs | 4 hold one. Less than a tenth of a second each |
| Installers made with Inno Setup | 332 honest installers | 53 are, one out of six. They were not opened before |
| What sandboxes saw, asked by fingerprint | 60 malware and 60 honest programs | 49 and 26 had been run by a sandbox |
| Called malicious by two sandboxes or more | The same | 17 of the 49 malware, none of the 26 honest programs |
| Called malicious by one sandbox only | The same | 17 of the 49 malware, 1 of the 26 honest programs: it is told, and does not weigh |

**Locks opened, on the programs of my computer.** On 23 December 2026 I read 12,983 programs and libraries, and looked for those whose code is not on the disk. No other one was called locked. The 24 that are:

| What | How many | Result |
|---|---|---|
| Locked with VMProtect: the launcher of Ubisoft, the anti-cheats BattlEye and ACE, the uninstaller of PUBG, and a loader that 31 antivirus engines report | 21 | 21 opened, in 0.3 to 3 seconds |
| A big game of 130 MB, in two copies | 2 | Stay closed, and the answer says so |
| Compressed with UPX | 1 | Stayed closed that day, before the tool of UPX was added. 0.5.0 opens it, and 4.6 MB come out |

In the loader, 62 functions out of 3,384 stay in the language of VMProtect, and 1,768 calls to Windows have lost their names. capa did not finish reading the 2 MB that remain in two and a half minutes. Most of these programs come from a few publishers, so this is not a rate of success on malware.

**What sandboxes do not say.** They show some activity for nearly every program, honest or not, so "it starts other programs" proves nothing. And 15 of the 49 malware were called malicious by none of them.

## 0.5.0 as a whole

Measured in the night of 23 December 2026, before the release, on computers of GitHub that are erased afterwards. Nothing was run. As before, these are the answers of the rules alone, for somebody without any key, before Claude reads anything.

"Never met" means that nothing was corrected after looking at these files. The honest ones were checked just before the last correction, which only reads texts that are mostly coded, and the malware just after it. The malware are the ones that MalwareBazaar had received in the last hours, and it was not asked about them. The honest files are installers that winget had received in the last seven days.

| | Files | STOP | CHECK FIRST | NOTHING FOUND |
|---|--:|--:|--:|--:|
| Malware, never met | 60 | 8 | 52 | 0 |
| Honest, never met | 49 | 0 | 40 | 9 |
| Malware that I had already seen, 0.4.3 | 40 | 11 | 28 | 1 |
| Malware that I had already seen, 0.5.0 | 45 | 13 | 32 | 0 |
| Honest that I had already seen, 0.5.0 | 46 | 1 | 35 | 10 |

9 honest files never met and 14 of the others have no answer: they were too big, or the computer ran out of time. 0.4.3 had no answer for 5 of the malware.

**What it means.** Without a key and without Claude, the rules let no malware of this list pass for clean, and accuse no honest file that they had never met. They also hesitate a lot: 52 of 60 malware and 40 of 49 honest files get the same CHECK FIRST. For 30 of these 40, the only reason is that nobody guarantees a version of a few days. Telling them apart is what Claude reads the files for, and what VirusTotal helps with. That part is not measured here.

**The STOP on an honest file** is Factory again. A public rule rang on the small program that starts its updates, another one on a library that makes PDF files, and a page of its help tells how to install it with one command. These are three files out of seven hundred, and they were added up as if they were one. A rule that is not sure of itself now only counts with a sign in the same file, in the one that holds it, or in a small package. I checked Factory again on my computer: CHECK FIRST. The table keeps the answer of that night. None of the malware above got STOP from such an addition.

**The commands did not change.** Measured again on 24 December without a key, the 103 install commands give 0 STOP, 15 CHECK FIRST and 88 NOTHING FOUND, and the 55 attacks 44 STOP and 11 CHECK FIRST, as with 0.4.0.

**0.5.1** corrects traps that got NOTHING FOUND and alarms for nothing, which readers found by attacking 0.5.0. The commands and the attacks give the same answers with it. I also checked 28 of the honest installers above again, the ones under 45 MB that I drew first: none gets STOP. It has not been measured on new malware yet.

I do not publish the list of the malware nor the answers one by one: they would mostly help those who write them.

## Skills and plugins

Measured on 24 December 2026, and again on 27 December with the final code of 0.5.2. These are the answers of the rules alone, without internet, without an antivirus and without any key, before Claude reads anything. Nothing was run.

| | Skills | STOP | CHECK FIRST | NOTHING FOUND |
|---|--:|--:|--:|--:|
| Harmless copies of known tricks | 30 | 26 | 4 | 0 |
| Honest skills, kept apart while I corrected the rules | 276 | 0 | 8 | 268 |
| The same projects and others, each one given whole | 35 | 0 | 16 | 19 |

**The traps are mine.** I wrote them from public descriptions, such as [the four skills with which Trail of Bits fooled the scanners of the stores](https://blog.trailofbits.com/2026/06/03/the-sorry-state-of-skill-distribution/) in June 2026. They steal nothing, and their addresses do not exist. I had them under my eyes while I wrote the rules, so 26 of 30 says that the rules do what I wanted, and nothing about a trap that I have not thought of. 0.5.1 answered NOTHING FOUND to the first ten.

**The honest skills are not mine.** I drew them from the collections of known projects, a whole repository at a time, 25 skills at most from each. I looked at another group to correct the rules, and only counted this one. The 35 whole projects are both groups: three of them got STOP for nothing before I corrected the reason.

**The four that keep CHECK FIRST** do one thing only: they take packages from another catalogue (two of them), they ask the AI to hide something, or one script reads a key and another one, in a separate file, sends it.

**The eight honest ones that get CHECK FIRST**: four bring a program that nobody guarantees, two take a picture of the screen, which is what they are for, one takes npm packages from another site, and one opens a file of keys.

I have not measured these rules on a public list of real malicious skills yet.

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
| Deno, AWS CLI, Cursor, Encore | CHECK FIRST with the keys | Their archive is too big for the tool to open. |
| Chocolatey | CHECK FIRST with the keys | Its site gives another script to a browser, and two engines report the copy of 7-Zip that it uses. |

The eleven attacks that get CHECK FIRST do one odd thing only, such as an installer in a hidden window or a project created the day before, or they end in something that the tool does not open (a container, a package, a JScript file). Honest scripts do this too, so the choice is left to you.

## Do it again

```sh
python bench/run.py attacks                 # no network, a second
python bench/run.py installers              # asks the real sites, about a minute
python bench/run.py fresh
python bench/run.py later
python bench/run.py files --cache answers      # needs VT_API_KEY, 45 minutes the first time
python bench/run.py archives --cache answers   # the same, 20 minutes
python bench/run.py windows                    # without a key, about a minute
python bench/run.py windows --cache answers    # with the keys, 55 minutes
python bench/run.py keys --cache answers       # with the keys, 30 minutes
```

For the files of the week, which are never the same: [CONTRIBUTING.md](../CONTRIBUTING.md#try-it-on-the-files-of-the-week).

Set `GITHUB_TOKEN` first: without it, GitHub stops answering after 60 questions.

## What these numbers do not say

The attacks are my own copies of public descriptions, so they contain what I had thought of. Real malware is now measured every week, inside GitHub Actions and never on a personal computer.
